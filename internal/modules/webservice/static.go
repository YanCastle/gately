package webservice

import (
	"compress/gzip"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/wangwanjie/gately/internal/fsperm"
	"github.com/wangwanjie/gately/internal/httpcompress"
	"github.com/wangwanjie/gately/internal/logbuf"
)

// staticAccessDenied 判断打开文件的错误是否应直接返回 403。Windows 上权限不足与文件不存在可能
// 使用相同的 syscall 错误码，只有 os.ErrPermission 能可靠区分；短路判断放在 NotExist 之前。
func staticAccessDenied(err error) bool {
	return errors.Is(err, os.ErrPermission)
}

// staticMissing 判断静态文件系统返回的错误是否就是“不存在”。
func staticMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}

// checkStaticRootDir 在请求文件不存在时确认静态根目录本身可用。
// 根目录未挂载（如 Docker 未挂载宿主机目录）或不是目录时，打开其下文件同样返回 ENOENT；
// 这属于部署或配置错误，应返回明确错误并写入日志，而不是静默按 404 处理。
func checkStaticRootDir(root string) error {
	info, err := os.Stat(root)
	if err != nil {
		if staticMissing(err) {
			return fmt.Errorf("静态文件根目录 %s 不存在或不是目录（若使用 Docker 请确认已挂载该目录）: %w", root, err)
		}
		return fmt.Errorf("静态文件根目录 %s 不可访问: %w", root, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("静态文件根目录 %s 不是目录", root)
	}
	return nil
}

// checkStaticRoot 在保存站点时校验静态文件目录：是 Gately 的配置目录或位于其中时拒绝。
// 配置目录里有会话签名密钥与各模块的密钥，作为站点目录就等于把它们公开给访客。
// 包含配置目录的目录可以使用，配置目录这棵子树由 guardedFS 屏蔽。
func checkStaticRoot(root string) error {
	return fsperm.CheckExposable(root)
}

// guardedFS 屏蔽站点目录中的 Gately 配置目录：其中的路径（包括经符号链接、大小写不同的写法到达的）按不存在返回 404，
// 目录列表中不出现配置目录及指向它的符号链接。
type guardedFS struct {
	fs  http.FileSystem
	dir string
	g   *fsperm.Guard
}

func (g guardedFS) abs(name string) string {
	return filepath.Join(g.dir, filepath.FromSlash(path.Clean("/"+name)))
}

func (g guardedFS) Open(name string) (http.File, error) {
	p := g.abs(name)
	if g.g.Hidden(p) {
		return nil, fs.ErrNotExist
	}
	f, err := g.fs.Open(name)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if st.IsDir() {
		return &guardedDir{File: f, dir: p, g: g.g}, nil
	}
	return f, nil
}

// guardedDir 是站点目录中某个目录的句柄，列目录时去掉被屏蔽的条目。只暴露 http.File 的方法，
// http.FileServer 因此按 Readdir 列目录。
type guardedDir struct {
	http.File
	dir string
	g   *fsperm.Guard
}

// Readdir 返回过滤后的条目；按页读取时一页全被过滤掉也继续读，不会在目录未读完时返回空页。
func (d *guardedDir) Readdir(n int) ([]fs.FileInfo, error) {
	for {
		infos, err := d.File.Readdir(n)
		infos = d.g.FilterInfos(d.dir, infos)
		if len(infos) > 0 || err != nil || n <= 0 {
			return infos, err
		}
	}
}

// staticFileServerFS 只把 NotExist 原样交给 http.FileServer；权限与 NFS 错误透传给调用方处理，
// 避免 FileServer 把所有打开失败都静默转成 404。
type staticFileServerFS struct{ fs http.FileSystem }

func (f *staticFileServerFS) Open(name string) (http.File, error) {
	file, err := f.fs.Open(name)
	if err != nil && !staticMissing(err) {
		return nil, err
	}
	if err != nil || file == nil {
		return file, err
	}
	return &staticFileServerFile{File: file}, nil
}

// staticFileServerFile 把 Stat 的非 NotExist 错误透传；errors 为 NotExist 时仍让 FileServer 返回 404。
type staticFileServerFile struct{ http.File }

func (f *staticFileServerFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil && !staticMissing(err) {
		return nil, err
	}
	return info, err
}

// staticRealPath 返回 http.Dir 实际打开的磁盘路径，与 net/http 的 Dir.Open 拼接规则完全一致。
func staticRealPath(root, name string) string {
	return filepath.Join(root, filepath.FromSlash(path.Clean("/"+name)))
}

// logStaticMissing 在静态请求最终返回 404 时记录 Gately 实际拼接查找的文件路径，写入访问日志的 error 字段并输出告警，
// 便于排查根目录、分路径 alias 与重写规则；只写服务端日志，不向访客回显服务器路径。
func (h *siteHandler) logStaticMissing(w http.ResponseWriter, r *http.Request, root, name string) {
	realPath := staticRealPath(root, name)
	if name != r.URL.Path {
		h.logStaticError(w, r, fmt.Errorf("静态文件不存在: 实际查找 %s（请求路径 %s）", realPath, r.URL.Path))
		return
	}
	h.logStaticError(w, r, fmt.Errorf("静态文件不存在: 实际查找 %s", realPath))
}

// staticLogFS 捕获 http.FileServer 内部二次 Open、Stat 与目录列表 Readdir 的错误：
// 标准库 FileServer 只回给访客通用的 403/500 文本，这里把底层原因交给 onErr 记入访问日志。
type staticLogFS struct {
	fs    http.FileSystem
	onErr func(error)
}

func (f staticLogFS) Open(name string) (http.File, error) {
	file, err := f.fs.Open(name)
	if err != nil {
		f.onErr(err)
		return nil, err
	}
	return &staticLogFile{File: file, onErr: f.onErr}, nil
}

type staticLogFile struct {
	http.File
	onErr func(error)
}

func (f *staticLogFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		f.onErr(err)
	}
	return info, err
}

func (f *staticLogFile) Readdir(n int) ([]fs.FileInfo, error) {
	infos, err := f.File.Readdir(n)
	if err != nil {
		f.onErr(err)
	}
	return infos, err
}

// logStaticError 把静态文件底层错误记入本次访问日志（error 字段）并输出带请求上下文的告警日志。
// 同一次请求只输出一条告警，避免 FileServer 二次打开或 Stat 重复刷日志；不向访客回显服务器真实路径。
func (h *siteHandler) logStaticError(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}
	first := true
	if rec := statusRecorderFrom(w); rec != nil {
		first = rec.errMsg == ""
		rec.errMsg = err.Error()
	}
	if first && h.log != nil {
		h.reqLog(r).With(logbuf.Fields{logbuf.FieldError: err.Error()}).Warnf("静态文件读取失败: %v", err)
	}
}

// newStatic 创建静态文件处理器。
// CleanURLs 时依次尝试 路径、路径.html、路径/index.html（相当于 nginx 的 try_files $uri $uri.html $uri/index.html，
// 适用于 VitePress、Astro 等生成“无扩展名地址”的站点）；NotFoundPage 为文件不存在时以 404 返回的页面。
func (h *siteHandler) newStatic(s Site) http.Handler {
	return h.newStaticWithFS(s, func(root string) http.FileSystem { return http.Dir(root) })
}

// newStaticWithFS 允许测试替换站点根目录的文件系统；生产路径始终使用 http.Dir。
func (h *siteHandler) newStaticWithFS(s Site, fsForRoot func(string) http.FileSystem) http.Handler {
	staticFail := func(w http.ResponseWriter, r *http.Request, err error) {
		h.logStaticError(w, r, err)
		if staticAccessDenied(err) {
			writeErrorPage(h.errPage, w, r, http.StatusForbidden, "无法读取文件", "站点目录中的文件没有读取权限，请联系站点管理员检查挂载与权限设置。")
			return
		}
		writeErrorPage(h.errPage, w, r, http.StatusBadGateway, "静态文件读取失败", "站点目录暂时无法读取，请稍后重试或联系站点管理员。")
	}
	// 保存时已由 checkStaticRoot 拒绝；这里兜住升级前保存的站点：不提供任何文件，并在日志中提示修改
	if rootErr := checkStaticRoot(s.Root); rootErr != nil {
		if h.log != nil {
			h.log.Warnf("站点 %s 的静态文件目录 %s 与 Gately 的配置目录重叠，已停止提供文件，请改为其他目录", siteLabel(s), s.Root)
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.logStaticError(w, r, fmt.Errorf("静态文件目录 %s 与 Gately 配置目录重叠: %w", s.Root, rootErr))
			writeErrorPage(h.errPage, w, r, http.StatusForbidden, "站点目录不可用", "站点的文件目录设置有误，请联系站点管理员。")
		})
	}
	var root http.FileSystem = fsForRoot(s.Root)
	var guard *fsperm.Guard
	if g := fsperm.NewGuard(s.Root); g != nil {
		guard = g
		root = guardedFS{fs: root, dir: s.Root, g: g}
		if h.log != nil {
			h.log.Infof("站点 %s 的静态文件目录 %s 包含 Gately 的配置目录，配置目录已自动隐藏，其余文件照常提供", siteLabel(s), s.Root)
		}
	}

	// 回源策略：静态文件本地缺失时按站点回源配置从源站拉取并写入本目录
	var origin *originFetcher
	if s.Origin != "" {
		if cfg := s.findOrigin(s.Origin); cfg != nil {
			origin = newOriginFetcher(*cfg, s.Root, guard, h.log, siteLabel(s))
		} else if h.log != nil {
			h.log.Warnf("站点 %s 引用的回源配置 %q 不存在，静态文件不会回源", siteLabel(s), s.Origin)
		}
	}
	// 预压缩缓存：站点开启压缩时，把 .br / .gz 生成在原文件同目录，源文件更新后按修改时间重新生成。
	// 站点目录不可写时生成失败，请求回退到实时压缩。
	var pc *staticPrecompressor
	if s.Compress {
		pc = newStaticPrecompressor(s.Root, h.log)
	}
	// statFile 打开并获取 name 的文件信息；不存在返回 (nil, nil)。
	// 权限与 NFS 错误仅在实际需要该路径的信息时才影响请求，避免与请求无关的探测失败把页面误报为 5xx。
	statFile := func(name string) (os.FileInfo, error) {
		f, err := root.Open(name)
		if err != nil {
			if staticMissing(err) {
				return nil, nil
			}
			return nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			if staticMissing(err) {
				return nil, nil
			}
			return nil, err
		}
		return st, nil
	}
	fileError := func(w http.ResponseWriter, r *http.Request, name string, err error) {
		if staticMissing(err) {
			h.logStaticMissing(w, r, s.Root, name)
		}
		staticFail(w, r, err)
	}
	notFound := func(w http.ResponseWriter, r *http.Request, encs []string) {
		if rootErr := checkStaticRootDir(s.Root); rootErr != nil {
			staticFail(w, r, rootErr)
			return
		}
		// 单页应用：GET/HEAD 且地址不是静态资源（深链，包括 /u/john.doe、/v1.2 这类带点的前端路由）时
		// 内部回退到根目录的 index.html，以 200 返回；缺失的静态资源（如 /app.js）仍按 404 处理，避免脚本请求拿到 HTML
		if s.SPAFallback && (r.Method == http.MethodGet || r.Method == http.MethodHead) && !isStaticAssetPath(cleanReqPath(r.URL.Path)) {
			idxInfo, idxErr := statFile("/index.html")
			if idxErr != nil {
				staticFail(w, r, idxErr)
				return
			}
			if idxInfo != nil && !idxInfo.IsDir() {
				// 站点自定义了 Cache-Control 时尊重站点的设置
				if w.Header().Get("Cache-Control") == "" {
					w.Header().Set("Cache-Control", "no-cache")
				}
				serveStaticFile(w, r, root, "/index.html", pc, encs, fileError)
				return
			}
		}
		if s.NotFoundPage != "" {
			if f, err := root.Open(path.Clean("/" + s.NotFoundPage)); err != nil {
				if !staticMissing(err) {
					staticFail(w, r, err)
					return
				}
			} else {
				defer f.Close()
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				if r.Method != http.MethodHead {
					_, _ = io.Copy(w, f)
				}
				return
			}
		}
		h.logStaticMissing(w, r, s.Root, cleanReqPath(r.URL.Path))
		writeNotFound(h.errPage, w, r, "页面不存在", "你访问的页面不存在，可能已被移动或删除，请检查地址是否正确。")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applyHeaders(w.Header(), s.ResponseHeaders)
		// FileServer 内部对目录列表 Readdir、竞态二次 Open/Stat 的错误不会走 staticFail，用 staticLogFS 捕获原因
		fs := http.FileServer(&staticFileServerFS{fs: staticLogFS{fs: root, onErr: func(err error) {
			if !staticMissing(err) {
				h.logStaticError(w, r, err)
			}
		}}})
		// 站点开启压缩时，静态文件优先使用同目录的 .br / .gz 预压缩版本（br 优先），
		// 没有可用预压缩文件时再交给 httpcompress 实时压缩；关闭压缩时两者都不生效。
		var encs []string
		if s.Compress {
			// 同一地址可能按 Accept-Encoding 返回不同编码，共享缓存需要据此区分
			addVary(w.Header(), "Accept-Encoding")
			encs = httpcompress.Encodings(r.Header.Get("Accept-Encoding"))
		}
		p := cleanReqPath(r.URL.Path)
		info, err := statFile(p)
		if err != nil {
			staticFail(w, r, err)
			return
		}
		// 本地文件缺失时按回源配置拉取并写入本地对应路径；只在 GET/HEAD 且目录不需要跳转时尝试
		if origin != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) && !(info != nil && info.IsDir() && !strings.HasSuffix(r.URL.Path, "/")) {
			candidates := staticOriginCandidates(r.URL.Path, p, s.CleanURLs, s.SPAFallback)
			hasLocal := false
			for _, cand := range candidates {
				st, err := statFile(cand)
				if err != nil {
					staticFail(w, r, err)
					return
				}
				if st != nil && !st.IsDir() {
					hasLocal = true
					break
				}
			}
			if !hasLocal {
				for _, cand := range candidates {
					found, ferr := origin.ensure(r, cand)
					if ferr != nil {
						staticFail(w, r, ferr)
						return
					}
					if found {
						break
					}
				}
				info, err = statFile(p)
				if err != nil {
					staticFail(w, r, err)
					return
				}
			}
		}
		serve := func(name string) {
			if pc.serve(w, r, root, name, encs, fileError) {
				return
			}
			fs.ServeHTTP(w, r)
			// FileServer 内部打开文件失败返回 404 时不携带错误原因，补充实际查找路径
			if rec := statusRecorderFrom(w); rec != nil && rec.status == http.StatusNotFound && rec.errMsg == "" {
				h.logStaticMissing(w, r, s.Root, name)
			}
		}
		if strings.HasSuffix(r.URL.Path, "/") {
			// 目录请求：有 index.html 时优先返回它的预压缩版本，否则由 FileServer 返回；没有时只在允许目录列表时列出
			if idx := path.Join(p, "index.html"); info == nil || info.IsDir() {
				idxInfo, err := statFile(idx)
				if err != nil {
					staticFail(w, r, err)
					return
				}
				if idxInfo != nil && !idxInfo.IsDir() {
					serve(idx)
					return
				}
			}
			if s.ListDir && info != nil && info.IsDir() {
				serve(p)
				return
			}
			notFound(w, r, encs)
			return
		}
		if info != nil && !info.IsDir() {
			serve(p)
			return
		}
		if s.CleanURLs {
			// 改写为实际文件直接输出；不经 FileServer 的目录处理，避免 /guide 被 301 到 /guide/
			for _, candidate := range []string{p + ".html", path.Join(p, "index.html")} {
				candidateInfo, err := statFile(candidate)
				if err != nil {
					staticFail(w, r, err)
					return
				}
				if candidateInfo != nil && !candidateInfo.IsDir() {
					r2 := r.Clone(r.Context())
					r2.URL.Path = candidate
					serveStaticFile(w, r2, root, candidate, pc, encs, fileError)
					return
				}
			}
		}
		if info != nil && info.IsDir() {
			// 不带斜杠的目录：交给 FileServer 跳转到带斜杠的地址
			serve(p)
			return
		}
		notFound(w, r, encs)
	})
}

// precompressedSuffix 为预压缩文件的扩展名。
var precompressedSuffix = map[string]string{"br": ".br", "gzip": ".gz"}

// serveFile 输出 root 下的文件，支持 Range 与条件请求；打开或 Stat 失败时交给 onError 统一记录与响应。
func serveFile(w http.ResponseWriter, r *http.Request, root http.FileSystem, name string, onError func(http.ResponseWriter, *http.Request, string, error)) {
	f, err := root.Open(name)
	if err != nil {
		onError(w, r, name, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		onError(w, r, name, err)
		return
	}
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

// 预压缩缓存的下限与上限：小文件不值得压缩，超大文件不缓存（首次请求的等待与磁盘占用都不划算），
// 交给实时压缩层按流式处理。下限与实时压缩层一致，低于它的文件两种方式都不压缩。
const (
	precompressMinSize = httpcompress.MinSize
	precompressMaxSize = 16 << 20
)

// staticPrecompressor 管理站点目录中的 .br / .gz 预压缩缓存：
// 缓存生成在原文件同目录，源文件的修改时间晚于缓存时重新生成；生成失败（如目录只读）时回退到实时压缩。
type staticPrecompressor struct {
	root     string
	rootReal string
	log      *logbuf.Logger
	// locks 按目标路径分片，避免同一文件被并发生成
	locks [64]sync.Mutex
}

// precompressSem 限制整个进程同时进行的静态文件压缩，避免多个站点、多批大文件同时请求时占满 CPU。
var precompressSem = func() chan struct{} {
	n := runtime.NumCPU()
	if n > 4 {
		n = 4
	}
	if n < 1 {
		n = 1
	}
	return make(chan struct{}, n)
}()

func newStaticPrecompressor(root string, log *logbuf.Logger) *staticPrecompressor {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil
	}
	return &staticPrecompressor{root: abs, rootReal: real, log: log}
}

// serveStaticFile 优先输出预压缩版本，没有时输出原文件。
func serveStaticFile(w http.ResponseWriter, r *http.Request, root http.FileSystem, name string, pc *staticPrecompressor, encs []string, onError func(http.ResponseWriter, *http.Request, string, error)) {
	if pc.serve(w, r, root, name, encs, onError) {
		return
	}
	serveFile(w, r, root, name, onError)
}

// serve 尝试输出预压缩版本：优先使用已存在且不旧的缓存，缺失或过期时生成后再输出。
// 返回 false 表示没有可用的预压缩文件（或无法生成），由调用方按原文件处理。
func (p *staticPrecompressor) serve(w http.ResponseWriter, r *http.Request, root http.FileSystem, name string, encs []string, onError func(http.ResponseWriter, *http.Request, string, error)) bool {
	if p == nil || len(encs) == 0 || (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		r.Header.Get("Range") != "" || w.Header().Get("Content-Encoding") != "" {
		return false
	}
	src, err := root.Open(name)
	if err != nil {
		return false
	}
	srcInfo, err := src.Stat()
	_ = src.Close()
	if err != nil || srcInfo.IsDir() || srcInfo.Size() < precompressMinSize || srcInfo.Size() > precompressMaxSize {
		return false
	}
	// 与实时压缩层一致：只缓存可压缩的文本类内容，图片、视频、字体等本来已压缩的文件跳过
	ct := mime.TypeByExtension(path.Ext(name))
	if ct == "" {
		ct = sniffContentType(root, name)
	}
	if !httpcompress.Compressible(ct) {
		return false
	}
	srcPath, ok := p.sourcePath(name)
	if !ok {
		return false
	}
	for _, enc := range encs {
		suffix, ok := precompressedSuffix[enc]
		if !ok {
			continue
		}
		cache := srcPath + suffix
		if !p.fresh(cache, srcInfo) {
			// HEAD 不生成缓存，只按原文件返回
			if r.Method != http.MethodGet {
				continue
			}
			if err := p.generate(srcPath, cache, enc, srcInfo); err != nil {
				if p.log != nil {
					p.log.Debugf("生成静态文件预压缩缓存 %s 失败: %v", cache, err)
				}
				continue
			}
		}
		if p.serveCompressed(w, r, root, name, suffix, srcInfo.ModTime(), ct, enc) {
			return true
		}
	}
	return false
}

// sourcePath 把请求路径映射到站点目录中的真实路径，并确认所在目录没有被符号链接带到站点目录之外。
func (p *staticPrecompressor) sourcePath(name string) (string, bool) {
	rel := strings.TrimPrefix(path.Clean("/"+name), "/")
	if rel == "" || rel == "." {
		return "", false
	}
	src := filepath.Join(p.root, filepath.FromSlash(rel))
	dir, err := filepath.EvalSymlinks(filepath.Dir(src))
	if err != nil || !withinDir(p.rootReal, dir) {
		return "", false
	}
	return src, true
}

func withinDir(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// fresh 判断缓存文件是否存在且不早于源文件。
func (p *staticPrecompressor) fresh(cache string, srcInfo fs.FileInfo) bool {
	st, err := os.Stat(cache)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return false
	}
	return !st.ModTime().Before(srcInfo.ModTime())
}

// generate 生成缓存文件：先写同目录的临时文件再原子重命名，失败时不会留下半截文件。
func (p *staticPrecompressor) generate(src, cache, enc string, srcInfo fs.FileInfo) error {
	mu := p.lockFor(cache)
	mu.Lock()
	defer mu.Unlock()
	// 等锁期间源文件可能已被替换，先确认它还是调用方看到的那一份
	if st, err := os.Stat(src); err != nil || !st.ModTime().Equal(srcInfo.ModTime()) || st.Size() != srcInfo.Size() {
		return fmt.Errorf("源文件在压缩前发生变化")
	}
	// 等锁期间可能已有其他请求生成完成
	if p.fresh(cache, srcInfo) {
		return nil
	}
	precompressSem <- struct{}{}
	defer func() { <-precompressSem }()

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(cache), ".gately-precompress-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()

	var zw io.WriteCloser
	switch enc {
	case "br":
		zw = brotli.NewWriterLevel(tmp, 9)
	case "gzip":
		gz, err := gzip.NewWriterLevel(tmp, gzip.BestCompression)
		if err != nil {
			_ = tmp.Close()
			return err
		}
		zw = gz
	default:
		_ = tmp.Close()
		return fmt.Errorf("不支持的压缩编码 %q", enc)
	}
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		_ = tmp.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// 压缩期间源文件被替换时丢弃这次结果，避免把旧内容缓存下来
	if st, err := os.Stat(src); err != nil || !st.ModTime().Equal(srcInfo.ModTime()) || st.Size() != srcInfo.Size() {
		return fmt.Errorf("源文件在压缩过程中发生变化")
	}
	// 沿用源文件的权限，避免把原本仅属主可读的文件缓存成所有人可读
	mode := srcInfo.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpName, cache); err != nil {
		return err
	}
	renamed = true
	return nil
}

func (p *staticPrecompressor) lockFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &p.locks[h.Sum32()%uint32(len(p.locks))]
}

// serveCompressed 输出一个预压缩文件：Content-Type 按原文件名判断，Content-Length 用压缩后大小，
// Last-Modified 用源文件的修改时间（缓存与源文件同步失效），并声明 Vary 与弱 ETag。
func (p *staticPrecompressor) serveCompressed(w http.ResponseWriter, r *http.Request, root http.FileSystem, name, suffix string, modTime time.Time, ct, enc string) bool {
	f, err := root.Open(name + suffix)
	if err != nil {
		return false
	}
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		_ = f.Close()
		return false
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Encoding", enc)
	// 带 Content-Encoding 时 ServeContent 不输出 Content-Length，这里按压缩文件大小显式设置
	h.Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	addVary(h, "Accept-Encoding")
	// 压缩后内容变化，强校验 ETag 不再适用
	if et := h.Get("Etag"); et != "" && !strings.HasPrefix(et, "W/") {
		h.Set("Etag", "W/"+et)
	}
	http.ServeContent(w, r, name, modTime, f)
	_ = f.Close()
	return true
}

// sniffContentType 按原文件内容判断 Content-Type：预压缩文件本身是二进制，不能用它来嗅探。
func sniffContentType(root http.FileSystem, name string) string {
	f, err := root.Open(name)
	if err != nil {
		return "application/octet-stream"
	}
	defer f.Close()
	var buf [512]byte
	n, _ := f.Read(buf[:])
	if n == 0 {
		return "application/octet-stream"
	}
	return http.DetectContentType(buf[:n])
}

// addVary 追加 Vary 值，已有的不重复添加。
func addVary(h http.Header, value string) {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

// staticAssetExts 为单页应用回退时按 404 处理的静态资源扩展名（小写，不含点）。
var staticAssetExts = map[string]struct{}{
	"js": {}, "mjs": {}, "cjs": {}, "css": {}, "map": {}, "json": {}, "webmanifest": {},
	"png": {}, "jpg": {}, "jpeg": {}, "gif": {}, "svg": {}, "webp": {}, "avif": {}, "ico": {}, "bmp": {},
	"woff": {}, "woff2": {}, "ttf": {}, "otf": {}, "eot": {},
	"txt": {}, "xml": {}, "wasm": {}, "html": {}, "htm": {},
	"mp4": {}, "webm": {}, "mp3": {}, "ogg": {}, "wav": {}, "m4a": {},
	"pdf": {}, "zip": {}, "gz": {}, "br": {},
}

// isStaticAssetPath 判断请求路径最后一段的扩展名是否属于常见静态资源。
// 不在其中的扩展名（如 /u/john.doe、/v1.2）视为前端路由，单页应用回退照常返回 index.html。
func isStaticAssetPath(p string) bool {
	ext := path.Ext(p)
	if ext == "" {
		return false
	}
	_, ok := staticAssetExts[strings.ToLower(ext[1:])]
	return ok
}
