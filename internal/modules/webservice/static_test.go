package webservice

import (
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/fsperm"
	"github.com/wangwanjie/gately/internal/fsperm/fspermtest"
	"github.com/wangwanjie/gately/internal/httpcompress"
	"github.com/wangwanjie/gately/internal/logbuf"
)

type staticErrorFS struct {
	target  string
	openErr error
	statErr error
}

func (f staticErrorFS) Open(name string) (http.File, error) {
	if name != f.target {
		return nil, fs.ErrNotExist
	}
	if f.openErr != nil {
		return nil, f.openErr
	}
	return &staticErrorFile{openErr: f.openErr, statErr: f.statErr}, nil
}

type staticErrorFile struct {
	openErr error
	statErr error
}

func (f *staticErrorFile) Close() error                       { return nil }
func (f *staticErrorFile) Read([]byte) (int, error)           { return 0, f.statErr }
func (f *staticErrorFile) Seek(int64, int) (int64, error)     { return 0, f.statErr }
func (f *staticErrorFile) Readdir(int) ([]fs.FileInfo, error) { return nil, f.statErr }
func (f *staticErrorFile) Stat() (fs.FileInfo, error) {
	if f.statErr != nil {
		return nil, f.statErr
	}
	return staticTestInfo{}, nil
}

type staticTestInfo struct{}

func (staticTestInfo) Name() string       { return "8928229918.txt" }
func (staticTestInfo) Size() int64        { return 32 }
func (staticTestInfo) Mode() fs.FileMode  { return 0 }
func (staticTestInfo) ModTime() time.Time { return time.Time{} }
func (staticTestInfo) IsDir() bool        { return false }
func (staticTestInfo) Sys() any           { return nil }

// NFS 或共享目录出现 ESTALE、EIO 等非 NotExist 错误时，静态站点必须返回 5xx，
// 不能像旧实现那样把 Open/Stat 失败一律当成“文件不存在”再回退 404。
func TestStaticFileSystemErrorNotTreatedAsMissing(t *testing.T) {
	estale := errors.New("ESTALE: stale NFS file handle")
	site := Site{Name: "wx", Enable: true, Type: TypeStatic, Root: t.TempDir(), CleanURLs: true}
	for _, tc := range []struct {
		name string
		fs   http.FileSystem
		want int
	}{
		{
			name: "open",
			fs:   staticErrorFS{target: "/8928229918.txt", openErr: estale},
			want: http.StatusBadGateway,
		},
		{
			name: "stat",
			fs:   staticErrorFS{target: "/8928229918.txt", statErr: estale},
			want: http.StatusBadGateway,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &siteHandler{errPage: nil}
			handler := h.newStaticWithFS(site, func(string) http.FileSystem { return tc.fs })
			r := serveOnce(handler, "/8928229918.txt")
			if r.code != tc.want {
				t.Fatalf("底层错误不应被当作 404: got %d, want %d; body=%q", r.code, tc.want, r.body)
			}
		})
	}
}

func TestStaticFileServerPreservesNonNotExistErrors(t *testing.T) {
	// http.FileServer 对非 NotExist 错误调用 Error；这里只要求不再是 404。
	estale := errors.New("ESTALE")
	for _, tc := range []struct {
		name string
		fs   staticErrorFS
		want int
	}{
		{
			name: "open",
			fs:   staticErrorFS{target: "/8928229918.txt", openErr: estale},
			want: http.StatusInternalServerError,
		},
		{
			name: "stat",
			fs:   staticErrorFS{target: "/8928229918.txt", statErr: estale},
			want: http.StatusInternalServerError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/8928229918.txt", nil)
			http.FileServer(&staticFileServerFS{fs: tc.fs}).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("FileServer 不应吞掉底层错误: got %d, want %d; body=%q", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

type staticLogTestFS struct {
	estale  error
	perm    error
	readdir error
}

func (f staticLogTestFS) Open(name string) (http.File, error) {
	switch name {
	case "/estale.txt":
		return nil, f.estale
	case "/denied.txt":
		return nil, f.perm
	case "/":
		return &staticLogTestDir{readdirErr: f.readdir}, nil
	default:
		return nil, fs.ErrNotExist
	}
}

type staticLogTestDir struct {
	readdirErr error
}

func (d *staticLogTestDir) Close() error                   { return nil }
func (d *staticLogTestDir) Read([]byte) (int, error)       { return 0, io.EOF }
func (d *staticLogTestDir) Seek(int64, int) (int64, error) { return 0, nil }
func (d *staticLogTestDir) Readdir(int) ([]fs.FileInfo, error) {
	return nil, d.readdirErr
}
func (d *staticLogTestDir) Stat() (fs.FileInfo, error) { return staticLogDirInfo{}, nil }

type staticLogDirInfo struct{}

func (staticLogDirInfo) Name() string       { return "wx" }
func (staticLogDirInfo) Size() int64        { return 0 }
func (staticLogDirInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o755 }
func (staticLogDirInfo) ModTime() time.Time { return time.Time{} }
func (staticLogDirInfo) IsDir() bool        { return true }
func (staticLogDirInfo) Sys() any           { return nil }

// 静态文件底层读取失败时，访问日志必须带明确 error 字段，同时输出带请求上下文的告警日志，
// 且不把服务器真实路径回显给访客；目录列表 Readdir 失败与正常 404 也分别验证。
func TestStaticErrorAccessLog(t *testing.T) {
	estale := errors.New("ESTALE: stale NFS file handle")
	perm := &fs.PathError{Op: "open", Path: "/mnt/nfs/web/wx/denied.txt", Err: fs.ErrPermission}
	readdirErr := errors.New("EIO: input/output error")
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	site := Site{
		Name: "wx", Enable: true, Domains: []string{"wx.test"}, Type: TypeStatic,
		Root: t.TempDir(), AccessLog: true, ListDir: true, Compress: true,
	}
	h, err := newSiteHandler(site, logs.Logger("webservice"), newAuthenticator("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// 经压缩中间件包裹，验证 statusRecorderFrom 能沿 Unwrap 链找到 statusRecorder
	h.handler = httpcompress.Handler(h.newStaticWithFS(site, func(string) http.FileSystem {
		return staticLogTestFS{estale: estale, perm: perm, readdir: readdirErr}
	}))

	for _, tc := range []struct {
		path       string
		wantStatus int
		wantErr    string
	}{
		{path: "/estale.txt", wantStatus: http.StatusBadGateway, wantErr: "ESTALE"},
		{path: "/denied.txt", wantStatus: http.StatusForbidden, wantErr: "permission denied"},
		{path: "/", wantStatus: http.StatusInternalServerError, wantErr: "EIO"},
		{path: "/missing.txt", wantStatus: http.StatusNotFound, wantErr: staticRealPath(site.Root, "/missing.txt")},
	} {
		before := len(logs.Query(0, 0, 0, nil))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://wx.test"+tc.path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Accept-Encoding", "gzip")
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s 状态码: got %d, want %d; body=%q", tc.path, rec.Code, tc.wantStatus, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "/mnt/nfs") || strings.Contains(rec.Body.String(), site.Root) {
			t.Fatalf("%s 不应向访客泄露服务器真实路径: %q", tc.path, rec.Body.String())
		}
		entries := logs.Query(0, 0, 0, nil)
		var access *logbuf.Entry
		warns := 0
		for i := before; i < len(entries); i++ {
			e := &entries[i]
			if e.Fields[logbuf.FieldStatus] != "" {
				access = e
			} else if e.Level == "warn" && e.Fields[logbuf.FieldError] != "" {
				warns++
				if e.Fields[logbuf.FieldSite] != "wx" || e.Fields[logbuf.FieldIP] != "127.0.0.1" || e.Fields[logbuf.FieldPath] != tc.path {
					t.Fatalf("%s 告警日志缺少请求上下文字段: %+v", tc.path, e)
				}
			}
		}
		if access == nil {
			t.Fatalf("%s 缺少访问日志", tc.path)
		}
		gotStatus := access.Fields[logbuf.FieldStatus]
		if gotStatus != strconv.Itoa(tc.wantStatus) {
			t.Fatalf("%s 访问日志状态码: got %s, want %d", tc.path, gotStatus, tc.wantStatus)
		}
		gotErr := access.Fields[logbuf.FieldError]
		if !strings.Contains(gotErr, tc.wantErr) {
			t.Fatalf("%s 访问日志 error 字段 %q 应包含 %q", tc.path, gotErr, tc.wantErr)
		}
		if warns != 1 {
			t.Fatalf("%s 应恰好输出 1 条带 error 的告警日志，实际 %d 条", tc.path, warns)
		}
	}
}

// 升级前保存了与配置目录重叠的静态站点时，每次拒绝请求也应在访问日志中说明原因。
func TestStaticProtectedRootAccessLog(t *testing.T) {
	conf := t.TempDir()
	fsperm.Protect(conf)
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	site := Site{
		Name: "bad", Enable: true, Domains: []string{"bad.test"}, Type: TypeStatic,
		Root: filepath.Join(conf, "sub"), AccessLog: true,
	}
	h, err := newSiteHandler(site, logs.Logger("webservice"), newAuthenticator("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://bad.test/8928229918.txt", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("配置目录重叠应返回 403: got %d", rec.Code)
	}
	entries := logs.Query(0, 0, 0, &logbuf.Filter{Status: []logbuf.StatusRange{{Min: 403, Max: 403}}})
	if len(entries) != 1 || !strings.Contains(entries[0].Fields[logbuf.FieldError], "配置目录重叠") {
		t.Fatalf("访问日志应携带配置目录重叠原因: %+v", entries)
	}
}

// 根目录本身不存在或不是目录（常见于 Docker 未挂载目录）时，不能静默返回 404，应返回 502 并在日志中说明原因；
// 根目录存在而文件不存在时才是正常 404。
func TestStaticMissingRootAccessLog(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		root    string
		spa     bool
		wantErr string
	}{
		{name: "missing", root: filepath.Join(t.TempDir(), "not-mounted"), wantErr: "不存在"},
		{name: "missing-spa", root: filepath.Join(t.TempDir(), "not-mounted"), spa: true, wantErr: "不存在"},
		{name: "not-dir", root: notDir, wantErr: "不是目录"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logbuf.New(50, log.New(io.Discard, "", 0))
			site := Site{
				Name: "wx", Enable: true, Domains: []string{"wx.test"}, Type: TypeStatic,
				Root: tc.root, AccessLog: true, SPAFallback: tc.spa,
			}
			h, err := newSiteHandler(site, logs.Logger("webservice"), newAuthenticator("secret"), nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://wx.test/8928229918.txt", nil))
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("根目录不可用应返回 502: got %d; body=%q", rec.Code, rec.Body.String())
			}
			entries := logs.Query(0, 0, 0, nil)
			var access *logbuf.Entry
			for i := range entries {
				if entries[i].Fields[logbuf.FieldStatus] != "" {
					access = &entries[i]
				}
			}
			if access == nil || !strings.Contains(access.Fields[logbuf.FieldError], "静态文件根目录") || !strings.Contains(access.Fields[logbuf.FieldError], tc.wantErr) {
				t.Fatalf("访问日志应说明根目录问题: %+v", access)
			}
		})
	}
}

// 静态文件 404 时输出 Gately 实际拼接查找的完整磁盘路径；分路径 StripPrefix 时同时标注请求路径。
func TestStaticMissingRealPathLog(t *testing.T) {
	dir := t.TempDir()
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	site := Site{
		Name: "wx", Enable: true, Domains: []string{"wx.test"}, Type: TypeStatic,
		Root: dir, AccessLog: true,
		Locations: []Location{{Prefix: "/wx/", Type: LocationStatic, Root: dir, StripPrefix: true}},
	}
	h, err := newSiteHandler(site, logs.Logger("webservice"), newAuthenticator("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		reqPath string
		want    string
	}{
		{reqPath: "/8928229918.txt", want: "实际查找 " + staticRealPath(dir, "/8928229918.txt")},
		{reqPath: "/wx/8928229918.txt", want: "实际查找 " + staticRealPath(dir, "/8928229918.txt")},
	} {
		before404 := len(logs.Query(0, 0, 0, &logbuf.Filter{Status: []logbuf.StatusRange{{Min: 404, Max: 404}}}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://wx.test"+tc.reqPath, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s 应返回 404: got %d", tc.reqPath, rec.Code)
		}
		entries := logs.Query(0, 0, 0, &logbuf.Filter{Status: []logbuf.StatusRange{{Min: 404, Max: 404}}})
		if len(entries) != before404+1 || !strings.Contains(entries[len(entries)-1].Fields[logbuf.FieldError], tc.want) {
			t.Fatalf("%s 访问日志应包含拼接路径 %q: %+v", tc.reqPath, tc.want, entries)
		}
	}
}

type onceResp struct {
	code int
	body string
}

// 普通文件必须按文件返回；给文件加尾斜杠不应重定向到目录或返回文件内容。
func TestStaticFileAndTrailingSlash(t *testing.T) {
	root := t.TempDir()
	const name = "8928229918.txt"
	const body = "7f407255927c6707baeeb4977fb71946"
	if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &siteHandler{}
	handler := h.newStatic(Site{Enable: true, Type: TypeStatic, Root: root, CleanURLs: true})
	if r := serveOnce(handler, "/"+name); r.code != http.StatusOK || r.body != body {
		t.Fatalf("普通文件应返回 200 和原内容: got %d %q", r.code, r.body)
	}
	r := serveOnce(handler, "/"+name+"/")
	if r.code != http.StatusNotFound {
		t.Fatalf("文件带尾斜杠应返回 404: got %d %q", r.code, r.body)
	}
}

// serveOnce 用 GET 请求 path 调用一次处理器。
func serveOnce(h http.Handler, path string) onceResp {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.URL = &url.URL{Path: path}
	h.ServeHTTP(rec, req)
	return onceResp{rec.Code, rec.Body.String()}
}

func staticListener(root string, deflt bool) Listener {
	l := Listener{Name: "t", ListenIP: "127.0.0.1", Network: "tcp4", Port: 18080}
	if deflt {
		l.Default = Site{Enable: true, Type: TypeStatic, Root: root, ListDir: true}
	} else {
		l.Sites = []Site{{Enable: true, Domains: []string{"s.test"}, Type: TypeStatic, Root: root}}
	}
	return l
}

// 站点目录就是配置目录或位于其中：保存时拒绝；升级前已保存的站点不再提供任何文件。
func TestStaticRootInsideConfigDir(t *testing.T) {
	l := fspermtest.New(t)
	for name, root := range map[string]string{
		"配置目录":     l.Conf,
		"配置目录内":    filepath.Join(l.Conf, "history"),
		"含 .. 的写法": filepath.Join(l.Media, "..", "1000", "docker", "gately"),
	} {
		for _, deflt := range []bool{false, true} {
			ls := staticListener(root, deflt)
			if err := ls.Validate(); err == nil || !strings.Contains(err.Error(), "配置目录") {
				t.Errorf("站点目录为 %s（%s，默认站点=%v）应被拒绝，实际 %v", name, root, deflt, err)
			}
		}
	}
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	h := &siteHandler{log: logs.Logger("t")}
	handler := h.newStatic(Site{Name: "漏", Enable: true, Type: TypeStatic, Root: l.Conf, ListDir: true})
	for _, p := range []string{"/", "/account.json", "/history/"} {
		if r := serveOnce(handler, p); r.code != 403 || strings.Contains(r.body, fspermtest.Secret) || strings.Contains(r.body, "account.json") {
			t.Fatalf("请求 %s 应返回 403 且不含目录内容: %d %s", p, r.code, r.body)
		}
	}
}

// 站点目录包含配置目录：可以保存、照常提供，配置目录这棵子树返回 404，目录列表中不出现。
func TestStaticRootContainingConfigDir(t *testing.T) {
	l := fspermtest.New(t)
	for _, deflt := range []bool{false, true} {
		ls := staticListener(l.Share, deflt)
		if err := ls.Validate(); err != nil {
			t.Fatalf("包含配置目录的站点目录应能保存: %v", err)
		}
	}
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	h := &siteHandler{log: logs.Logger("t")}
	for _, clean := range []bool{false, true} {
		handler := h.newStatic(Site{Name: "整盘", Enable: true, Type: TypeStatic, Root: l.Share, ListDir: true, CleanURLs: clean})
		for p, want := range l.VisibleFiles() {
			if r := serveOnce(handler, "/"+p); r.code != 200 || r.body != want {
				t.Errorf("%s 应照常提供: %d %s", p, r.code, r.body)
			}
		}
		for _, p := range append(l.HiddenFiles(), "1000/docker/gately/account", "1000/docker/gately/") {
			if r := serveOnce(handler, "/"+p); r.code == 200 || strings.Contains(r.body, fspermtest.Secret) || strings.Contains(r.body, "account.json") {
				t.Errorf("%s 不应提供（CleanURLs=%v）: %d %s", p, clean, r.code, r.body)
			}
		}
		for _, p := range l.HiddenDirs() {
			if r := serveOnce(handler, "/"+p+"/"); r.code == 200 || strings.Contains(r.body, "account.json") {
				t.Errorf("列出 %s 不应成功: %d %s", p, r.code, r.body)
			}
		}
		for dir, names := range l.Listings() {
			p := "/" + dir + "/"
			if dir == "" {
				p = "/"
			}
			r := serveOnce(handler, p)
			if r.code != 200 {
				t.Fatalf("列出 %s 失败: %d", p, r.code)
			}
			for name, want := range names {
				// 目录带结尾的 /，符号链接不带
				if got := strings.Contains(r.body, `href="`+name+`/"`) || strings.Contains(r.body, `href="`+name+`"`); got != want {
					t.Errorf("%s 的列表中 %s 出现=%v，期望 %v: %s", p, name, got, want, r.body)
				}
			}
		}
	}
	found := 0
	for _, e := range logs.Query(0, 0, 0, nil) {
		if strings.Contains(e.Message, "配置目录已自动隐藏") {
			found++
		}
	}
	if found == 0 {
		t.Fatal("应在日志中说明配置目录已自动隐藏")
	}
	l.Check(t)
}
