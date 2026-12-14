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
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/fsperm/fspermtest"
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
