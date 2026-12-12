package webservice

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wangwanjie/gately/internal/logbuf"
)

// writeFile 在目录中创建文件（含上级目录）。
func writeStaticFile(t *testing.T, root, name, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// staticLocHandler 直接创建一条静态文件分路径规则的处理器。
func staticLocHandler(t *testing.T, site Site, loc Location) http.Handler {
	t.Helper()
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	h := &siteHandler{site: site, log: logs.Logger("t")}
	return h.newStaticLocation(loc)
}

// TestStaticLocationValidate 覆盖保存校验：静态规则的目录、类型，以及静态文件站点中的反向代理规则必须自带后端。
func TestStaticLocationValidate(t *testing.T) {
	root := t.TempDir()
	base := func() Site {
		return Site{Enable: true, Domains: []string{"a.test"}, Type: TypeStatic, Root: root}
	}
	caseOK := func(name string, s Site) {
		t.Helper()
		if err := s.validate(false); err != nil {
			t.Errorf("%s 应通过: %v", name, err)
		}
	}
	caseErr := func(name string, s Site, want string) {
		t.Helper()
		err := s.validate(false)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s 应报错 %q，实际 %v", name, err, want)
		}
	}

	// 静态文件站点：静态规则、反向代理规则都可以
	s := base()
	s.Locations = []Location{{Prefix: "/assets/", Type: LocationStatic, Root: t.TempDir(), StripPrefix: true}}
	caseOK("静态站点 + 静态规则", s)
	s = base()
	s.Locations = []Location{{Prefix: "/api/", Targets: []string{"http://127.0.0.1:1"}}}
	caseOK("静态站点 + 自带后端的反向代理规则", s)
	s = base()
	s.Locations = []Location{{Prefix: "/api/"}}
	caseErr("静态站点的反向代理规则缺少后端", s, "没有可沿用的站点后端")

	// 反向代理站点：静态规则可用，反向代理规则仍可沿用站点后端
	s = Site{Enable: true, Domains: []string{"b.test"}, Type: TypeProxy, Targets: []string{"http://127.0.0.1:1"}}
	s.Locations = []Location{{Prefix: "/static/", Type: LocationStatic, Root: t.TempDir()}, {Prefix: "/api/", StripPrefix: true}}
	caseOK("反向代理站点 + 静态规则 + 沿用后端", s)

	// 目录必须为绝对路径，类型必须可识别
	s = base()
	s.Locations = []Location{{Prefix: "/x/", Type: LocationStatic, Root: "relative/dir"}}
	caseErr("相对目录", s, "绝对路径")
	s = base()
	s.Locations = []Location{{Prefix: "/x/", Type: "bogus"}}
	caseErr("未知类型", s, "无效")
	s = base()
	s.Locations = []Location{{Prefix: "/x/", Type: LocationStatic, Root: t.TempDir(), NotFoundPage: "../secret"}}
	caseErr("404 页面越出目录", s, "相对路径")

	// 断开连接等站点不支持分路径规则
	s = Site{Enable: true, Domains: []string{"c.test"}, Type: TypeClose}
	s.Locations = []Location{{Prefix: "/x/", Type: LocationStatic, Root: t.TempDir()}}
	// 断开连接站点在 validate 中直接返回，分路径规则不校验、不生效
	caseOK("断开连接站点忽略分路径规则", s)
}

// TestStaticLocationDispatch 覆盖反向代理站点中静态规则的分流：alias（去前缀）、root（原样路径）、
// 目录跳转、未命中规则时仍走站点后端，以及最长前缀优先。
func TestStaticLocationDispatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("main|" + r.URL.RequestURI()))
	}))
	t.Cleanup(backend.Close)
	aliasRoot, rootRoot := t.TempDir(), t.TempDir()
	writeStaticFile(t, aliasRoot, "a.txt", "alias-a")
	writeStaticFile(t, aliasRoot, "index.html", "alias-index")
	writeStaticFile(t, aliasRoot, "sub/x.txt", "alias-sub")
	writeStaticFile(t, rootRoot, "docs/index.html", "root-docs")
	writeStaticFile(t, rootRoot, "docs/deep.txt", "root-deep")

	l := Listener{Sites: []Site{{
		Enable: true, Domains: []string{"mix.test"}, Targets: []string{backend.URL},
		Locations: []Location{
			// 去掉前缀后查找：/files/a.txt → <aliasRoot>/a.txt（nginx 的 alias）
			{Prefix: "/files/", Type: LocationStatic, Root: aliasRoot, StripPrefix: true},
			// 完整路径查找：/docs/deep.txt → <rootRoot>/docs/deep.txt（nginx 的 root）
			{Prefix: "/docs/", Type: LocationStatic, Root: rootRoot},
			// 更长的前缀优先
			{Prefix: "/docs/docs/deep.txt", Targets: []string{backend.URL}},
		},
	}}}
	addr, _ := startRunner(t, l, nil, nil)
	cases := []struct {
		path, want string
		code       int
	}{
		{"/files/a.txt", "alias-a", 200},
		{"/files/", "alias-index", 200},
		{"/files/sub/x.txt", "alias-sub", 200},
		{"/docs/index.html", "root-docs", 200},
		{"/docs/deep.txt", "root-deep", 200},
		{"/docs/docs/deep.txt", "main|/docs/docs/deep.txt", 200},
		{"/other", "main|/other", 200},
		{"/files/missing.txt", "", 404},
	}
	for _, c := range cases {
		resp, body := get(t, http.DefaultClient, addr, "mix.test", c.path, nil)
		if resp.StatusCode != c.code || (c.code == 200 && body != c.want) {
			t.Errorf("%s 得到 %d %q，期望 %d %q", c.path, resp.StatusCode, body, c.code, c.want)
		}
	}
	// 不带斜杠的目录：跳转到带斜杠的地址，Location 相对当前路径，浏览器仍停在原前缀下
	resp, _ := get(t, noRedirect(), addr, "mix.test", "/files/sub", nil)
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "sub/" {
		t.Errorf("目录跳转错误: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestStaticLocationRootOfProxySite 覆盖反向代理站点把根路径交给静态目录、更长的前缀仍反代到后端。
func TestStaticLocationRootOfProxySite(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api|" + r.URL.RequestURI()))
	}))
	t.Cleanup(backend.Close)
	root := t.TempDir()
	writeStaticFile(t, root, "index.html", "root-index")
	writeStaticFile(t, root, "about.html", "root-about")
	l := Listener{Sites: []Site{{
		Enable: true, Domains: []string{"root.test"}, Targets: []string{backend.URL},
		Locations: []Location{
			{Prefix: "/", Type: LocationStatic, Root: root},
			{Prefix: "/api/", Targets: []string{backend.URL}},
		},
	}}}
	addr, _ := startRunner(t, l, nil, nil)
	for path, want := range map[string]string{
		"/": "root-index", "/about.html": "root-about", "/api/hello": "api|/api/hello",
	} {
		if _, body := get(t, http.DefaultClient, addr, "root.test", path, nil); body != want {
			t.Errorf("%s 得到 %q，期望 %q", path, body, want)
		}
	}
}

// TestStaticSiteProxyLocation 覆盖静态文件站点把某个路径反代到后端，其余路径仍提供站点目录。
func TestStaticSiteProxyLocation(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api|" + r.URL.RequestURI()))
	}))
	t.Cleanup(backend.Close)
	root := t.TempDir()
	writeStaticFile(t, root, "index.html", "site-index")
	writeStaticFile(t, root, "app.js", "site-js")
	l := Listener{Sites: []Site{{
		Enable: true, Domains: []string{"spa.test"}, Type: TypeStatic, Root: root,
		Locations: []Location{{Prefix: "/api/", Targets: []string{backend.URL}}},
	}}}
	addr, _ := startRunner(t, l, nil, nil)
	for path, want := range map[string]string{
		"/": "site-index", "/app.js": "site-js", "/api/hello": "api|/api/hello",
	} {
		if _, body := get(t, http.DefaultClient, addr, "spa.test", path, nil); body != want {
			t.Errorf("%s 得到 %q，期望 %q", path, body, want)
		}
	}
}

// TestStaticLocationOptions 覆盖每条静态规则自己的目录列表、无扩展名地址、单页应用回退与 404 页面。
func TestStaticLocationOptions(t *testing.T) {
	root := t.TempDir()
	writeStaticFile(t, root, "index.html", "spa-index")
	writeStaticFile(t, root, "guide.html", "guide")
	writeStaticFile(t, root, "404.html", "custom-404")
	writeStaticFile(t, root, "dir/x.txt", "dir-x")
	site := Site{Enable: true, Domains: []string{"o.test"}, Type: TypeProxy, Targets: []string{"http://127.0.0.1:1"}}
	newLoc := func(edit func(*Location)) http.Handler {
		loc := Location{Prefix: "/app/", Type: LocationStatic, Root: root, StripPrefix: true}
		edit(&loc)
		return staticLocHandler(t, site, loc)
	}
	// 单页应用回退：前端路由返回 index.html，缺失的静态资源仍为 404
	spa := newLoc(func(l *Location) { l.SPAFallback = true })
	if r := serveOnce(spa, "/app/u/john.doe"); r.code != 200 || r.body != "spa-index" {
		t.Errorf("单页应用回退: %d %q", r.code, r.body)
	}
	if r := serveOnce(spa, "/app/missing.js"); r.code != 404 {
		t.Errorf("缺失的静态资源应为 404: %d", r.code)
	}
	// 无扩展名地址
	clean := newLoc(func(l *Location) { l.CleanURLs = true })
	if r := serveOnce(clean, "/app/guide"); r.code != 200 || r.body != "guide" {
		t.Errorf("无扩展名地址: %d %q", r.code, r.body)
	}
	// 404 页面
	nf := newLoc(func(l *Location) { l.NotFoundPage = "404.html" })
	if r := serveOnce(nf, "/app/nope"); r.code != 404 || r.body != "custom-404" {
		t.Errorf("404 页面: %d %q", r.code, r.body)
	}
	// 目录列表
	list := newLoc(func(l *Location) { l.ListDir = true })
	if r := serveOnce(list, "/app/dir/"); r.code != 200 || !strings.Contains(r.body, "x.txt") {
		t.Errorf("目录列表: %d %q", r.code, r.body)
	}
	// 未开启目录列表且没有 index.html 时为 404
	noList := newLoc(func(l *Location) {})
	if r := serveOnce(noList, "/app/dir/"); r.code != 404 {
		t.Errorf("未开启目录列表应为 404: %d", r.code)
	}
}

// TestStaticLocationUserRoute 覆盖按用户分流：静态规则与用户无关，命中规则的用户仍拿到静态文件。
func TestStaticLocationUserRoute(t *testing.T) {
	main, admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("main|" + r.URL.Path))
	})), httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("admin|" + r.URL.Path))
	}))
	t.Cleanup(main.Close)
	t.Cleanup(admin.Close)
	root := t.TempDir()
	writeStaticFile(t, root, "a.txt", "asset-a")
	l := Listener{Sites: []Site{{
		Enable: true, Domains: []string{"u.test"}, Targets: []string{main.URL},
		BasicAuth: true, Users: []string{"admin:pw", "bob:pw"},
		Locations:  []Location{{Prefix: "/assets/", Type: LocationStatic, Root: root, StripPrefix: true}},
		UserRoutes: []UserRoute{{Users: []string{"admin"}, Targets: []string{admin.URL}}},
	}}}
	addr, _ := startRunner(t, l, nil, nil)
	if _, body := get(t, http.DefaultClient, addr, "u.test", "/assets/a.txt", basicHeader("admin", "pw")); body != "asset-a" {
		t.Errorf("管理员访问静态路径得到 %q，期望 asset-a", body)
	}
	if _, body := get(t, http.DefaultClient, addr, "u.test", "/other", basicHeader("admin", "pw")); body != "admin|/other" {
		t.Errorf("管理员访问其他路径得到 %q，期望 admin|/other", body)
	}
	if _, body := get(t, http.DefaultClient, addr, "u.test", "/other", basicHeader("bob", "pw")); body != "main|/other" {
		t.Errorf("普通用户访问其他路径得到 %q，期望 main|/other", body)
	}
}

// TestStaticLocationHeaders 覆盖静态规则沿用站点的响应头，路径请求头与后端设置对静态规则不生效。
func TestStaticLocationHeaders(t *testing.T) {
	root := t.TempDir()
	writeStaticFile(t, root, "a.txt", "a")
	site := Site{Enable: true, Domains: []string{"h.test"}, Type: TypeProxy, Targets: []string{"http://127.0.0.1:1"},
		ResponseHeaders: []string{"X-Site: 1"}}
	loc := Location{Prefix: "/s/", Type: LocationStatic, Root: root, StripPrefix: true,
		Targets: []string{"http://127.0.0.1:1"}, RequestHeaders: []string{"X-Loc: 1"}}
	h := staticLocHandler(t, site, loc)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/s/a.txt", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "a" || rec.Header().Get("X-Site") != "1" {
		t.Fatalf("静态规则响应错误: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// 静态规则不把请求头发给任何人，也不访问后端；这里只确认请求本身正常返回
	if rec.Header().Get("X-Loc") != "" {
		t.Errorf("静态规则不应写出路径请求头: %v", rec.Header())
	}
}

// TestStaticLocationTrailingPath 覆盖 alias 模式下前缀本身与带结尾斜杠的请求：前缀本身跳转到带斜杠的地址
// （页面里的相对链接因此以目录为基准），带斜杠的请求返回目录根。
func TestStaticLocationTrailingPath(t *testing.T) {
	root := t.TempDir()
	writeStaticFile(t, root, "index.html", "alias-root-index")
	site := Site{Enable: true, Domains: []string{"t.test"}, Type: TypeProxy, Targets: []string{"http://127.0.0.1:1"}}
	h := staticLocHandler(t, site, Location{Prefix: "/s/", Type: LocationStatic, Root: root, StripPrefix: true})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/s?x=1", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/s/?x=1" {
		t.Errorf("/s 应跳转到 /s/：%d %q", rec.Code, rec.Header().Get("Location"))
	}
	u := &url.URL{Path: "/s/"}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/", nil)
	req.URL = u
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "alias-root-index" {
		t.Errorf("/s/ 得到 %d %q", rec.Code, rec.Body.String())
	}
}
