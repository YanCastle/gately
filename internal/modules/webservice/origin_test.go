package webservice

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wangwanjie/gately/internal/crud"
)

func TestOriginConfigNormalize(t *testing.T) {
	s := Site{
		Enable: true, Domains: []string{"a.test"}, Type: TypeStatic, Root: t.TempDir(),
		OriginConfigs: []OriginConfig{
			{Name: "主源", Scheme: "HTTPS", Server: "Origin.Example.COM:8443", BasePath: "files/", Domain: " CDN.Example.COM ", RequestHeaders: []string{" X-Origin: yes "}, UpstreamProxy: "direct", Timeout: 5},
			{Name: "URL 源", Server: "http://127.0.0.1:9000/assets"},
			{Name: "IPv6", Scheme: "http", Server: "[2001:db8::1]:8080"},
		},
	}
	if err := s.validate(false); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(s.OriginConfigs) != 3 || s.OriginConfigs[0].Key == "" || s.OriginConfigs[0].Key == s.OriginConfigs[1].Key {
		t.Fatalf("回源配置应分配唯一 key: %+v", s.OriginConfigs)
	}
	o := s.OriginConfigs[0]
	if o.Scheme != "https" || o.Server != "origin.example.com:8443" || o.BasePath != "/files" || o.Domain != "cdn.example.com" || o.UpstreamProxy != "" {
		t.Fatalf("规范化结果不对: %+v", o)
	}
	if o.RequestHeaders[0] != "X-Origin: yes" || o.Name != "主源" {
		t.Fatalf("请求头或名称未规范化: %+v", o)
	}
	if u := s.OriginConfigs[1]; u.Scheme != "http" || u.Server != "127.0.0.1:9000" || u.BasePath != "/assets" || u.Name != "URL 源" {
		t.Fatalf("完整地址解析不对: %+v", u)
	}
	if v6 := s.OriginConfigs[2]; v6.Server != "[2001:db8::1]:8080" {
		t.Fatalf("IPv6 地址规范化不对: %+v", v6)
	}

	bad := []OriginConfig{
		{Scheme: "ftp", Server: "origin.example.com"},
		{Server: ""},
		{Server: "127.0.0.1:0"},
		{Server: "origin.example.com", Domain: "bad domain"},
		{Server: "origin.example.com", Timeout: maxOriginTimeout + 1},
		{Server: "origin.example.com", RequestHeaders: []string{"bad header"}},
		{Server: "origin.example.com", UpstreamProxy: "ftp://proxy:21"},
	}
	for i, cfg := range bad {
		if err := cfg.normalize(); err == nil {
			t.Errorf("第 %d 条非法回源配置应被拒绝: %+v", i, cfg)
		}
	}
}

func TestOriginReferencesValidation(t *testing.T) {
	root := t.TempDir()
	base := Site{Enable: true, Domains: []string{"a.test"}, Type: TypeStatic, Root: root}
	s := base
	s.Origin = "missing"
	if err := s.validate(false); err == nil {
		t.Fatal("静态站点引用不存在的回源配置应报错")
	}
	s = base
	s.OriginConfigs = []OriginConfig{{Key: "origin1", Name: "源", Server: "127.0.0.1:8080"}}
	s.Origin = "origin1"
	if err := s.validate(false); err != nil {
		t.Fatalf("引用存在的回源配置应通过: %v", err)
	}
	s = base
	s.OriginConfigs = []OriginConfig{{Name: "源", Server: "127.0.0.1:8080"}}
	s.Locations = []Location{{Prefix: "/files", Type: LocationStatic, Root: root, Origin: "o1"}}
	if err := s.validate(false); err != nil {
		t.Fatalf("自动分配 key 后静态分路径应能引用: %v", err)
	}
	s = base
	s.Locations = []Location{{Prefix: "/files", Type: LocationStatic, Root: root, Origin: "missing"}}
	if err := s.validate(false); err == nil {
		t.Fatal("静态分路径引用不存在的回源配置应报错")
	}
}

// originTestServer 记录请求并返回 pathBodies 中的内容；未命中返回 404。
func originTestServer(t *testing.T, pathBodies map[string]string) (*httptest.Server, *atomic.Int64, *[]*http.Request) {
	t.Helper()
	var hits atomic.Int64
	var reqs []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		reqs = append(reqs, r.Clone(r.Context()))
		body, ok := pathBodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, &reqs
}

func originServerField(srv *httptest.Server) string {
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestStaticOriginFetchAndCache(t *testing.T) {
	srv, hits, reqs := originTestServer(t, map[string]string{
		"/files/css/app.css":     "body-css",
		"/files/guide.html":      "body-guide",
		"/files/index.html":      "body-spa",
		"/files/docs/index.html": "body-docs",
	})
	root := t.TempDir()
	site := Site{
		Name: "源站", Enable: true, Domains: []string{"s.test"}, Type: TypeStatic, Root: root, CleanURLs: true, SPAFallback: true,
		Origin: "o1",
		OriginConfigs: []OriginConfig{{
			Key: "o1", Name: "主源", Scheme: "http", Server: originServerField(srv), BasePath: "/files",
			Domain: "origin.test", RequestHeaders: []string{"X-Origin: yes"}, Timeout: 5,
		}},
	}
	h := &siteHandler{errPage: nil}
	handler := h.newStatic(site)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/css/app.css?v=1", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "body-css" {
		t.Fatalf("回源文件应直接返回: %d %q", rec.Code, rec.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "css", "app.css")); err != nil || string(got) != "body-css" {
		t.Fatalf("回源文件应保存到本地对应路径: %q %v", got, err)
	}
	if len(*reqs) != 1 {
		t.Fatalf("应只回源一次，实际 %d", len(*reqs))
	}
	originReq := (*reqs)[0]
	if originReq.Host != "origin.test" || originReq.URL.Path != "/files/css/app.css" || originReq.URL.RawQuery != "v=1" || originReq.Header.Get("X-Origin") != "yes" {
		t.Fatalf("回源请求参数不对: Host=%q Path=%q Query=%q Header=%q", originReq.Host, originReq.URL.Path, originReq.URL.RawQuery, originReq.Header.Get("X-Origin"))
	}

	// 再次请求直接使用本地文件，不再访问源站
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/css/app.css", nil))
	if rec.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("本地已有文件不应再回源: code=%d hits=%d", rec.Code, hits.Load())
	}

	// 请求前本地已存在同名文件时不访问源站
	localBody := "local-file"
	if err := os.WriteFile(filepath.Join(root, "local.txt"), []byte(localBody), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/local.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != localBody || hits.Load() != 1 {
		t.Fatalf("本地已有文件应直接使用: code=%d body=%q hits=%d", rec.Code, rec.Body.String(), hits.Load())
	}

	// CleanURLs：/guide 回源 /files/guide.html 并保存
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/guide", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "body-guide" {
		t.Fatalf("CleanURLs 回源失败: %d %q", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "guide.html")); err != nil {
		t.Fatalf("CleanURLs 回源文件应保存为 guide.html: %v", err)
	}

	// 目录请求取 index.html
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/docs/", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "body-docs" {
		t.Fatalf("目录 index.html 回源失败: %d %q", rec.Code, rec.Body.String())
	}

	// SPA 回退：不存在的无扩展名路径以源站 index.html 兜底
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/user/john", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "body-spa" {
		t.Fatalf("SPA 回退回源失败: %d %q", rec.Code, rec.Body.String())
	}

	// 源站 404 时保持 404，不写入本地文件
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing.txt", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("源站 404 应返回 404，实际 %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(root, "missing.txt")); !os.IsNotExist(err) {
		t.Fatalf("源站 404 不应写入本地文件: %v", err)
	}
}

func TestStaticOriginErrorsAndMethods(t *testing.T) {
	srv, hits, _ := originTestServer(t, map[string]string{"/ok.txt": "ok"})
	root := t.TempDir()
	origin := OriginConfig{Key: "o1", Name: "源", Scheme: "http", Server: originServerField(srv), Timeout: 5}
	site := Site{Enable: true, Domains: []string{"s.test"}, Type: TypeStatic, Root: root, Origin: "o1", OriginConfigs: []OriginConfig{origin}}
	h := &siteHandler{errPage: nil}
	handler := h.newStatic(site)

	// POST 不触发回源
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ok.txt", strings.NewReader("x")))
	if hits.Load() != 0 {
		t.Fatalf("POST 不应回源: hits=%d", hits.Load())
	}

	// 源站 500 返回 502
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srvFail.Close()
	handler3 := h.newStatic(Site{Enable: true, Domains: []string{"s.test"}, Type: TypeStatic, Root: root, Origin: "o1", OriginConfigs: []OriginConfig{{Key: "o1", Scheme: "http", Server: originServerField(srvFail), Timeout: 5}}})
	rec = httptest.NewRecorder()
	handler3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom.txt", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("源站 500 应返回 502，实际 %d", rec.Code)
	}
}

func TestOriginFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start.txt":
			http.Redirect(w, r, "/final.txt", http.StatusFound)
		case "/final.txt":
			_, _ = io.WriteString(w, "redirected")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	h := &siteHandler{errPage: nil}
	base := Site{Enable: true, Domains: []string{"s.test"}, Type: TypeStatic, Root: root, Origin: "o1"}
	base.OriginConfigs = []OriginConfig{{Key: "o1", Scheme: "http", Server: originServerField(srv), Timeout: 5}}
	rec := httptest.NewRecorder()
	h.newStatic(base).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/start.txt", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("未开启跟随重定向时 302 应返回 502，实际 %d", rec.Code)
	}
	follow := base
	follow.OriginConfigs = []OriginConfig{{Key: "o1", Scheme: "http", Server: originServerField(srv), Timeout: 5, FollowRedirects: true}}
	rec = httptest.NewRecorder()
	h.newStatic(follow).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/start.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "redirected" {
		t.Fatalf("开启跟随重定向后应取得最终文件: %d %q", rec.Code, rec.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "start.txt")); err != nil || string(got) != "redirected" {
		t.Fatalf("重定向后的内容应保存到原请求对应路径: %q %v", got, err)
	}
}

func TestStaticLocationOriginStripPrefix(t *testing.T) {
	srv, _, reqs := originTestServer(t, map[string]string{"/lib/a.js": "js-body"})
	root := t.TempDir()
	site := Site{
		Enable: true, Domains: []string{"s.test"}, Type: TypeStatic, Root: t.TempDir(),
		OriginConfigs: []OriginConfig{{Key: "o1", Scheme: "http", Server: originServerField(srv), Timeout: 5}},
	}
	h := &siteHandler{site: site, errPage: nil}
	inner := h.newStaticLocation(Location{Prefix: "/static", Type: LocationStatic, Root: root, StripPrefix: true, Origin: "o1"})
	// 外层 siteHandler 分路径分发会去掉 /static 前缀，这里直接验证静态规则使用去掉前缀后的路径
	strip := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Path = strings.TrimPrefix(r.URL.Path, "/static")
		inner.ServeHTTP(w, r2)
	})
	rec := httptest.NewRecorder()
	strip.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/lib/a.js", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "js-body" {
		t.Fatalf("静态分路径回源失败: %d %q", rec.Code, rec.Body.String())
	}
	if len(*reqs) != 1 || (*reqs)[0].URL.Path != "/lib/a.js" {
		t.Fatalf("静态分路径回源地址不对: %+v", *reqs)
	}
	if got, err := os.ReadFile(filepath.Join(root, "lib", "a.js")); err != nil || string(got) != "js-body" {
		t.Fatalf("静态分路径回源文件应保存到 Root: %q %v", got, err)
	}
}

func TestOriginProxyMasking(t *testing.T) {
	l := Listener{Sites: []Site{{
		Key: "s1",
		OriginConfigs: []OriginConfig{{
			Key: "o1", Server: "origin.example.com", UpstreamProxy: "http://user:secret@proxy.example.com:8080",
		}},
	}}}
	masked := maskListenerUsers(l)
	if strings.Contains(masked.Sites[0].OriginConfigs[0].UpstreamProxy, "secret") {
		t.Fatalf("回源代理密码应被掩码: %q", masked.Sites[0].OriginConfigs[0].UpstreamProxy)
	}
	if !strings.Contains(masked.Sites[0].OriginConfigs[0].UpstreamProxy, crud.SecretMask) {
		t.Fatalf("回源代理密码应显示为掩码: %q", masked.Sites[0].OriginConfigs[0].UpstreamProxy)
	}
	if l.Sites[0].OriginConfigs[0].UpstreamProxy != "http://user:secret@proxy.example.com:8080" {
		t.Fatalf("掩码不应修改原配置: %q", l.Sites[0].OriginConfigs[0].UpstreamProxy)
	}
}

func TestOriginProxyRestoreMasked(t *testing.T) {
	m := &Module{cfg: fileConfig{
		Listeners: []Listener{{
			Key: "l1",
			Sites: []Site{{
				Key:           "s1",
				OriginConfigs: []OriginConfig{{Key: "o1", Server: "origin.example.com", UpstreamProxy: "http://user:secret@proxy.example.com:8080"}},
			}},
		}},
	}}
	masked := maskOriginConfigs(m.cfg.Listeners[0].Sites[0].OriginConfigs)
	if err := m.restoreOriginProxies(&Site{Key: "s1", OriginConfigs: masked}, nil); err != nil {
		t.Fatalf("恢复回源代理密码失败: %v", err)
	}
	if got := masked[0].UpstreamProxy; got != "http://user:secret@proxy.example.com:8080" {
		t.Fatalf("恢复后的回源代理地址不对: %q", got)
	}
}
