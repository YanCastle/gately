package webservice

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wangwanjie/gately/internal/logbuf"
)

// textLocHandler 直接创建一条固定内容分路径规则的处理器。
func textLocHandler(t *testing.T, site Site, loc Location) http.Handler {
	t.Helper()
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	h := &siteHandler{site: site, log: logs.Logger("t")}
	return h.newTextLocation(loc)
}

func TestTextLocationValidate(t *testing.T) {
	base := func() Site {
		return Site{Enable: true, Domains: []string{"a.test"}, Type: TypeStatic, Root: t.TempDir()}
	}
	caseOK := func(name string, s Site, want int, wantCT string) {
		t.Helper()
		if err := s.validate(false); err != nil {
			t.Fatalf("%s 应通过: %v", name, err)
		}
		l := s.Locations[0]
		if l.StatusCode != want || l.ContentType != wantCT {
			t.Fatalf("%s 默认值异常: %d %q", name, l.StatusCode, l.ContentType)
		}
	}
	caseErr := func(name string, s Site, want string) {
		t.Helper()
		err := s.validate(false)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s 应报错 %q，实际 %v", name, want, err)
		}
	}

	s := base()
	s.Locations = []Location{{Prefix: "/8928229918.txt", Type: LocationText, Text: "7f407255927c6707baeeb4977fb71946"}}
	caseOK("默认状态码与 Content-Type", s, 200, "text/plain; charset=utf-8")

	s = base()
	s.Locations = []Location{{Prefix: "/robots.txt", Type: LocationText, Text: "", StatusCode: 204, ContentType: "application/json"}}
	caseOK("空内容与自定义状态码", s, 204, "application/json")

	s = base()
	s.Locations = []Location{{Prefix: "/x", Type: LocationText, StatusCode: 99}}
	caseErr("状态码过小", s, "状态码无效")

	s = base()
	s.Locations = []Location{{Prefix: "/x", Type: LocationText, StatusCode: 600}}
	caseErr("状态码过大", s, "状态码无效")
}

func TestTextLocationResponse(t *testing.T) {
	site := Site{Enable: true, Domains: []string{"*.page.test"}, Type: TypeStatic, Root: t.TempDir(),
		ResponseHeaders: []string{"X-Site-Header: site"}}
	h := textLocHandler(t, site, Location{
		Prefix:      "/verify",
		Type:        LocationText,
		Text:        "sub={1} path={path} token=7f407255927c6707baeeb4977fb71946",
		ContentType: "text/plain",
		StatusCode:  200,
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://abc.page.test/verify?a=1", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("响应异常: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if got := rec.Body.String(); got != "sub=abc path=/verify token=7f407255927c6707baeeb4977fb71946" {
		t.Fatalf("正文异常: %q", got)
	}
	if got := rec.Header().Get("X-Site-Header"); got != "site" {
		t.Fatalf("站点响应头未应用: %q", got)
	}

	h = textLocHandler(t, site, Location{Prefix: "/robots.txt", Type: LocationText, Text: "deny", StatusCode: 404, ContentType: "text/plain; charset=utf-8"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://abc.page.test/robots.txt", nil))
	if rec.Code != 404 || rec.Body.String() != "deny" {
		t.Fatalf("自定义状态码异常: %d %q", rec.Code, rec.Body.String())
	}

	h = textLocHandler(t, site, Location{Prefix: "/empty", Type: LocationText})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://abc.page.test/empty", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || rec.Body.Len() != 0 {
		t.Fatalf("空内容默认响应异常: %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
}

func TestTextLocationDispatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxy|" + r.URL.RequestURI()))
	}))
	t.Cleanup(backend.Close)
	staticRoot := t.TempDir()
	writeStaticFile(t, staticRoot, "asset.txt", "static-ok")

	l := Listener{
		Sites: []Site{{Enable: true, Domains: []string{"loc.test"}, Type: TypeProxy, Targets: []string{backend.URL},
			Locations: []Location{
				{Prefix: "/foo", Type: LocationText, Text: "foo-text", ContentType: "text/plain", StatusCode: 200},
				{Prefix: "/static", Type: LocationStatic, Root: staticRoot, StripPrefix: true},
				{Prefix: "/api", StripPrefix: true},
			}}},
		Default: Site{Enable: true, Type: TypeText, Text: "default", StatusCode: 404, ContentType: "text/plain"},
	}
	addr, _ := startRunner(t, l, nil, nil)
	c := noRedirect()

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/foo", "foo-text"},
		{"/foo/bar", "foo-text"},
		{"/foobar", "proxy|/foobar"},
		{"/static/asset.txt", "static-ok"},
		{"/api/x", "proxy|/x"},
	} {
		_, body := get(t, c, addr, "loc.test", tc.path, nil)
		if body != tc.want {
			t.Fatalf("路径 %s: got %q want %q", tc.path, body, tc.want)
		}
	}
}
