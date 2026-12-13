package webservice

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// billingTest 调用连接测试接口。
func billingTest(t *testing.T, m *Module, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/webservice/settings/billing/test", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	m.handleBillingTest(w, req)
	return w.Code, w.Body.String()
}

// fakeOO 起一个假的 OpenObserve 摄入接口，记录收到的路径与解压后的记录内容。
func fakeOO(t *testing.T, status int, respBody string) (*httptest.Server, *string, *[]byte) {
	t.Helper()
	var path string
	var payload []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if zr, err := gzip.NewReader(r.Body); err == nil {
			payload, _ = io.ReadAll(zr)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	return srv, &path, &payload
}

// 连接测试把一条 gately-test 记录写进配置的流，成功后返回请求号。
func TestBillingTestSuccess(t *testing.T) {
	srv, path, payload := fakeOO(t, http.StatusOK, `{"code":200}`)
	m := newBillingTestModule(t)
	putSettings(t, m, `{"billing":{"enable":true,"url":"http://127.0.0.1:1","org":"default","stream":"bill","user":"u","password":"secret"}}`)

	// 请求里省略密码时沿用已保存的密码
	code, body := billingTest(t, m, `{"url":"`+srv.URL+`","org":"default","stream":"bill","user":"u"}`)
	if code != http.StatusOK {
		t.Fatalf("测试应成功（%d）: %s", code, body)
	}
	if *path != "/api/default/bill/_json" {
		t.Errorf("写入路径不对: %s", *path)
	}
	if !bytes.Contains(*payload, []byte(`"site":"gately-test"`)) || !bytes.Contains(*payload, []byte(`"request_id":"test-`)) {
		t.Errorf("测试记录内容不对: %s", *payload)
	}
	if !strings.Contains(body, `"ok":true`) {
		t.Errorf("响应应包含 ok:true: %s", body)
	}
}

// 各类失败都要给出能照着排查的说明，而不是只说“失败”。
func TestBillingTestErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"认证失败", http.StatusUnauthorized, `{"code":401,"message":"token invalid"}`, "认证失败"},
		{"组织不存在", http.StatusNotFound, `{"code":404,"message":"organization not found"}`, "组织或流不存在"},
		{"拒绝记录", http.StatusBadRequest, `{"code":400,"message":"field timestamp invalid"}`, "field timestamp invalid"},
		{"服务端错误", http.StatusBadGateway, "bad gateway", "bad gateway"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, _, _ := fakeOO(t, c.status, c.body)
			m := newBillingTestModule(t)
			code, body := billingTest(t, m, `{"enable":true,"url":"`+srv.URL+`","org":"default","stream":"bill","user":"u","password":"p"}`)
			if code != http.StatusBadGateway {
				t.Fatalf("失败应返回 502（%d）: %s", code, body)
			}
			if !strings.Contains(body, c.want) {
				t.Errorf("错误说明应包含 %q: %s", c.want, body)
			}
		})
	}
}

// 地址非法或连不上时也要给出说明。
func TestBillingTestUnreachable(t *testing.T) {
	m := newBillingTestModule(t)
	code, body := billingTest(t, m, `{"enable":true,"url":"ftp://example.com","org":"default","stream":"bill"}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "http(s)") {
		t.Fatalf("非法地址应返回 400 并说明原因（%d）: %s", code, body)
	}
	// 端口 1 上没有服务，连接会被拒绝
	code, body = billingTest(t, m, `{"enable":true,"url":"http://127.0.0.1:1","org":"default","stream":"bill"}`)
	if code != http.StatusBadGateway || !strings.Contains(body, "连接 OpenObserve 失败") {
		t.Fatalf("连接失败应返回 502 并说明原因（%d）: %s", code, body)
	}
}

// 状态接口给出站点数（没有站点开启时说明不会有数据）与导出器计数。
func TestBillingStatusHandler(t *testing.T) {
	m := newBillingTestModule(t)
	putSettings(t, m, `{"billing":{"enable":true,"url":"http://127.0.0.1:1","org":"default","stream":"bill"}}`)
	m.cfg.Listeners = []Listener{{
		Key: "l1",
		Sites: []Site{
			{Key: "a", BillingLog: true},
			{Key: "b"},
		},
	}}
	req := httptest.NewRequest(http.MethodGet, "/api/webservice/settings/billing/status", nil)
	w := httptest.NewRecorder()
	m.handleBillingStatus(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("状态接口应返回 200（%d）: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{`"enabled":true`, `"sites":1`, `"stream":"bill"`} {
		if !strings.Contains(body, want) {
			t.Errorf("状态响应应包含 %s: %s", want, body)
		}
	}
}
