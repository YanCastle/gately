package webservice

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/telemetry"
)

// ooEnv 是集成测试用的 OpenObserve 连接参数，全部来自环境变量：
// GATELY_OO_URL、GATELY_OO_ORG（默认 default）、GATELY_OO_STREAM（默认 gately_web_billing_it）、
// GATELY_OO_USER、GATELY_OO_PASSWORD。没有配置时跳过，普通跑测试不依赖真实的 OpenObserve。
type ooEnv struct {
	URL      string
	Org      string
	Stream   string
	User     string
	Password string
}

func loadOOEnv(t *testing.T) ooEnv {
	t.Helper()
	e := ooEnv{
		URL:      strings.TrimRight(strings.TrimSpace(os.Getenv("GATELY_OO_URL")), "/"),
		Org:      envOr("GATELY_OO_ORG", "default"),
		Stream:   envOr("GATELY_OO_STREAM", "gately_web_billing_it"),
		User:     os.Getenv("GATELY_OO_USER"),
		Password: os.Getenv("GATELY_OO_PASSWORD"),
	}
	if e.URL == "" || e.User == "" || e.Password == "" {
		t.Skip("未设置 GATELY_OO_URL / GATELY_OO_USER / GATELY_OO_PASSWORD，跳过 OpenObserve 集成测试")
	}
	return e
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// do 以管理员凭据访问 OpenObserve 的接口。
func (e ooEnv) do(t *testing.T, method, path string, body []byte) (int, []byte, error) {
	t.Helper()
	req, err := http.NewRequest(method, e.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(e.User, e.Password)
	resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, out, nil
}

// search 按 SQL 查询流，返回命中记录。
// 流还没有数据时 OpenObserve 会返回 "Search stream not found"，这时返回 ok=false 由调用方重试。
func (e ooEnv) search(t *testing.T, sql string) ([]map[string]any, bool) {
	t.Helper()
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"query": map[string]any{
			"sql":        sql,
			"start_time": now.Add(-30 * time.Minute).UnixMicro(),
			"end_time":   now.Add(2 * time.Minute).UnixMicro(),
			"from":       0,
			"size":       20,
		},
		"search_type": "ui",
	})
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	code, body, err := e.do(t, http.MethodPost, "/api/"+e.Org+"/_search?type=logs", payload)
	t.Logf("查询耗时 %s，状态 %d", time.Since(began).Round(time.Millisecond), code)
	if err != nil {
		t.Logf("查询失败，稍后重试: %v", err)
		return nil, false
	}
	if code != http.StatusOK {
		t.Logf("查询暂不可用（%d）: %s", code, strings.TrimSpace(string(body)))
		return nil, false
	}
	var res struct {
		Hits  []map[string]any `json:"hits"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Logf("解析查询结果失败: %v（%s）", err, body)
		return nil, false
	}
	return res.Hits, true
}

// waitFor 轮询查询，直到命中数达到 want 或超时；OpenObserve 摄入有秒级延迟。
func (e ooEnv) waitFor(t *testing.T, sql string, want int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(150 * time.Second)
	for {
		hits, ok := e.search(t, sql)
		if ok && len(hits) >= want {
			return hits
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 %d 条记录超时，只查到 %d 条（SQL: %s）", want, len(hits), sql)
		}
		time.Sleep(700 * time.Millisecond)
	}
}

// startOOSink 把模块的计费导出器指向真实的 OpenObserve，测试结束后停止，返回带本次专用流的参数。
// 每个用例用独立的流（前缀加随机后缀）：OpenObserve 删除流是异步的，共用流会让相邻用例互相干扰。
func startOOSink(t *testing.T, e ooEnv) ooEnv {
	t.Helper()
	e.Stream = e.Stream + "_" + telemetry.NewRequestID()[:8]
	t.Logf("本次写入流: %s", e.Stream)
	sink := telemetry.NewExporter(telemetry.SinkConfig{
		URL: e.URL, Org: e.Org, Stream: e.Stream, User: e.User, Password: e.Password,
		BatchSize: 10, Interval: 200 * time.Millisecond,
	})
	sink.Start(context.Background())
	billingSink.Store(sink)
	t.Cleanup(func() {
		billingSink.Store(nil)
		sink.Stop()
		if sent, failed, dropped := sink.Stats(); sent+failed+dropped > 0 {
			t.Logf("导出统计: sent=%d failed=%d dropped=%d", sent, failed, dropped)
		}
		// 设置 GATELY_OO_CLEANUP=1 时删除测试流，方便重复跑；默认保留现场供查看
		if os.Getenv("GATELY_OO_CLEANUP") == "1" {
			code, body, err := e.do(t, http.MethodDelete, "/api/"+e.Org+"/streams/"+e.Stream, nil)
			if err != nil {
				t.Logf("清理测试流 %s 失败（不影响结论）: %v", e.Stream, err)
				return
			}
			t.Logf("清理测试流 %s: %d %s", e.Stream, code, strings.TrimSpace(string(body)))
		}
	})
	return e
}

// TestBillingOpenObserve 走完整链路：真实请求 → 计费采集 → 导出器 → OpenObserve → 查询回读。
// 需要真实的 OpenObserve，未配置环境变量时跳过：
//
//	GATELY_OO_URL=http://10.0.1.1:5080 GATELY_OO_USER=... GATELY_OO_PASSWORD=... \
//	  go test ./internal/modules/webservice/ -run TestBillingOpenObserve -count=1 -v
func TestBillingOpenObserve(t *testing.T) {
	e := loadOOEnv(t)
	e = startOOSink(t, e)

	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	body := strings.Repeat("计费日志-", 400)
	l := Listener{Sites: []Site{{
		Enable: true, Key: "it", Name: "计费集成测试", Domains: []string{"billing.it.test"},
		Type: TypeText, Text: body, Compress: true, BillingLog: true,
	}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/doc?from=it", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "billing.it.test"
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	id := resp.Header.Get(billingIDHeader)
	if id == "" {
		t.Fatal("响应缺少跟踪号请求头")
	}

	sql := fmt.Sprintf("select * from %q where request_id = '%s'", e.Stream, id)
	hits := e.waitFor(t, sql, 1)
	got := hits[0]
	wantString := map[string]string{
		"request_id":       id,
		"site_key":         "it",
		"site":             "计费集成测试",
		"domain":           "billing.it.test",
		"path":             "/doc",
		"method":           "GET",
		"bytes_out_source": telemetry.BytesSourceRaw,
		"bytes_in_source":  telemetry.BytesInSourceNone,
		"device_type":      telemetry.DeviceMobile,
		"platform":         telemetry.PlatformIOS,
		"transport":        "tcp",
		"exclude_reason":   "",
	}
	for k, want := range wantString {
		if v, _ := got[k].(string); v != want {
			t.Errorf("%s = %q，期望 %q（记录: %v）", k, v, want, got)
		}
	}
	if v, _ := got["status"].(float64); int(v) != http.StatusOK {
		t.Errorf("status = %v，期望 200", got["status"])
	}
	if v, _ := got["billable"].(bool); !v {
		t.Errorf("billable = %v，期望 true", got["billable"])
	}
	if v, _ := got["bytes_out_billable"].(float64); int64(v) != int64(len(body)) {
		t.Errorf("bytes_out_billable = %v，期望压缩前正文长度 %d", got["bytes_out_billable"], len(body))
	}
	if v, _ := got["bytes_out_raw"].(float64); int64(v) != int64(len(body)) {
		t.Errorf("bytes_out_raw = %v，期望 %d", got["bytes_out_raw"], len(body))
	}
	if v, _ := got["bytes_out_wire"].(float64); v <= 0 || int64(v) >= int64(len(body)) {
		t.Errorf("bytes_out_wire = %v，应为小于正文长度的正数", got["bytes_out_wire"])
	}
	if v, _ := got["duration_ms"].(float64); v < 0 {
		t.Errorf("duration_ms = %v", got["duration_ms"])
	}
	if v, _ := got["user_agent"].(string); !strings.Contains(v, "iPhone") {
		t.Errorf("user_agent = %q，应保留访客的 User-Agent", v)
	}
	t.Logf("OpenObserve 中的记录: %v", got)
}

// record 取出指定跟踪号的计费记录（等待摄入完成），并确认只有一条。
func (e ooEnv) record(t *testing.T, id string) map[string]any {
	t.Helper()
	sql := fmt.Sprintf("select * from %q where request_id = '%s'", e.Stream, id)
	hits := e.waitFor(t, sql, 1)
	if len(hits) != 1 {
		t.Fatalf("跟踪号 %s 查到 %d 条记录", id, len(hits))
	}
	return hits[0]
}

// billingRequest 通过监听器发起一次请求，返回响应与跟踪号。
func billingRequest(t *testing.T, addr, host, method, path string, body io.Reader, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	// 自己解压，才能看到压缩后的线缆字节由服务端统计
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp, resp.Header.Get(billingIDHeader)
}

func wantStringField(t *testing.T, rec map[string]any, key, want string) {
	t.Helper()
	if v, _ := rec[key].(string); v != want {
		t.Errorf("%s = %q，期望 %q", key, v, want)
	}
}

func wantNumberField(t *testing.T, rec map[string]any, key string, want int64) {
	t.Helper()
	v, _ := rec[key].(float64)
	if int64(v) != want {
		t.Errorf("%s = %v，期望 %d", key, rec[key], want)
	}
}

// 站点未开启压缩时按线缆字节计费（线缆字节就是正文长度）。
func TestBillingOpenObserveUncompressed(t *testing.T) {
	e := loadOOEnv(t)
	e = startOOSink(t, e)
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	body := strings.Repeat("未压缩正文-", 100)
	l := Listener{Sites: []Site{{Enable: true, Key: "plain", Name: "未压缩", Domains: []string{"plain.it.test"}, Type: TypeText, Text: body, BillingLog: true}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)

	resp, id := billingRequest(t, addr, "plain.it.test", http.MethodGet, "/plain", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d", resp.StatusCode)
	}
	rec := e.record(t, id)
	wantStringField(t, rec, "bytes_out_source", telemetry.BytesSourceWire)
	wantNumberField(t, rec, "bytes_out_billable", int64(len(body)))
	wantNumberField(t, rec, "bytes_out_wire", int64(len(body)))
	if v, _ := rec["billable"].(bool); !v {
		t.Error("普通访客请求应计费")
	}
}

// 上游已经压缩、本层拿不到压缩前长度时，按线缆字节 ×3 估算。
func TestBillingOpenObserveEstimated(t *testing.T) {
	e := loadOOEnv(t)
	e = startOOSink(t, e)
	// 后端自己返回 gzip 内容，并且声明 Content-Encoding
	var zbuf strings.Builder
	zw := gzip.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(strings.Repeat("x", 3000)))
	_ = zw.Close()
	payload := []byte(zbuf.String())
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
	}))
	defer backend.Close()

	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	l := Listener{Sites: []Site{{
		Enable: true, Key: "gz", Name: "上游压缩", Domains: []string{"gz.it.test"}, Type: TypeProxy,
		Targets: []string{backend.URL}, Compress: true, BillingLog: true,
	}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)

	resp, id := billingRequest(t, addr, "gz.it.test", http.MethodGet, "/gz", nil, map[string]string{"Accept-Encoding": "gzip"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d", resp.StatusCode)
	}
	rec := e.record(t, id)
	wantStringField(t, rec, "bytes_out_source", telemetry.BytesSourceEstimated)
	wantNumberField(t, rec, "bytes_out_raw", 0)
	wantNumberField(t, rec, "bytes_out_wire", int64(len(payload)))
	wantNumberField(t, rec, "bytes_out_billable", int64(len(payload))*3)
}

// 请求体按实际读取量计费。
func TestBillingOpenObserveRequestBody(t *testing.T) {
	e := loadOOEnv(t)
	e = startOOSink(t, e)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	l := Listener{Sites: []Site{{
		Enable: true, Key: "post", Name: "上传", Domains: []string{"post.it.test"}, Type: TypeProxy,
		Targets: []string{backend.URL}, BillingLog: true,
	}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)

	body := strings.Repeat("a", 1024)
	resp, id := billingRequest(t, addr, "post.it.test", http.MethodPost, "/upload", strings.NewReader(body), map[string]string{"Content-Type": "text/plain"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d", resp.StatusCode)
	}
	rec := e.record(t, id)
	wantStringField(t, rec, "bytes_in_source", telemetry.BytesInSourceCounted)
	wantNumberField(t, rec, "bytes_in", int64(len(body)))
	wantNumberField(t, rec, "bytes_in_declared", int64(len(body)))
	wantStringField(t, rec, "method", http.MethodPost)
}

// 被访问控制挡下的请求只留痕、不计费。
func TestBillingOpenObserveExcluded(t *testing.T) {
	e := loadOOEnv(t)
	e = startOOSink(t, e)
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	l := Listener{Sites: []Site{{
		Enable: true, Key: "denied", Name: "白名单", Domains: []string{"denied.it.test"}, Type: TypeText, Text: "x",
		IPMode: IPModeWhitelist, IPList: []string{"10.0.0.0/8"}, BillingLog: true,
	}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)

	resp, id := billingRequest(t, addr, "denied.it.test", http.MethodGet, "/", nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("状态码 = %d，期望 403", resp.StatusCode)
	}
	rec := e.record(t, id)
	if v, _ := rec["billable"].(bool); v {
		t.Error("被拦截的请求不应计费")
	}
	wantStringField(t, rec, "exclude_reason", telemetry.ExcludeDeny)
	wantStringField(t, rec, "deny", "ip")
	wantNumberField(t, rec, "bytes_out_billable", 0)
}
