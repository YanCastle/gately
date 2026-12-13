package webservice

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/telemetry"
)

// startBillingSink 把导出器指向测试服务，返回收到的记录通道。
func startBillingSink(t *testing.T) <-chan []telemetry.BillingRecord {
	t.Helper()
	got := make(chan []telemetry.BillingRecord, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("请求体应为 gzip: %v", err)
			return
		}
		body, _ := io.ReadAll(zr)
		var records []telemetry.BillingRecord
		if err := json.Unmarshal(body, &records); err != nil {
			t.Errorf("请求体应为记录数组: %v", err)
			return
		}
		got <- records
	}))
	e := telemetry.NewExporter(telemetry.SinkConfig{URL: srv.URL, Org: "default", Stream: "billing", BatchSize: 1, Interval: 10 * time.Millisecond})
	e.Start(context.Background())
	billingSink.Store(e)
	t.Cleanup(func() {
		billingSink.Store(nil)
		e.Stop()
		srv.Close()
	})
	return got
}

// 计费记录要带上站点、客户端、路径与响应字节；未压缩响应按线缆字节计费。
func TestBillingEmit(t *testing.T) {
	got := startBillingSink(t)
	h := &siteHandler{site: Site{Name: "博客", Key: "blog", BillingLog: true}, stats: &SiteStats{}, listener: "l1"}
	r := httptest.NewRequest(http.MethodGet, "http://blog.test/post?x=1", nil)
	r.Header.Set("X-Request-ID", "visitor-1")
	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
	rec.bytes = 1024
	bill := &billingCapture{}
	r = bill.attach(r)
	bill.emit(h, r, rec, netip.MustParseAddrPort("1.2.3.4:5678"), "", time.Now(), "/post")

	select {
	case records := <-got:
		if len(records) != 1 {
			t.Fatalf("记录数 = %d", len(records))
		}
		rec := records[0]
		if rec.RequestID != "visitor-1" {
			t.Errorf("request_id = %q, 期望沿用访客的跟踪号", rec.RequestID)
		}
		if rec.SiteKey != "blog" || rec.Domain != "blog.test" || rec.Path != "/post" || rec.ClientIP != "1.2.3.4" || rec.IPVersion != 4 {
			t.Errorf("请求字段不对: %+v", rec)
		}
		if !rec.Billable || rec.BytesOutSource != telemetry.BytesSourceWire || rec.BytesOutBillable != 1024 {
			t.Errorf("未压缩响应应按线缆字节计费: %+v", rec)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待计费记录超时")
	}
	if n := h.stats.BillableRequests.Load(); n != 1 {
		t.Errorf("计费请求数 = %d", n)
	}
	if n := h.stats.BillableBytes.Load(); n != 1024 {
		t.Errorf("计费字节 = %d", n)
	}
}

// 管理员请求只留痕不计费。
func TestBillingEmitExcludesAdmin(t *testing.T) {
	got := startBillingSink(t)
	h := &siteHandler{site: Site{Name: "后台", Key: "admin", BillingLog: true}, stats: &SiteStats{}, listener: "l1"}
	r := httptest.NewRequest(http.MethodGet, "http://admin.test/", nil)
	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
	rec.bytes = 10
	bill := &billingCapture{}
	r = bill.attach(r)
	bill.emit(h, r, rec, netip.MustParseAddrPort("1.2.3.4:5678"), "admin", time.Now(), "/")

	select {
	case records := <-got:
		rec := records[0]
		if rec.Billable || rec.ExcludeReason != telemetry.ExcludeAdmin || rec.BytesOutBillable != 0 || rec.User != "admin" {
			t.Errorf("管理员请求不应计费: %+v", rec)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待计费记录超时")
	}
	if n := h.stats.BillableRequests.Load(); n != 0 {
		t.Errorf("计费请求数 = %d", n)
	}
}

// 站点开启计费日志后，经压缩中间件发出的响应按压缩前字节计费，并且记录能写到 OpenObserve。
func TestBillingSettingsNormalize(t *testing.T) {
	var b BillingSettings
	b.URL = " http://127.0.0.1:5080/ "
	b.User = " root@example.com "
	b.normalize()
	if b.URL != "http://127.0.0.1:5080" || b.Org != defaultBillingOrg || b.Stream != defaultBillingStream || b.User != "root@example.com" {
		t.Errorf("规范化结果不对: %+v", b)
	}
	for _, tc := range []struct {
		name string
		b    BillingSettings
		ok   bool
	}{
		{"未开启时不校验", BillingSettings{}, true},
		{"缺少地址", BillingSettings{Enable: true}, false},
		{"协议不对", BillingSettings{Enable: true, URL: "ftp://oo", Org: "default", Stream: "s"}, false},
		{"组织名带斜线", BillingSettings{Enable: true, URL: "http://oo", Org: "a/b", Stream: "s"}, false},
		{"合法设置", BillingSettings{Enable: true, URL: "http://oo:5080", Org: "default", Stream: "gately_web_billing"}, true},
	} {
		err := tc.b.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v，期望 ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestBillingThroughListener(t *testing.T) {
	got := startBillingSink(t)
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	body := strings.Repeat("压缩前的正文-", 512)
	l := Listener{Sites: []Site{{Enable: true, Key: "s1", Name: "内容", Domains: []string{"bill.test"}, Type: TypeText, Text: body, Compress: true, BillingLog: true}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/doc", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "bill.test"
	req.Header.Set("Accept-Encoding", "gzip")
	// 自己解压，才能看到压缩后的线缆字节由服务端统计
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.Header.Get(billingIDHeader) == "" {
		t.Error("响应应带上跟踪号请求头")
	}
	if resp.Header.Get("Content-Encoding") == "" {
		t.Fatal("站点开启压缩时应压缩响应")
	}

	select {
	case records := <-got:
		rec := records[0]
		if !rec.Billable || rec.BytesOutSource != telemetry.BytesSourceRaw {
			t.Fatalf("本层压缩的响应应按压缩前字节计费: %+v", rec)
		}
		if rec.BytesOutRaw != int64(len(body)) || rec.BytesOutBillable != int64(len(body)) {
			t.Errorf("压缩前字节 = %d，计费字节 = %d，期望 %d", rec.BytesOutRaw, rec.BytesOutBillable, len(body))
		}
		if rec.BytesOutWire <= 0 || rec.BytesOutWire >= rec.BytesOutRaw {
			t.Errorf("线缆字节 = %d，应大于 0 且小于压缩前字节 %d", rec.BytesOutWire, rec.BytesOutRaw)
		}
		if rec.Status != http.StatusOK || rec.Domain != "bill.test" || rec.SiteKey != "s1" {
			t.Errorf("记录字段不对: %+v", rec)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("等待计费记录超时")
	}
}

// HEAD 请求计一次请求、不计字节。
func TestBillingHeadRequest(t *testing.T) {
	got := startBillingSink(t)
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	body := strings.Repeat("正文-", 512)
	l := Listener{Sites: []Site{{Enable: true, Key: "s1", Name: "内容", Domains: []string{"bill.test"}, Type: TypeText, Text: body, Compress: true, BillingLog: true}}}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)
	req, err := http.NewRequest(http.MethodHead, "http://"+addr+"/doc", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "bill.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case records := <-got:
		rec := records[0]
		if !rec.Billable || rec.BytesOutBillable != 0 || rec.BytesOutWire != 0 {
			t.Errorf("HEAD 应计请求不计字节: %+v", rec)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("等待计费记录超时")
	}
}

// 计费统计按响应状态码分别累计，指标据此带 status 标签导出。
func TestBillingStatusRows(t *testing.T) {
	stats := &SiteStats{}
	stats.addBillable(200, 100)
	stats.addBillable(200, 50)
	stats.addBillable(404, 10)
	rows := stats.billableRows()
	if len(rows) != 2 || rows[0].Status != 200 || rows[0].Requests != 2 || rows[0].Bytes != 150 || rows[1].Status != 404 || rows[1].Requests != 1 {
		t.Fatalf("按状态码统计不对: %+v", rows)
	}
}

// 站点响应按精确状态码统计，指标据此导出 status 标签。
func TestSiteStatusCodeRows(t *testing.T) {
	m := newSiteMetrics()
	now := time.Now()
	m.record(netip.MustParseAddr("127.0.0.1"), 200, 10, -1, now)
	m.record(netip.MustParseAddr("127.0.0.1"), 404, 0, -1, now)
	m.record(netip.MustParseAddr("127.0.0.1"), 404, 0, -1, now)
	rows := m.statusCodeRows()
	if len(rows) != 2 || rows[0].Status != 200 || rows[0].Count != 1 || rows[1].Status != 404 || rows[1].Count != 2 {
		t.Fatalf("按状态码统计不对: %+v", rows)
	}
}

// Prometheus 指标里，计费请求数与站点响应数都带 status 标签。
func TestBillingMetricsExposeStatus(t *testing.T) {
	startBillingSink(t)
	m := newBillingTestModule(t)
	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	l := Listener{Sites: []Site{{
		Enable: true, Key: "s1", Name: "指标", Domains: []string{"metrics.it.test"},
		Type: TypeText, Text: "ok", BillingLog: true,
	}}}
	l.Key = "l1"
	addr, run := startRunnerLogs(t, l, nil, nil, logs)
	m.mu.Lock()
	m.runners[l.Key] = run
	m.mu.Unlock()

	resp, _ := billingRequest(t, addr, "metrics.it.test", http.MethodGet, "/m", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d", resp.StatusCode)
	}

	found := map[string]bool{}
	for _, s := range m.Metrics() {
		if s.Name != "gately_site_billable_requests_total" && s.Name != "gately_site_billable_bytes_total" && s.Name != "gately_site_response_status_total" {
			continue
		}
		if s.Labels["status"] == "200" {
			found[s.Name] = true
		}
	}
	for _, name := range []string{"gately_site_billable_requests_total", "gately_site_billable_bytes_total", "gately_site_response_status_total"} {
		if !found[name] {
			t.Errorf("指标 %s 缺少 status=\"200\" 的样本", name)
		}
	}

	// 渲染成 Prometheus 文本，确认导出的样本确实带 status 标签
	w := httptest.NewRecorder()
	m.handleMetrics(w, httptest.NewRequest(http.MethodGet, "/api/metrics", nil))
	text := w.Body.String()
	checked := 0
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "gately_site_billable_") && !strings.HasPrefix(line, "gately_site_response_status_") {
			continue
		}
		if !strings.Contains(line, `status="200"`) {
			t.Errorf("指标样本缺少 status 标签: %s", line)
		}
		checked++
		t.Logf("指标样本: %s", line)
	}
	if checked < 3 {
		t.Errorf("只找到 %d 条带状态的计费/响应指标样本", checked)
	}
}
