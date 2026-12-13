package webservice

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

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
