package telemetry

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// 导出器应按批把记录以 gzip JSON 数组写到 _json 接口，并带上 Basic 凭据。
func TestExporterBatches(t *testing.T) {
	got := make(chan []BillingRecord, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/default/gately_web_billing/_json" {
			t.Errorf("路径 = %q", r.URL.Path)
		}
		if user, pass, ok := r.BasicAuth(); !ok || user != "u" || pass != "p" {
			t.Errorf("Basic 认证 = %q/%q ok=%v", user, pass, ok)
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("请求体应为 gzip: %v", err)
			return
		}
		body, _ := io.ReadAll(zr)
		var records []BillingRecord
		if err := json.Unmarshal(body, &records); err != nil {
			t.Errorf("请求体应为记录数组: %v", err)
			return
		}
		got <- records
	}))
	defer srv.Close()

	e := NewExporter(SinkConfig{URL: srv.URL, Org: "default", Stream: "gately_web_billing", User: "u", Password: "p", BatchSize: 2, Interval: 20 * time.Millisecond})
	e.Start(context.Background())
	defer e.Stop()
	e.Enqueue(&BillingRecord{RequestID: "a"})
	e.Enqueue(&BillingRecord{RequestID: "b"})

	select {
	case records := <-got:
		if len(records) != 2 || records[0].RequestID != "a" || records[1].RequestID != "b" {
			t.Fatalf("批量内容 = %+v", records)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待导出请求超时")
	}
	// 计数在响应返回后才累加，等它到位再断言。
	deadline := time.Now().Add(time.Second)
	for {
		sent, failed, _ := e.Stats()
		if sent == 2 && failed == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("统计 sent=%d failed=%d", sent, failed)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 停止后入队的记录直接丢弃并计数，不再滞留在队列里。
func TestExporterEnqueueAfterStop(t *testing.T) {
	e := NewExporter(SinkConfig{URL: "http://127.0.0.1:1", Org: "default", Stream: "s"})
	e.Start(context.Background())
	e.Stop()
	if e.Enqueue(&BillingRecord{RequestID: "late"}) {
		t.Error("停止后不应再接受记录")
	}
	if _, _, dropped := e.Stats(); dropped != 1 {
		t.Errorf("丢弃计数 = %d，期望 1", dropped)
	}
	// 重复 Stop 不应阻塞或 panic
	e.Stop()
}
