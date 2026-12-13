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

// Writer 把任意 map 记录按批写入指定流，并带 Basic 凭据。
func TestWriterBatchesAnyRecords(t *testing.T) {
	got := make(chan []map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/default/gately_host/_json" {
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
		var rows []map[string]any
		if err := json.Unmarshal(body, &rows); err != nil {
			t.Errorf("请求体应为记录数组: %v", err)
			return
		}
		got <- rows
	}))
	defer srv.Close()

	w := NewWriter(SinkConfig{URL: srv.URL, Org: "default", Stream: "gately_host", User: "u", Password: "p", BatchSize: 2, Interval: 20 * time.Millisecond})
	w.Start(context.Background())
	defer w.Stop()
	w.Enqueue(map[string]any{"kind": "host", "cpu_usage": 1.5})
	w.Enqueue(map[string]any{"kind": "nic", "iface": "eth0"})

	select {
	case rows := <-got:
		if len(rows) != 2 || rows[0]["kind"] != "host" || rows[1]["iface"] != "eth0" {
			t.Fatalf("批量内容 = %+v", rows)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待写入请求超时")
	}
	deadline := time.Now().Add(time.Second)
	for {
		sent, failed, _ := w.Stats()
		if sent == 2 && failed == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("计数 sent=%d failed=%d", sent, failed)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Stop 之后入队的记录直接丢弃并计数。
func TestWriterDropsAfterStop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	w := NewWriter(SinkConfig{URL: srv.URL, Org: "default", Stream: "s", Interval: 20 * time.Millisecond})
	w.Start(context.Background())
	w.Stop()
	if w.Enqueue(map[string]any{"a": 1}) {
		t.Error("停止后不应再入队")
	}
	if _, _, dropped := w.Stats(); dropped != 1 {
		t.Errorf("dropped = %d", dropped)
	}
}
