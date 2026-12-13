package httpcompress

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 本层压缩时，Counter 记录压缩前的字节数，且明显大于写出的字节数。
func TestCounterCountsUncompressed(t *testing.T) {
	plain := strings.Repeat("hello gately ", 400)
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(plain))
	}))
	var c Counter
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req = req.WithContext(WithCounter(req.Context(), &c))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !c.Compressed() {
		t.Fatal("响应应被压缩")
	}
	if got := c.Bytes(); got != int64(len(plain)) {
		t.Fatalf("压缩前字节 = %d，期望 %d", got, len(plain))
	}
	if rec.Body.Len() >= int(c.Bytes()) {
		t.Fatalf("压缩后 %d 字节不应大于等于压缩前 %d 字节", rec.Body.Len(), c.Bytes())
	}
}

// 客户端不接受压缩时不进入压缩层，计数器保持为零，由调用方按线缆字节记账。
func TestCounterWithoutCompression(t *testing.T) {
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("hello"))
	}))
	var c Counter
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(WithCounter(req.Context(), &c))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if c.Compressed() || c.Bytes() != 0 {
		t.Fatalf("未压缩时计数器应为空，实际 compressed=%v bytes=%d", c.Compressed(), c.Bytes())
	}
}

// 上游自带 Content-Encoding 时本层不再压缩，计数器不能当作压缩前的长度。
func TestCounterKeepsUpstreamEncoding(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(strings.Repeat("hello gately ", 200)))
	_ = zw.Close()
	pre := buf.Bytes()

	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(pre)
	}))
	var c Counter
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req = req.WithContext(WithCounter(req.Context(), &c))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if c.Compressed() {
		t.Fatal("上游已压缩时本层不应标记为压缩")
	}
	if got := c.Bytes(); got != int64(len(pre)) {
		t.Fatalf("写出的字节 = %d，期望 %d", got, len(pre))
	}
	if !bytes.Equal(rec.Body.Bytes(), pre) {
		t.Fatal("上游内容应原样返回")
	}
}
