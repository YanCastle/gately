// Package httpcompress 为 HTTP 响应提供 br / gzip 压缩，供 Web 服务站点与管理端共用。
package httpcompress

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/andybalholm/brotli"
)

const MinSize = 256

var compressibleTypes = []string{
	"text/", "application/json", "application/javascript", "application/xml", "application/xhtml",
	"application/rss", "application/atom", "application/wasm", "image/svg+xml", "application/x-javascript",
}

func Compressible(contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "text/event-stream") {
		return false
	}
	for _, p := range compressibleTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}

// Encodings 返回客户端可接受的压缩编码，按服务端优先级排列：br 优先，其次 gzip。
// 供预压缩文件探测使用：br 不可用（没有 .br 文件）时可以继续尝试 gzip。
func Encodings(accept string) []string {
	var br, gz bool
	for _, part := range strings.Split(accept, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if q := strings.TrimSpace(params); strings.HasPrefix(q, "q=") {
			if v, err := strconv.ParseFloat(strings.TrimPrefix(q, "q="), 64); err == nil && v == 0 {
				continue
			}
		}
		switch name {
		case "br":
			br = true
		case "gzip", "*":
			gz = true
		}
	}
	var encs []string
	if br {
		encs = append(encs, "br")
	}
	if gz {
		encs = append(encs, "gzip")
	}
	return encs
}

// Negotiate 根据 Accept-Encoding 选择 br 或 gzip，不支持时返回空串。
func Negotiate(accept string) string {
	if encs := Encodings(accept); len(encs) > 0 {
		return encs[0]
	}
	return ""
}

// compressWriter 在首次写出响应头时决定是否压缩。
type compressWriter struct {
	http.ResponseWriter
	req *http.Request
	enc string
	w   io.WriteCloser
	// raw 不为 nil 时累加压缩前的响应字节，供计费日志取原始正文长度
	raw     *Counter
	decided bool
	// active 表示由本层压缩；上游已自带 Content-Encoding（如预压缩文件、反代上游的 gzip）时为 false，
	// 不能用响应头是否等于 enc 判断，否则上游 gzip 遇到只接受 gzip 的客户端会被再压一次
	active bool
}

func (c *compressWriter) decide(status int, sniff []byte) {
	if c.decided {
		return
	}
	c.decided = true
	h := c.Header()
	if h.Get("Content-Encoding") != "" || h.Get("Content-Range") != "" || c.req.Method == http.MethodHead ||
		status < 200 || status == http.StatusNoContent || status == http.StatusNotModified || status == http.StatusSwitchingProtocols {
		return
	}
	ct := h.Get("Content-Type")
	if ct == "" && len(sniff) > 0 {
		ct = http.DetectContentType(sniff)
	}
	if !Compressible(ct) {
		return
	}
	if n, err := strconv.Atoi(h.Get("Content-Length")); err == nil && n < MinSize {
		return
	}
	c.active = true
	if c.raw != nil {
		c.raw.compressed.Store(true)
	}
	h.Del("Content-Length")
	h.Set("Content-Encoding", c.enc)
	addVary(h, "Accept-Encoding")
	// 压缩后内容变化，强校验 ETag 不再适用
	if et := h.Get("Etag"); et != "" && !strings.HasPrefix(et, "W/") {
		h.Set("Etag", "W/"+et)
	}
}

// addVary 追加 Vary 值，已有的不重复添加。
func addVary(h http.Header, value string) {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

func (c *compressWriter) WriteHeader(code int) {
	c.decide(code, nil)
	c.ResponseWriter.WriteHeader(code)
}

func (c *compressWriter) Write(p []byte) (int, error) {
	if c.raw != nil {
		c.raw.add(len(p))
	}
	if !c.decided {
		c.decide(http.StatusOK, p)
		c.ResponseWriter.WriteHeader(http.StatusOK)
	}
	if !c.active {
		return c.ResponseWriter.Write(p)
	}
	c.ensureWriter()
	return c.w.Write(p)
}

// ensureWriter 按需创建压缩器。压缩器的内部缓冲较大（brotli 约数百 KB），从池中复用，避免每个响应重新分配。
func (c *compressWriter) ensureWriter() {
	if c.w != nil {
		return
	}
	if c.enc == "br" {
		bw := brotliPool.Get().(*brotli.Writer)
		bw.Reset(c.ResponseWriter)
		c.w = bw
	} else {
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(c.ResponseWriter)
		c.w = gz
	}
}

var (
	brotliPool = sync.Pool{New: func() any { return brotli.NewWriterLevel(nil, 4) }}
	gzipPool   = sync.Pool{New: func() any {
		gz, _ := gzip.NewWriterLevel(nil, gzip.DefaultCompression)
		return gz
	}}
)

func (c *compressWriter) Flush() {
	// 还没写过响应头就 Flush 时，先在这里决定是否压缩；否则底层会先发出不带 Content-Encoding 的头，
	// 随后的 Write 却写入压缩数据
	if !c.decided {
		c.decide(http.StatusOK, nil)
		c.ResponseWriter.WriteHeader(http.StatusOK)
	}
	if f, ok := c.w.(interface{ Flush() error }); ok {
		_ = f.Flush()
	}
	_ = http.NewResponseController(c.ResponseWriter).Flush()
}

func (c *compressWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(c.ResponseWriter).Hijack()
}

func (c *compressWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

func (c *compressWriter) finish() {
	if !c.active {
		return
	}
	// 已声明 Content-Encoding 但处理函数没有写正文时，也要写出一个合法的空压缩流，严格的客户端才能正常解码
	c.ensureWriter()
	_ = c.w.Close()
	// Close 之后放回池中，下次使用前会 Reset 到新的输出
	switch w := c.w.(type) {
	case *brotli.Writer:
		brotliPool.Put(w)
	case *gzip.Writer:
		gzipPool.Put(w)
	}
	c.w = nil
	c.active = false
}

// Counter 统计压缩前的响应字节数。Handler 把处理器写出的每个字节累加进来；
// Compressed 表示本层确实压缩了这次响应，只有此时 Bytes 才是压缩前的正文长度
// （上游自带 Content-Encoding 时写出的本来就是压缩数据，不能用它当压缩前的长度）。
type Counter struct {
	bytes      atomic.Int64
	compressed atomic.Bool
}

// Bytes 返回压缩前写出的字节数。
func (c *Counter) Bytes() int64 { return c.bytes.Load() }

// Compressed 返回本层是否压缩了这次响应。
func (c *Counter) Compressed() bool { return c.compressed.Load() }

func (c *Counter) add(n int) { c.bytes.Add(int64(n)) }

// counterKey 是请求上下文中计数器的键。
type counterKey struct{}

// WithCounter 让 Handler 在压缩前把写出的字节数累加到 c。只应在需要记录响应大小时调用，
// 未放入计数器时 Handler 不产生额外开销。
func WithCounter(ctx context.Context, c *Counter) context.Context {
	return context.WithValue(ctx, counterKey{}, c)
}

// CounterFrom 返回请求上下文中的计数器，未设置时为 nil。
func CounterFrom(ctx context.Context) *Counter {
	c, _ := ctx.Value(counterKey{}).(*Counter)
	return c
}

// Handler 对可压缩的响应启用 br / gzip。WebSocket 升级请求直接放行。
func Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := Negotiate(r.Header.Get("Accept-Encoding"))
		if enc == "" || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			next.ServeHTTP(w, r)
			return
		}
		cw := &compressWriter{ResponseWriter: w, req: r, enc: enc, raw: CounterFrom(r.Context())}
		defer cw.finish()
		next.ServeHTTP(cw, r)
	})
}
