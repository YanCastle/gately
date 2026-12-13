package webservice

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/geoip"
	"github.com/wangwanjie/gately/internal/httpcompress"
	"github.com/wangwanjie/gately/internal/telemetry"
)

// BillingSettings 是 Web 访问计费日志的写入设置。计费日志按站点开关（Site.BillingLog）启用，
// 开启的站点把计费记录写入这里配置的 OpenObserve。
type BillingSettings struct {
	Enable bool `json:"enable"`
	// URL 为 OpenObserve 地址，例如 http://127.0.0.1:5080
	URL string `json:"url"`
	// Org 与 Stream 为组织名与流名，留空时用 default 与 gately_web_billing
	Org    string `json:"org"`
	Stream string `json:"stream"`
	// User 与 Password 为 Basic 认证凭据，Password 通常填 OpenObserve 的摄入令牌
	User     string `json:"user"`
	Password string `json:"password"`
}

const (
	// defaultBillingOrg 与 defaultBillingStream 为留空时使用的默认组织与流
	defaultBillingOrg    = "default"
	defaultBillingStream = "gately_web_billing"
	// billingIDHeader 为返回给访客的跟踪号响应头，便于访客侧与服务端记录对上
	billingIDHeader = "X-Gately-Request-Id"
)

// normalize 去掉空白并补默认值。
func (b *BillingSettings) normalize() {
	b.URL = strings.TrimRight(strings.TrimSpace(b.URL), "/")
	b.Org = strings.TrimSpace(b.Org)
	if b.Org == "" {
		b.Org = defaultBillingOrg
	}
	b.Stream = strings.TrimSpace(b.Stream)
	if b.Stream == "" {
		b.Stream = defaultBillingStream
	}
	b.User = strings.TrimSpace(b.User)
	b.Password = strings.TrimSpace(b.Password)
}

// Validate 校验写入设置：开启时必须填完整的 http(s) 地址，组织与流名只允许路径安全的字符。
func (b BillingSettings) Validate() error {
	if !b.Enable {
		return nil
	}
	u, err := url.Parse(b.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("OpenObserve 地址需为完整的 http(s) 地址")
	}
	for _, f := range []struct {
		name, value string
	}{{"组织", b.Org}, {"流", b.Stream}} {
		if !billingNameValid(f.value) {
			return errors.New(f.name + "名称只能包含字母、数字、点、下划线与短横线")
		}
	}
	return nil
}

// billingNameValid 判断组织名或流名是否只含字母、数字、点、下划线与短横线（会拼进写入路径）。
func billingNameValid(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// maskBilling 脱敏密码，用于读取设置。
func maskBilling(b BillingSettings) BillingSettings {
	b.Password = crud.Mask(b.Password)
	return b
}

// billingSink 保存当前生效的导出器。Web 服务只有一份实例，站点处理器在请求结束时据此入队。
var billingSink atomic.Pointer[telemetry.Exporter]

// currentBilling 返回当前生效的导出器，未开启计费时为 nil。
func currentBilling() *telemetry.Exporter { return billingSink.Load() }

// syncBillingLocked 按当前设置重建导出器：先停掉旧的发送协程，再按需启动新的。调用方需持有模块锁。
func (m *Module) syncBillingLocked() {
	stopBilling()
	b := m.cfg.Settings.Billing
	if !b.Enable || b.URL == "" || m.ctx == nil {
		return
	}
	e := telemetry.NewExporter(telemetry.SinkConfig{
		URL: b.URL, Org: b.Org, Stream: b.Stream, User: b.User, Password: b.Password,
	})
	e.Start(m.ctx)
	billingSink.Store(e)
}

// stopBilling 停止导出器，进程退出或停用计费时调用。
func stopBilling() {
	if old := billingSink.Swap(nil); old != nil {
		old.Stop()
	}
}

// billingCapture 采集一次请求的计费数据：请求体读取量与本层压缩前的响应体长度。
type billingCapture struct {
	requestID  string
	bodyBytes  atomic.Int64
	compressed *httpcompress.Counter
	// ua、hintMobile 与 hintPlatform 在请求开始时取好：站点的请求头改写可能删掉这些头
	ua           string
	hintMobile   string
	hintPlatform string
}

// attach 把采集挂到请求上：请求体包一层计数读取器，响应字节经压缩中间件的计数器统计。
// 返回的请求带上了计数器，调用方必须用返回值继续处理。
func (b *billingCapture) attach(r *http.Request) *http.Request {
	id := telemetry.CleanRequestID(r.Header.Get("X-Request-ID"))
	if id == "" {
		id = telemetry.NewRequestID()
	}
	b.requestID = id
	b.ua = r.UserAgent()
	b.hintMobile = r.Header.Get("Sec-CH-UA-Mobile")
	b.hintPlatform = r.Header.Get("Sec-CH-UA-Platform")
	b.compressed = new(httpcompress.Counter)
	r = r.WithContext(httpcompress.WithCounter(r.Context(), b.compressed))
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &countingBody{ReadCloser: r.Body, n: &b.bodyBytes}
	}
	return r
}

// countingBody 统计请求体实际读取的字节数；后端未读完请求体时以读到的为准。
type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

// emit 把本次请求的计费记录入队。管理员、被拦截、断开连接与未匹配站点的请求只留痕、不计费。
func (b *billingCapture) emit(h *siteHandler, r *http.Request, rec *statusRecorder, client netip.AddrPort, admin string, start time.Time, path string) {
	e := currentBilling()
	if e == nil {
		return
	}
	ip := ""
	version := 0
	if a := client.Addr(); a.IsValid() {
		ip = a.String()
		if a.Is4() {
			version = 4
		} else {
			version = 6
		}
	}
	ua := telemetry.ParseUA(b.ua, b.hintMobile, b.hintPlatform)
	rec2 := &telemetry.BillingRecord{
		TimestampMicro: start.UnixMicro(),
		RequestID:      b.requestID,
		VisitorSource:  "none",
		Site:           h.site.Name,
		SiteKey:        h.site.Key,
		Listener:       h.listener,
		Domain:         hostOnly(r.Host),
		ClientIP:       ip,
		IPVersion:      version,
		Country:        geoip.Default.Country(client.Addr()),
		Method:         r.Method,
		Path:           path,
		Status:         rec.status,
		Proto:          r.Proto,
		Transport:      transportOf(r),
		TLSVersion:     tlsVersionOf(r),
		DeviceType:     ua.DeviceType,
		Platform:       ua.Platform,
		NetworkType:    ua.NetworkType,
		UserAgent:      clip(b.ua, maxLogHeader),
		BytesOutWire:   rec.bytes,
		DurationMS:     time.Since(start).Milliseconds(),
		Deny:           rec.deny,
		User:           admin,
	}
	if !rec.firstByte.IsZero() {
		rec2.TTFBMS = rec.firstByte.Sub(start).Milliseconds()
	}
	rec2.SetBytesIn(b.bodyBytes.Load(), r.ContentLength)
	// HEAD 与 204/304/101 没有响应体：net/http 会丢弃处理器写出的内容，线缆字节按 0 算，
	// 这类请求计一次请求、不计字节
	if bodyAllowedForBilling(r.Method, rec.status) {
		rec2.SetBytesOut(rec.bytes, b.compressed.Bytes(), b.compressed.Compressed(), rec.Header().Get("Content-Encoding"))
	} else {
		rec2.SetBytesOut(0, 0, false, "")
	}
	switch {
	case admin != "":
		rec2.Billable, rec2.ExcludeReason = false, telemetry.ExcludeAdmin
	case rec.deny != "":
		rec2.Billable, rec2.ExcludeReason = false, telemetry.ExcludeDeny
	case rec.status == statusClosed || rec.status == statusClientClosed:
		rec2.Billable, rec2.ExcludeReason = false, telemetry.ExcludeClosed
	case h.deflt:
		rec2.Billable, rec2.ExcludeReason = false, telemetry.ExcludeUnmatched
	default:
		rec2.Billable = true
	}
	if !rec2.Billable {
		rec2.BytesOutBillable = 0
		rec2.BytesOutSource = telemetry.BytesSourceExcluded
	}
	e.Enqueue(rec2)
	if rec2.Billable {
		h.stats.BillableRequests.Add(1)
		h.stats.BillableBytes.Add(rec2.BytesOutBillable)
		h.stats.addBillable(rec2.Status, rec2.BytesOutBillable)
	}
}

// bodyAllowedForBilling 判断这次响应是否真的有响应体：HEAD 请求与 204、304、101 都没有。
func bodyAllowedForBilling(method string, status int) bool {
	if method == http.MethodHead {
		return false
	}
	return status >= 200 && status != http.StatusNoContent && status != http.StatusResetContent &&
		status != http.StatusNotModified && status != http.StatusSwitchingProtocols
}

// transportOf 返回请求的传输层：HTTP/3 走 QUIC，其余为 TCP。
func transportOf(r *http.Request) string {
	if r.ProtoMajor == 3 {
		return "quic"
	}
	return "tcp"
}

// tlsVersionOf 返回访客与本站之间的 TLS 版本，明文请求为空。
func tlsVersionOf(r *http.Request) string {
	if r.TLS == nil {
		return ""
	}
	switch r.TLS.Version {
	case 0x0304:
		return "1.3"
	case 0x0303:
		return "1.2"
	case 0x0302:
		return "1.1"
	case 0x0301:
		return "1.0"
	}
	return "0x" + itoaHex(int(r.TLS.Version))
}

// itoaHex 以十六进制输出 TLS 版本号，用于未知版本。
func itoaHex(v int) string {
	const digits = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v&0xf]
		v >>= 4
	}
	return string(buf[i:])
}
