// Package telemetry 定义 Web 服务的访问计费记录，以及把记录批量写入 OpenObserve 的导出器。
//
// 计费记录与日志页的访问日志分开：这里的字段是强类型的，数值字段保留数值类型，
// 便于在 OpenObserve 里直接按站点、域名、时间聚合出流量与请求数。
package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// 计费记录中响应字节的来源。
const (
	// BytesSourceRaw 为压缩前的正文长度，由压缩层统计。
	BytesSourceRaw = "raw"
	// BytesSourceWire 为写出的线缆字节（未压缩时就是正文长度）。
	BytesSourceWire = "wire"
	// BytesSourceEstimated 为拿不到压缩前长度时按线缆字节 ×3 估算。
	BytesSourceEstimated = "estimated_x3"
)

// 计费记录中请求字节的来源。
const (
	BytesInSourceCounted  = "counted"  // 实际从请求体读到的字节
	BytesInSourceDeclared = "declared" // 请求头 Content-Length 声明的长度
	BytesInSourceNone     = "none"     // 两者都拿不到
)

// BytesSourceExcluded 表示该请求不计费，计费字节按 0 记录。
const BytesSourceExcluded = "excluded"

// 计费记录的排除原因：这些请求写入记录但不计费。
const (
	ExcludeAdmin     = "admin"
	ExcludeDeny      = "deny"
	ExcludeClosed    = "closed"
	ExcludeUnmatched = "unmatched"
)

// estimateRatio 为拿不到压缩前长度时，按线缆字节估算正文长度的倍数。
const estimateRatio = 3

// BillingRecord 是一条 Web 访问计费记录。字段名即 OpenObserve 的列名。
type BillingRecord struct {
	// TimestampMicro 为请求开始时间，OpenObserve 的 _timestamp 按微秒解释
	TimestampMicro int64 `json:"_timestamp"`
	// RequestID 为本次请求的跟踪号，也用于账单核对时去重；访客识别实装前用于串联同一次请求的其它记录
	RequestID string `json:"request_id"`
	// VisitorID 为访客标识，预留：后续按 IP+UA 或匿名 Cookie 生成
	VisitorID string `json:"visitor_id"`
	// VisitorSource 为访客标识的来源（ip_ua、cookie、user），预留
	VisitorSource string `json:"visitor_source"`
	// TenantID 为客户标识，预留给域名到客户的映射
	TenantID string `json:"tenant_id"`
	Site     string `json:"site"`
	SiteKey  string `json:"site_key"`
	Listener string `json:"listener"`
	Domain   string `json:"domain"`
	ClientIP string `json:"client_ip"`
	// IPVersion 为 4 或 6
	IPVersion int    `json:"ip_version"`
	Country   string `json:"country"`
	Method    string `json:"method"`
	// Path 为重写前的请求路径，不含查询串
	Path   string `json:"path"`
	Status int    `json:"status"`
	// Proto 为 HTTP/1.1、HTTP/2.0 或 HTTP/3.0
	Proto            string `json:"proto"`
	Transport        string `json:"transport"`
	TLSVersion       string `json:"tls_version"`
	DeviceType       string `json:"device_type"`
	Platform         string `json:"platform"`
	NetworkType      string `json:"network_type"`
	UserAgent        string `json:"user_agent"`
	BytesIn          int64  `json:"bytes_in"`
	BytesInDeclared  int64  `json:"bytes_in_declared"`
	BytesInSource    string `json:"bytes_in_source"`
	BytesOutWire     int64  `json:"bytes_out_wire"`
	BytesOutRaw      int64  `json:"bytes_out_raw"`
	BytesOutBillable int64  `json:"bytes_out_billable"`
	BytesOutSource   string `json:"bytes_out_source"`
	DurationMS       int64  `json:"duration_ms"`
	TTFBMS           int64  `json:"ttfb_ms"`
	Upstream         string `json:"upstream"`
	Cache            string `json:"cache"`
	Deny             string `json:"deny"`
	User             string `json:"user"`
	Billable         bool   `json:"billable"`
	ExcludeReason    string `json:"exclude_reason"`
}

// SetBytesOut 按压缩层的统计结果填写响应字节：
// 本层压缩过就用压缩前的长度；没有压缩且没有 Content-Encoding 时线缆字节即正文长度；
// 带 Content-Encoding 却拿不到压缩前的长度（上游压缩、预压缩文件）时按线缆字节 ×3 估算。
func (r *BillingRecord) SetBytesOut(wire, raw int64, compressed bool, contentEncoding string) {
	r.BytesOutWire = wire
	switch {
	case compressed:
		r.BytesOutRaw = raw
		r.BytesOutBillable = raw
		r.BytesOutSource = BytesSourceRaw
	case contentEncoding != "":
		r.BytesOutRaw = 0
		r.BytesOutBillable = wire * estimateRatio
		r.BytesOutSource = BytesSourceEstimated
	default:
		r.BytesOutRaw = wire
		r.BytesOutBillable = wire
		r.BytesOutSource = BytesSourceWire
	}
}

// SetBytesIn 填写请求体字节：读到过就用实际读取量，否则用 Content-Length 声明值，都没有则不计。
func (r *BillingRecord) SetBytesIn(counted, declared int64) {
	r.BytesInDeclared = declared
	switch {
	case counted > 0:
		r.BytesIn = counted
		r.BytesInSource = BytesInSourceCounted
	case declared > 0:
		r.BytesIn = declared
		r.BytesInSource = BytesInSourceDeclared
	default:
		r.BytesIn = 0
		r.BytesInSource = BytesInSourceNone
	}
}

// NewRequestID 生成请求跟踪号：12 字节随机数的十六进制形式。
func NewRequestID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

// CleanRequestID 规范化访客传入的请求跟踪号，只保留字母、数字与 . _ -，最长 64 个字符；
// 不合规或为空时返回空串，由调用方生成新号。
func CleanRequestID(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return ""
	}
	return v
}
