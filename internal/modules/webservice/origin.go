package webservice

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/hostname"
	"github.com/wangwanjie/gately/internal/proxyx"
)

// 回源配置的默认超时与上限（秒）。
const (
	defaultOriginTimeout = 60
	maxOriginTimeout     = 3600
)

// OriginConfig 是站点（域名）下的一条回源配置，供静态文件站点与静态分路径映射按 key 引用。
// 静态文件在本地缺失时按此配置向源站请求文件，成功后写入本地对应路径。
type OriginConfig struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	// Scheme 为回源协议：http（默认）或 https
	Scheme string `json:"scheme"`
	// Server 为源站服务器地址：主机名或 IP，可带端口（如 127.0.0.1:8080、origin.example.com），
	// 也可以填写完整的 http(s):// 地址（其中的协议与路径会并入 Scheme、BasePath）
	Server string `json:"server"`
	// BasePath 为回源路径前缀，留空表示源站根目录
	BasePath string `json:"basePath,omitempty"`
	// Domain 为回源域名：写入请求的 Host 头并作为 HTTPS 的 SNI；留空时使用服务器地址中的主机名
	Domain string `json:"domain"`
	// Sni 为 HTTPS 回源的 SNI（与证书校验用的服务器名），留空时使用 Domain，再留空使用服务器主机名
	Sni string `json:"sni,omitempty"`
	// InsecureSkipVerify 为 true 时不校验源站 HTTPS 证书
	InsecureSkipVerify bool `json:"insecureSkipVerify"`
	// UpstreamProxy 为连接源站使用的出站代理：留空直连；update 使用全局更新代理；也可填代理地址
	UpstreamProxy string `json:"upstreamProxy,omitempty"`
	// RequestHeaders 为回源请求追加的请求头，每项为 "Key: Value"，Value 为空表示删除该头
	RequestHeaders []string `json:"requestHeaders"`
	// Timeout 为单次回源的超时时间（秒），0 表示默认 60 秒
	Timeout int `json:"timeout"`
	// FollowRedirects 为 true 时跟随源站的 3xx 重定向，否则 3xx 按回源失败处理
	FollowRedirects bool `json:"followRedirects"`
}

// findOrigin 按 key 查找站点的回源配置。
func (s *Site) findOrigin(key string) *OriginConfig {
	for i := range s.OriginConfigs {
		if s.OriginConfigs[i].Key == key {
			return &s.OriginConfigs[i]
		}
	}
	return nil
}

// normalizeOrigins 为回源配置分配 key 并校验规范化其中的字段。
func (s *Site) normalizeOrigins() error {
	crud.AssignKeys(len(s.OriginConfigs), func(i int) *string { return &s.OriginConfigs[i].Key }, "o")
	for i := range s.OriginConfigs {
		if err := s.OriginConfigs[i].normalize(); err != nil {
			return fmt.Errorf("第 %d 条回源配置: %w", i+1, err)
		}
	}
	return nil
}

// normalize 校验并规范化回源配置。
func (o *OriginConfig) normalize() error {
	o.Name = strings.TrimSpace(o.Name)
	o.Scheme = strings.ToLower(strings.TrimSpace(o.Scheme))
	if o.Scheme == "" {
		o.Scheme = "http"
	}
	rawServer := strings.TrimSpace(o.Server)
	if rawServer == "" {
		return errors.New("请填写服务器地址")
	}
	baseFromURL := ""
	if strings.Contains(rawServer, "://") {
		u, err := url.Parse(rawServer)
		if err != nil || u.Host == "" {
			return fmt.Errorf("服务器地址 %q 无效", rawServer)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("服务器地址 %q 的协议只能是 http 或 https", rawServer)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("服务器地址 %q 不能包含账号、查询串或片段", rawServer)
		}
		o.Scheme = scheme
		rawServer = u.Host
		baseFromURL = u.Path
	} else if strings.ContainsAny(rawServer, "/?#") {
		return fmt.Errorf("服务器地址 %q 只填写主机名或 IP，可带端口", rawServer)
	}
	if o.Scheme != "http" && o.Scheme != "https" {
		return fmt.Errorf("回源协议 %q 只能是 http 或 https", o.Scheme)
	}
	host, port, err := splitOriginServer(rawServer)
	if err != nil {
		return fmt.Errorf("服务器地址 %q 无效: %w", rawServer, err)
	}
	normHost, ok := normalizeOriginHost(host)
	if !ok {
		return fmt.Errorf("服务器地址 %q 的主机名无效", rawServer)
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("服务器地址 %q 的端口无效", rawServer)
		}
		port = strconv.Itoa(p)
	}
	switch {
	case port != "":
		o.Server = net.JoinHostPort(normHost, port)
	case strings.Contains(normHost, ":"):
		o.Server = "[" + normHost + "]"
	default:
		o.Server = normHost
	}
	o.BasePath = strings.TrimSpace(o.BasePath)
	if o.BasePath == "" {
		o.BasePath = baseFromURL
	}
	if o.BasePath != "" {
		if !strings.HasPrefix(o.BasePath, "/") {
			o.BasePath = "/" + o.BasePath
		}
		o.BasePath = path.Clean(o.BasePath)
		if o.BasePath == "." {
			o.BasePath = "/"
		}
	}
	o.Domain = strings.TrimSpace(o.Domain)
	if o.Domain != "" {
		d, ok := hostname.Normalize(o.Domain, false)
		if !ok || d == "" {
			return fmt.Errorf("回源域名 %q 无效", o.Domain)
		}
		o.Domain = d
	}
	o.Sni = strings.TrimSpace(o.Sni)
	if o.Sni != "" {
		s, ok := hostname.Normalize(o.Sni, false)
		if !ok || s == "" {
			return fmt.Errorf("回源 SNI %q 无效", o.Sni)
		}
		o.Sni = s
	}
	o.RequestHeaders = cleanList(o.RequestHeaders)
	if err := validateHeaderLines(o.RequestHeaders); err != nil {
		return err
	}
	o.UpstreamProxy = proxyx.Normalize(o.UpstreamProxy)
	if o.UpstreamProxy == proxyx.Direct {
		o.UpstreamProxy = ""
	}
	if err := proxyx.Validate(o.UpstreamProxy); err != nil {
		return err
	}
	if o.Timeout < 0 || o.Timeout > maxOriginTimeout {
		return fmt.Errorf("回源超时需在 0 到 %d 秒之间（0 为默认 %d 秒）", maxOriginTimeout, defaultOriginTimeout)
	}
	if o.Name == "" {
		o.Name = o.Server
	}
	return nil
}

// timeout 返回生效的单次回源超时时间。
func (o *OriginConfig) timeout() time.Duration {
	if o.Timeout > 0 {
		return time.Duration(o.Timeout) * time.Second
	}
	return defaultOriginTimeout * time.Second
}

// splitOriginServer 拆出服务器地址中的主机与端口。服务器地址可为主机名、IPv4、IPv6 或带端口的写法。
func splitOriginServer(raw string) (host, port string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("为空")
	}
	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			h := s[1 : len(s)-1]
			if _, err := netip.ParseAddr(h); err != nil {
				return "", "", errors.New("IPv6 地址无效")
			}
			return h, "", nil
		}
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", "", errors.New("格式应为 [IPv6] 或 [IPv6]:端口")
		}
		return h, p, nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String(), "", nil
	}
	if strings.Count(s, ":") > 1 {
		return "", "", errors.New("IPv6 地址需加方括号")
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p, nil
	}
	if strings.Contains(s, ":") {
		return "", "", errors.New("端口无效")
	}
	return s, "", nil
}

// normalizeOriginHost 规范化源站主机名或 IP。
func normalizeOriginHost(host string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), true
	}
	h, ok := hostname.Normalize(host, false)
	return h, ok && h != ""
}

// endpoint 返回连接源站使用的协议、主机与端口（端口留空时按协议取默认端口）。
func (o *OriginConfig) endpoint() (scheme, host, port string) {
	scheme = o.Scheme
	if scheme == "" {
		scheme = "http"
	}
	host, port, _ = splitOriginServer(o.Server)
	if host == "" {
		host = o.Server
	}
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme, host, port
}

// tlsServerName 返回 HTTPS 回源校验证书与发送 SNI 使用的服务器名。
func (o *OriginConfig) tlsServerName() string {
	if o.Sni != "" {
		return o.Sni
	}
	if o.Domain != "" {
		return o.Domain
	}
	host, _, _ := splitOriginServer(o.Server)
	return host
}
