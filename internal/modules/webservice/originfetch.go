package webservice

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/wangwanjie/gately/internal/fsperm"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/proxyx"
	"github.com/wangwanjie/gately/internal/resolver"
)

// originMaxFileBytes 为单次回源可写入本地文件的最大字节数。
const originMaxFileBytes = 1 << 30

// originFetcher 按站点的回源配置把源站文件拉取到本地静态目录。
type originFetcher struct {
	cfg    OriginConfig
	root   string
	guard  *fsperm.Guard
	client *http.Client
	log    *logbuf.Logger
	site   string
	group  singleflight.Group
}

// newOriginFetcher 为一条静态文件映射创建回源拉取器。root 为本地静态目录，guard 用于避免写入被屏蔽的配置目录。
func newOriginFetcher(cfg OriginConfig, root string, guard *fsperm.Guard, log *logbuf.Logger, site string) *originFetcher {
	_, host, port := cfg.endpoint()
	target := net.JoinHostPort(host, port)
	timeout := cfg.timeout()
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify, ServerName: cfg.tlsServerName(), ClientSessionCache: sharedSessionCache},
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if u, _ := proxyx.Resolve(cfg.UpstreamProxy); u != nil {
				return proxyx.DialUpstream(ctx, cfg.UpstreamProxy, target, timeout)
			}
			return resolver.Dialer(dialer).DialContext(ctx, network, target)
		},
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if !cfg.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &originFetcher{cfg: cfg, root: root, guard: guard, client: client, log: log, site: site}
}

// ensure 确保本地静态目录下存在文件 name：本地已有普通文件时直接返回 true；
// 缺失时从源站拉取并原子写入本地对应路径，成功返回 true；源站返回 404/410 或无响应时返回 false；
// 其它失败返回 error。name 为以 / 开头的站内路径。
func (o *originFetcher) ensure(r *http.Request, name string) (bool, error) {
	name = cleanReqPath(name)
	rel := strings.TrimPrefix(name, "/")
	if rel == "" {
		return false, nil
	}
	dst := filepath.Join(o.root, filepath.FromSlash(rel))
	if o.guard != nil && o.guard.Hidden(dst) {
		return false, nil
	}
	if found, err := localOriginFile(dst); err != nil || found {
		return found, err
	}
	query := ""
	if r != nil && r.URL != nil {
		query = r.URL.RawQuery
	}
	v, err, _ := o.group.Do(name, func() (any, error) {
		if found, err := localOriginFile(dst); err != nil || found {
			return found, err
		}
		return o.fetch(name, query, dst)
	})
	if err != nil {
		return false, err
	}
	found, _ := v.(bool)
	return found, nil
}

// localOriginFile 判断本地目标路径是否已经是可用的普通文件。
func localOriginFile(dst string) (bool, error) {
	info, err := os.Stat(dst)
	if err == nil {
		return info.Mode().IsRegular(), nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("检查本地文件 %s 失败: %w", dst, err)
}

// originFileURL 构造源站请求地址：按回源域名设置 Host，回源路径前缀接在文件路径前，保留访客查询串。
func (o *originFetcher) originFileURL(name, query string) string {
	scheme, host, port := o.cfg.endpoint()
	urlHost := o.cfg.Domain
	if urlHost == "" {
		defaultPort := "80"
		if scheme == "https" {
			defaultPort = "443"
		}
		if port == defaultPort {
			urlHost = host
		} else {
			urlHost = net.JoinHostPort(host, port)
		}
	}
	p := path.Join("/", o.cfg.BasePath, strings.TrimPrefix(name, "/"))
	u := &url.URL{Scheme: scheme, Host: originBracketHost(urlHost), Path: p, RawQuery: query}
	return u.String()
}

// originBracketHost 为 IPv6 主机加上方括号，供 URL 主机与 Host 头使用。
func originBracketHost(host string) string {
	h := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if ip, err := netip.ParseAddr(h); err == nil && ip.Is6() {
		return "[" + h + "]"
	}
	return host
}

// fetch 从源站拉取 name 并写入 dst，返回是否找到文件。
func (o *originFetcher) fetch(name, query, dst string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), o.cfg.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.originFileURL(name, query), nil)
	if err != nil {
		return false, fmt.Errorf("构造回源请求失败: %w", err)
	}
	if o.cfg.Domain != "" {
		req.Host = originBracketHost(o.cfg.Domain)
	}
	applyHeaders(req.Header, o.cfg.RequestHeaders)
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
		req.Header.Del("Host")
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("回源请求 %s 失败: %w", name, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		// 继续写入本地文件
	case http.StatusNotFound, http.StatusGone:
		return false, nil
	default:
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return false, fmt.Errorf("回源 %s 返回重定向 %d（未开启跟随重定向）", name, resp.StatusCode)
		}
		return false, fmt.Errorf("回源 %s 返回状态码 %d", name, resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, fmt.Errorf("创建本地目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".gately-origin-*")
	if err != nil {
		return false, fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, originMaxFileBytes+1))
	if err != nil {
		return false, fmt.Errorf("读取源站响应失败: %w", err)
	}
	if n > originMaxFileBytes {
		return false, fmt.Errorf("源站文件 %s 超过 %d 字节上限", name, originMaxFileBytes)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("写入本地文件失败: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return false, fmt.Errorf("设置本地文件权限失败: %w", err)
	}
	modTime := time.Now()
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			modTime = t
		}
	}
	_ = os.Chtimes(tmpName, modTime, modTime)
	if err := os.Rename(tmpName, dst); err != nil {
		return false, fmt.Errorf("保存回源文件失败: %w", err)
	}
	keep = true
	if o.log != nil {
		o.log.Infof("站点 %s 从源站拉取静态文件 %s 并保存到本地", o.site, name)
	}
	return true, nil
}

// staticOriginCandidates 返回本地静态文件缺失时依次向源站请求的候选路径，
// 与静态文件处理器的查找顺序一致：目录取 index.html；CleanURLs 再尝试 .html 与 /index.html；
// SPAFallback 最后以根目录 index.html 兜底。
func staticOriginCandidates(requestPath, p string, cleanURLs, spaFallback bool) []string {
	if strings.HasSuffix(requestPath, "/") {
		return []string{path.Join(p, "index.html")}
	}
	candidates := []string{p}
	if cleanURLs {
		candidates = append(candidates, p+".html", path.Join(p, "index.html"))
	}
	if spaFallback && !isStaticAssetPath(p) {
		candidates = append(candidates, "/index.html")
	}
	return candidates
}
