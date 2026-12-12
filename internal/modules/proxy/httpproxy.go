package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// serveHTTP 处理一个 HTTP 代理请求：CONNECT 建立隧道，其余方法按绝对 URI 转发。
// 每个连接只处理一个请求，响应带 Connection: close，客户端会为下一个请求重新连接。
func (r *runner) serveHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	req, err := http.ReadRequest(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		r.log.Debugf("%s HTTP 请求解析失败: %v", conn.RemoteAddr(), err)
		return
	}
	defer req.Body.Close()
	if !r.httpAuthorized(req) {
		r.log.Warnf("%s HTTP 代理认证失败", conn.RemoteAddr())
		writeHTTPError(conn, http.StatusProxyAuthRequired, "需要代理认证")
		return
	}
	if req.Method == http.MethodConnect {
		r.serveConnect(ctx, conn, br, req)
		return
	}
	r.serveForward(ctx, conn, req)
}

// httpAuthorized 校验 Proxy-Authorization: Basic；没有配置账号时全部放行（由 IP 名单与敲门规则兜底）。
func (r *runner) httpAuthorized(req *http.Request) bool {
	if len(r.rule.Users) == 0 {
		return true
	}
	const prefix = "basic "
	h := req.Header.Get("Proxy-Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return false
	}
	name, pass, ok := strings.Cut(string(raw), ":")
	return ok && r.checkPassword(name, pass)
}

// serveConnect 处理 CONNECT 隧道（HTTPS 代理的主要用法）。
func (r *runner) serveConnect(ctx context.Context, conn net.Conn, br *bufio.Reader, req *http.Request) {
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	host, port, err := splitTarget(target, 443)
	if err != nil {
		writeHTTPError(conn, http.StatusBadRequest, "CONNECT 目标无效")
		return
	}
	if r.isSelf(host, port) {
		r.log.Warnf("%s HTTP CONNECT 尝试连接代理自身 %s，已拒绝", conn.RemoteAddr(), target)
		writeHTTPError(conn, http.StatusForbidden, "不允许连接代理自身")
		return
	}
	up, err := r.dialTarget(ctx, host, port)
	if err != nil {
		r.log.Debugf("%s HTTP CONNECT %s 失败: %v", conn.RemoteAddr(), target, err)
		writeHTTPError(conn, http.StatusBadGateway, "无法连接目标")
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		up.Close()
		return
	}
	r.log.Debugf("%s HTTP CONNECT %s", conn.RemoteAddr(), target)
	r.relay(ctx, conn, br, up)
}

// serveForward 转发普通的 HTTP 代理请求（请求行是绝对 URI）。
func (r *runner) serveForward(ctx context.Context, conn net.Conn, req *http.Request) {
	if !req.URL.IsAbs() || req.URL.Host == "" {
		writeHTTPError(conn, http.StatusBadRequest, "请使用绝对 URI 访问代理")
		return
	}
	port := 80
	if req.URL.Scheme == "https" {
		port = 443
	}
	host, n, err := splitTarget(req.URL.Host, port)
	if err != nil {
		writeHTTPError(conn, http.StatusBadRequest, "目标地址无效")
		return
	}
	if r.isSelf(host, n) {
		r.log.Warnf("%s HTTP 代理尝试连接代理自身 %s，已拒绝", conn.RemoteAddr(), req.URL.Host)
		writeHTTPError(conn, http.StatusForbidden, "不允许连接代理自身")
		return
	}
	route, setting := r.upstreamFor(host, n)
	out := req.Clone(ctx)
	out.RequestURI = ""
	out.Header = req.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	removeHopHeaders(out.Header)
	resp, err := r.transportFor(setting).RoundTrip(out)
	if err != nil && route != nil {
		route.stat.errors.Add(1)
		// 没有请求体时可以安全重试一次；有请求体时 body 已被消费，不能改为直连
		if route.onFailure == FailureDirect && req.ContentLength == 0 {
			r.log.Warnf("分流规则「%s」经上游代理访问 %s 失败: %v，按设置改为直连", route.name, req.URL, err)
			retry := req.Clone(ctx)
			retry.RequestURI = ""
			retry.Header = req.Header.Clone()
			retry.Header.Del("Proxy-Authorization")
			retry.Header.Del("Proxy-Connection")
			removeHopHeaders(retry.Header)
			resp, err = r.transportFor("").RoundTrip(retry)
		}
	}
	if err != nil {
		if route != nil {
			r.log.Debugf("%s HTTP %s %s 失败（分流规则「%s」）: %v", conn.RemoteAddr(), req.Method, req.URL, route.name, err)
		} else {
			r.log.Debugf("%s HTTP %s %s 失败: %v", conn.RemoteAddr(), req.Method, req.URL, err)
		}
		writeHTTPError(conn, http.StatusBadGateway, "无法连接目标")
		return
	}
	defer resp.Body.Close()
	// 每个连接只处理一个请求，明确告知客户端关闭连接
	resp.Close = true
	resp.Header.Set("Connection", "close")
	r.log.Debugf("%s HTTP %s %s", conn.RemoteAddr(), req.Method, req.URL)
	cw := &countingWriter{w: conn}
	if err := resp.Write(cw); err != nil {
		r.log.Debugf("%s 写回响应失败: %v", conn.RemoteAddr(), err)
	}
	r.stats.BytesOut.Add(cw.n)
}

// errInvalidPort 表示目标端口无效。
var errInvalidPort = errors.New("端口无效")

// splitTarget 拆分 host:port，未写端口时使用 def。
func splitTarget(target string, def int) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host, portStr = target, strconv.Itoa(def)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errInvalidPort
	}
	if host == "" {
		return "", 0, errInvalidPort
	}
	return host, port, nil
}

// hopHeaders 是逐跳头部，不能原样转发给目标。
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// removeHopHeaders 去掉逐跳头部，以及 Connection 头中列出的字段。
func removeHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// writeHTTPError 写入一个简短的错误响应并关闭连接。
func writeHTTPError(w io.Writer, code int, msg string) {
	text := http.StatusText(code)
	if code == http.StatusProxyAuthRequired {
		_, _ = io.WriteString(w, "HTTP/1.1 407 Proxy Authentication Required\r\n"+
			"Proxy-Authenticate: Basic realm=\"gately\", charset=\"UTF-8\"\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"+msg+"\n")
		return
	}
	_, _ = io.WriteString(w, "HTTP/1.1 "+strconv.Itoa(code)+" "+text+"\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"+msg+"\n")
}

// countingWriter 统计写回客户端的字节数。
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
