package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wangwanjie/gately/internal/fwopen"
	"github.com/wangwanjie/gately/internal/hops"
	"github.com/wangwanjie/gately/internal/iplist"
	"github.com/wangwanjie/gately/internal/l4proxy"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/netpipe"
	"github.com/wangwanjie/gately/internal/proxyx"
)

// StatsSnapshot 是一条规则的统计快照，用于 API 输出。
type StatsSnapshot struct {
	ActiveConns int64 `json:"activeConns"`
	TotalConns  int64 `json:"totalConns"`
	BytesIn     int64 `json:"bytesIn"`
	BytesOut    int64 `json:"bytesOut"`
	// Denied 为不满足来源 IP 名单或敲门要求而被拒绝的连接数
	Denied int64 `json:"denied"`
}

// runner 负责一条规则的全部监听器；规则对象在运行期间只读，配置变化时整体重建。
type runner struct {
	rule     Rule
	settings Settings
	log      *logbuf.Logger
	stats    *l4proxy.Stats
	denied   atomic.Int64
	srv      l4proxy.Server
	// filter 为编译后的来源 IP 访问控制，nil 表示不限制
	filter *iplist.Filter
	// routes 为模块级分流规则，连接建立时读取一次
	routes *routeSelector
	// transports 按上游代理设置缓存普通 HTTP 请求使用的客户端；CONNECT 直接拨号
	transports sync.Map
	// listenErrors 记录启动失败的监听项，供界面展示
	listenErrors []string
	// listening 为监听成功的端口
	listening []int
	// conns 记录当前处理的客户端连接，停止规则时主动关闭，避免半开连接让 Stop 等待到握手超时
	conns sync.Map
}

func newRunner(rule Rule, settings Settings, log *logbuf.Logger, routes *routeSelector) *runner {
	return &runner{
		rule:     rule,
		settings: settings,
		log:      log,
		stats:    &l4proxy.Stats{},
		filter:   rule.Access.Compile(),
		routes:   routes,
	}
}

// snapshot 输出规则统计。
func (r *runner) snapshot() StatsSnapshot {
	return StatsSnapshot{
		ActiveConns: r.stats.ActiveConns.Load(),
		TotalConns:  r.stats.TotalConns.Load(),
		BytesIn:     r.stats.BytesIn.Load(),
		BytesOut:    r.stats.BytesOut.Load(),
		Denied:      r.denied.Load(),
	}
}

// start 为每个端口建立监听。部分端口失败时其余端口照常工作。
func (r *runner) start(parent context.Context) error {
	ports, err := l4proxy.ParsePorts(r.rule.ListenPorts)
	if err != nil {
		return err
	}
	ctx := r.srv.Context(parent)
	limits := r.settings.effectiveLimits(r.rule)
	warnf := func(format string, args ...any) { r.log.Warnf(format, args...) }
	for _, p := range ports {
		addr := net.JoinHostPort(r.rule.ListenAddress, strconv.Itoa(p))
		if err := r.srv.ServeTCP(ctx, "tcp", addr, limits, warnf, func(conn net.Conn) {
			r.handle(ctx, conn)
		}); err != nil {
			msg := fmt.Sprintf("TCP %s 监听失败: %v", addr, err)
			r.listenErrors = append(r.listenErrors, msg)
			r.log.Errorf("%s", msg)
			continue
		}
		r.listening = append(r.listening, p)
		r.log.Infof("TCP %s 已启动（%s）", addr, protocolNames(r.rule.Protocols))
	}
	if len(r.listening) == 0 {
		r.stop()
		return errors.New("所有端口监听失败")
	}
	return nil
}

// stop 关闭全部监听器与连接，并等待协程退出。
func (r *runner) stop() {
	r.transports.Range(func(_, v any) bool {
		v.(*http.Transport).CloseIdleConnections()
		return true
	})
	// 先关闭已接入的连接，否则 Server.Stop 会等待 classify、relay 等协程，
	// 一个不发送首字节的客户端就能让规则保存卡到 firstDataTimeout。
	r.closeConns()
	done := make(chan struct{})
	go func() {
		r.srv.Stop()
		close(done)
	}()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			// accept 与关闭存在竞态，停止期间新接入的连接也要关掉
			r.closeConns()
		case <-deadline.C:
			r.log.Warnf("停止规则超时，仍有连接未退出")
			return
		}
	}
}

func (r *runner) closeConns() {
	r.conns.Range(func(k, _ any) bool {
		_ = k.(net.Conn).Close()
		return true
	})
}

// firewallPorts 返回自动放行防火墙需要放行的端口。
func (r *runner) firewallPorts() []fwopen.Port {
	return fwopen.ForListen("tcp", r.rule.ListenAddress, r.listening)
}

func protocolNames(list []string) string {
	if len(list) == 0 {
		return "socks5 / http"
	}
	out := ""
	for i, p := range list {
		if i > 0 {
			out += " / "
		}
		out += p
	}
	return out
}

// handle 处理一个新连接：先按来源 IP 名单与敲门授权判断，再按首字节区分 SOCKS5、HTTP 与敲门报文。
func (r *runner) handle(ctx context.Context, conn net.Conn) {
	r.conns.Store(conn, struct{}{})
	defer r.conns.Delete(conn)
	defer conn.Close()
	// 规则重启或模块停止时立即关闭连接，让 classify/relay 的阻塞读写退出
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	reason := r.filter.Reason(conn.RemoteAddr())
	// 只要求公网来源敲门时，内网、回环与链路本地来源直接放行；公网来源仍要持有授权
	if reason == iplist.DenyKnock && r.rule.KnockPublicOnly {
		if addr, ok := iplist.AddrOf(conn.RemoteAddr()); ok && trustedSource(addr) {
			reason = ""
		}
	}
	if reason == iplist.DenyList {
		r.denied.Add(1)
		r.log.Debugf("%s 不满足来源 IP 访问控制，已断开", conn.RemoteAddr())
		return
	}
	r.stats.ActiveConns.Add(1)
	r.stats.TotalConns.Add(1)
	defer r.stats.ActiveConns.Add(-1)

	br := bufio.NewReaderSize(conn, 4096)
	// 空连接只占用名额，等不到首个字节就断开
	_ = conn.SetReadDeadline(time.Now().Add(r.settings.firstDataTimeout(r.rule)))
	kind, err := classify(br, r.rule.SPAPort)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		if !errors.Is(err, net.ErrClosed) {
			r.log.Debugf("%s 没有收到有效的代理请求: %v", conn.RemoteAddr(), err)
		}
		return
	}
	// 没有敲门授权时仍要读完首字节：开着 SPAPort 的规则必须先认出敲门报文，否则报文本身也会被拒绝
	if reason == iplist.DenyKnock {
		if kind == kindSPA && r.rule.SPAPort {
			r.handleSPA(conn, br)
			return
		}
		r.denied.Add(1)
		r.log.Debugf("%s 没有有效的敲门授权，已断开", conn.RemoteAddr())
		return
	}
	switch kind {
	case kindSOCKS5:
		if !r.rule.hasProtocol(ProtoSocks5) {
			r.log.Debugf("%s 使用 SOCKS5 连接，但规则未开放该协议", conn.RemoteAddr())
			return
		}
		r.serveSOCKS5(ctx, conn, br)
	case kindHTTP:
		if !r.rule.hasProtocol(ProtoHTTP) {
			r.log.Debugf("%s 使用 HTTP 代理连接，但规则未开放该协议", conn.RemoteAddr())
			return
		}
		r.serveHTTP(ctx, conn, br)
	case kindSPA:
		r.handleSPA(conn, br)
	default:
		r.log.Debugf("%s 无法识别的代理协议，已断开", conn.RemoteAddr())
	}
}

// 连接类型，见 classify。
const (
	kindSOCKS5 = "socks5"
	kindHTTP   = "http"
	kindSPA    = "spa"
)

// classify 按首字节判断连接类型：SOCKS5 固定以 0x05 开头；HTTP 请求行一定含有空格；
// 敲门报文（fwknop -P tcp）是一串没有空格的 base64 字符。只读取缓冲区，不消费数据。
func classify(br *bufio.Reader, spaOn bool) (string, error) {
	first, err := br.Peek(1)
	if err != nil {
		return "", err
	}
	if first[0] == socks5Version {
		return kindSOCKS5, nil
	}
	// 16 字节足以覆盖常见 HTTP 方法与方法后的空格，而随机 base64 串出现空白的概率极低
	head, err := br.Peek(16)
	if err != nil && len(head) == 0 {
		return "", err
	}
	for _, c := range head {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			return kindHTTP, nil
		}
	}
	if !allBase64(head) {
		return "", fmt.Errorf("无法识别的协议")
	}
	if spaOn {
		return kindSPA, nil
	}
	return "", fmt.Errorf("无法识别的协议")
}

// allBase64 判断字节是否全部属于 base64 字符集。
func allBase64(b []byte) bool {
	for _, c := range b {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return len(b) > 0
}

// relay 在客户端与目标之间双向转发数据，返回后关闭目标连接。
func (r *runner) relay(ctx context.Context, client net.Conn, br *bufio.Reader, target net.Conn) {
	defer target.Close()
	defer hops.Track(client, target, hops.Hop{Module: ID, Rule: r.rule.Key})()
	in, out := netpipe.Join(ctx, drainedConn(client, br), target)
	r.stats.BytesIn.Add(in)
	r.stats.BytesOut.Add(out)
}

// prefixConn 先返回 bufio 缓冲区中已读入的数据，再把读取交给底层连接。
type prefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.r.Buffered() > 0 {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}

// drainedConn 在缓冲区还有预读数据时包一层，避免握手阶段读入的字节丢失。
func drainedConn(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &prefixConn{Conn: conn, r: br}
}

// newTransport 创建使用指定上游代理的 HTTP 客户端。
func (r *runner) newTransport(setting string) *http.Transport {
	timeout := r.settings.dialTimeout(r.rule)
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// 代理本身是显式的转发路径，目标多在内网或由上游代理解析，不套用「限制出站访问内网」
			return proxyx.DialUpstream(ctx, setting, addr, timeout)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
		ExpectContinueTimeout: time.Second,
	}
}

// isSelf 判断目标是否指向这条规则自己的监听端口：转发到自身会形成连接环，必须拒绝。
func (r *runner) isSelf(host string, port int) bool {
	if !slices.Contains(r.listening, port) {
		return false
	}
	if host == "" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Unmap().IsLoopback() {
			return true
		}
		if listen := net.ParseIP(r.rule.ListenAddress); listen != nil && listen.Equal(net.IP(addr.Unmap().AsSlice())) {
			return true
		}
		return false
	}
	return host == "localhost"
}

// transportFor 返回使用指定上游代理的 HTTP 客户端，按设置缓存。
func (r *runner) transportFor(setting string) *http.Transport {
	if v, ok := r.transports.Load(setting); ok {
		return v.(*http.Transport)
	}
	tr := r.newTransport(setting)
	if v, loaded := r.transports.LoadOrStore(setting, tr); loaded {
		tr.CloseIdleConnections()
		return v.(*http.Transport)
	}
	return tr
}

// upstreamFor 按分流规则选择上游代理：命中的规则优先，没有命中时使用监听规则自己的设置。
func (r *runner) upstreamFor(host string, port int) (*compiledRoute, string) {
	if route := r.routes.match(host, port); route != nil {
		route.stat.hits.Add(1)
		return route, route.upstream
	}
	return nil, r.rule.UpstreamProxy
}

// dialTarget 连接目标：先按分流规则选择上游代理，上游失败时按规则设置拒绝或改为直连。
func (r *runner) dialTarget(ctx context.Context, host string, port int) (net.Conn, error) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	timeout := r.settings.dialTimeout(r.rule)
	route, setting := r.upstreamFor(host, port)
	conn, err := proxyx.DialUpstream(ctx, setting, target, timeout)
	if err == nil {
		if route != nil {
			r.log.Debugf("命中分流规则「%s」，经 %s 连接 %s", route.name, proxyx.Describe(setting), target)
		}
		return conn, nil
	}
	if route == nil {
		return nil, err
	}
	route.stat.errors.Add(1)
	if route.onFailure == FailureDirect {
		r.log.Warnf("分流规则「%s」经上游代理连接 %s 失败: %v，按设置改为直连", route.name, target, err)
		return proxyx.DialUpstream(ctx, "", target, timeout)
	}
	return nil, err
}

// trustedSource 判断来源是否属于内网、回环、链路本地或运营商级 NAT：这些来源无需敲门。
func trustedSource(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnatPrefix.Contains(a)
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
