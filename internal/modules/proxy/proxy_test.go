package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/iplist"
	"github.com/wangwanjie/gately/internal/knockgate"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// freePort 获取一个当前空闲的 TCP 端口。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// tcpEcho 启动一个回显服务。
func tcpEcho(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func testSettings() Settings {
	s := defaultSettings()
	s.DialTimeout = 2
	s.FirstDataTimeout = 5
	return s
}

func testLogger() *logbuf.Logger {
	return logbuf.New(200, log.New(io.Discard, "", 0)).Logger("test")
}

// startRunner 校验规则并启动，返回代理端口。
func startRunner(t *testing.T, rule Rule) (int, *runner) {
	t.Helper()
	if rule.ListenAddress == "" {
		rule.ListenAddress = "127.0.0.1"
	}
	port := freePort(t)
	rule.ListenPorts = strconv.Itoa(port)
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	r := newRunner(rule, testSettings(), testLogger(), newRouteSelector())
	if err := r.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.stop)
	return port, r
}

// socks5Dial 完成 SOCKS5 握手与 CONNECT，返回已建立的连接与应答码。
func socks5Dial(t *testing.T, proxyPort int, host string, port int, user, pass string) (net.Conn, byte) {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if user != "" {
		if _, err := conn.Write([]byte{socks5Version, 1, socks5UserPass}); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := conn.Write([]byte{socks5Version, 1, socks5NoAuth}); err != nil {
			t.Fatal(err)
		}
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatalf("读取协商结果失败: %v", err)
	}
	if user != "" {
		if resp[1] != socks5UserPass {
			t.Fatalf("应选择用户名/密码认证，实际 %#x", resp[1])
		}
		req := []byte{socks5AuthVersion, byte(len(user))}
		req = append(req, user...)
		req = append(req, byte(len(pass)))
		req = append(req, pass...)
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			t.Fatalf("读取认证结果失败: %v", err)
		}
		if ar[1] != 0 {
			return conn, ar[1]
		}
	} else if resp[1] != socks5NoAuth {
		t.Fatalf("应选择无认证，实际 %#x", resp[1])
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("测试只支持 IPv4 目标: %s", host)
	}
	req := []byte{socks5Version, socks5CmdConnect, 0, socks5AtypIPv4}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		t.Fatalf("读取 CONNECT 结果失败: %v", err)
	}
	// 读取 BND.ADDR / BND.PORT
	switch head[3] {
	case socks5AtypIPv4:
		var rest [6]byte
		_, _ = io.ReadFull(conn, rest[:])
	case socks5AtypIPv6:
		var rest [18]byte
		_, _ = io.ReadFull(conn, rest[:])
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, head[1]
}

func TestRuleValidate(t *testing.T) {
	base := Rule{ListenPorts: "1080"}
	r := base
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(r.Protocols) != 2 {
		t.Fatalf("留空应同时开放两种协议，实际 %v", r.Protocols)
	}
	r = base
	r.Protocols = []string{"socks4"}
	if err := r.Validate(); err == nil {
		t.Fatal("应拒绝不支持的协议")
	}
	r = base
	r.Users = []User{{Name: "alice", Password: "short"}}
	if err := r.Validate(); err == nil {
		t.Fatal("应拒绝过短的密码")
	}
	r = base
	r.Users = []User{{Name: "alice", Password: "secret123"}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	hash := r.Users[0].Password
	if !isBcryptHash(hash) {
		t.Fatalf("密码应保存为 bcrypt 哈希，实际 %q", hash)
	}
	r.Users[0].Password = hash
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.Users[0].Password != hash {
		t.Fatal("已是哈希的密码不应再次哈希")
	}
}

func TestSocks5Connect(t *testing.T) {
	echo := tcpEcho(t)
	port, r := startRunner(t, Rule{Enable: true, Protocols: []string{ProtoSocks5}})
	conn, rep := socks5Dial(t, port, "127.0.0.1", echo, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("CONNECT 失败，应答码 %#x", rep)
	}
	msg := []byte("hello gately proxy")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("回显不一致: %q", buf)
	}
	if got := r.snapshot().TotalConns; got != 1 {
		t.Fatalf("连接计数应为 1，实际 %d", got)
	}
}

func TestSocks5Auth(t *testing.T) {
	echo := tcpEcho(t)
	port, _ := startRunner(t, Rule{
		Enable:    true,
		Protocols: []string{ProtoSocks5},
		Users:     []User{{Name: "alice", Password: "secret123"}},
	})
	conn, rep := socks5Dial(t, port, "127.0.0.1", echo, "alice", "wrong-pass")
	if rep == socks5RepSuccess {
		t.Fatal("错误密码应被拒绝")
	}
	conn.Close()

	conn, rep = socks5Dial(t, port, "127.0.0.1", echo, "alice", "secret123")
	if rep != socks5RepSuccess {
		t.Fatalf("正确密码应通过，应答码 %#x", rep)
	}
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ok" {
		t.Fatalf("回显不一致: %q", buf)
	}
}

func TestKnockGating(t *testing.T) {
	knockgate.Default.SetRules([]knockgate.Rule{{Key: "k-proxy", Name: "代理敲门", Enable: true}})
	t.Cleanup(func() {
		knockgate.Default.Clear()
		knockgate.Default.SetRules(nil)
	})
	echo := tcpEcho(t)
	port, r := startRunner(t, Rule{
		Enable:    true,
		Protocols: []string{ProtoSocks5},
		Access:    iplist.Access{Knock: "k-proxy"},
	})

	// 没有敲门授权：连接被立即关闭
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{socks5Version, 1, socks5NoAuth})
	var b [2]byte
	if _, err := io.ReadFull(conn, b[:]); err == nil {
		t.Fatal("没有敲门授权时应断开连接")
	}
	conn.Close()
	if got := r.snapshot().Denied; got != 1 {
		t.Fatalf("拒绝计数应为 1，实际 %d", got)
	}

	// 登记授权后即可使用
	if err := knockgate.Default.Allow(netip.MustParseAddr("127.0.0.1"), "k-proxy", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	conn, rep := socks5Dial(t, port, "127.0.0.1", echo, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("敲门授权后应放行，应答码 %#x", rep)
	}
	if _, err := conn.Write([]byte("knock")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPConnect(t *testing.T) {
	echo := tcpEcho(t)
	port, _ := startRunner(t, Rule{Enable: true, Protocols: []string{ProtoHTTP}})
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(echo))
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT 应成功，实际 %s", resp.Status)
	}
	if _, err := conn.Write([]byte("tunnel")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "tunnel" {
		t.Fatalf("隧道数据不一致: %q", buf)
	}
}

func TestHTTPForward(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 代理应去掉自己的认证头，目标不应看到
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("Proxy-Authorization 不应转发给目标")
		}
		_, _ = io.WriteString(w, "hello-from-origin")
	}))
	defer origin.Close()
	port, _ := startRunner(t, Rule{Enable: true, Protocols: []string{ProtoHTTP}})
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-from-origin" {
		t.Fatalf("响应不一致: %q", body)
	}
	if !resp.Close {
		t.Fatal("响应应要求关闭连接")
	}
}

func TestHTTPRequiresAuth(t *testing.T) {
	port, _ := startRunner(t, Rule{
		Enable:    true,
		Protocols: []string{ProtoHTTP},
		Users:     []User{{Name: "alice", Password: "secret123"}},
	})
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := client.Get("http://example.invalid/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("应要求代理认证，实际 %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Proxy-Authenticate"), "Basic") {
		t.Fatalf("缺少 Proxy-Authenticate 头: %v", resp.Header)
	}
}

func TestSPASubmission(t *testing.T) {
	type got struct {
		packet []byte
		src    netip.Addr
		via    string
	}
	ch := make(chan got, 1)
	knockgate.Default.SetSubmitter(func(packet []byte, src netip.Addr, via string) error {
		ch <- got{packet: append([]byte(nil), packet...), src: src, via: via}
		return nil
	})
	t.Cleanup(func() { knockgate.Default.SetSubmitter(nil) })

	port, _ := startRunner(t, Rule{Enable: true, Protocols: []string{ProtoSocks5}, SPAPort: true})
	payload := []byte(strings.Repeat("A", 128))
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-ch:
		if !bytes.Equal(v.packet, payload) {
			t.Fatalf("上报的报文不一致，长度 %d", len(v.packet))
		}
		if v.src != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("上报的来源地址不对: %s", v.src)
		}
		if !strings.HasPrefix(v.via, "TCP ") {
			t.Fatalf("通道说明不对: %q", v.via)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("敲门报文没有交给端口敲门模块")
	}
}

func TestModuleStartStop(t *testing.T) {
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	rule := Rule{Key: "r1", Enable: true, ListenAddress: "127.0.0.1", ListenPorts: strconv.Itoa(port), Protocols: []string{ProtoSocks5}}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ID, fileConfig{Settings: testSettings(), Rules: []Rule{rule}}); err != nil {
		t.Fatal(err)
	}
	m := New()
	if err := m.Init(module.Env{Store: store, Logs: logbuf.New(100, log.New(io.Discard, "", 0))}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("模块启动后端口应可连接: %v", err)
	}
	conn.Close()
	if items := m.Summary(); len(items) == 0 || items[0].Value != "1 / 1" {
		t.Fatalf("总览摘要不对: %v", items)
	}
}

// checkRule 拒绝在已被敲门防火墙拦截的端口上接收 TCP 敲门报文。
func TestCheckRuleRejectsProtectedSPAPort(t *testing.T) {
	port := freePort(t)
	knockgate.Default.SetProtected([]string{"tcp/" + strconv.Itoa(port)})
	t.Cleanup(func() { knockgate.Default.SetProtected(nil) })
	m := New()
	rule := Rule{Key: "r1", Enable: true, ListenAddress: "127.0.0.1", ListenPorts: strconv.Itoa(port), Protocols: []string{ProtoSocks5}, SPAPort: true}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := m.checkRule(&rule); err == nil {
		t.Fatal("端口被防火墙拦截时不应允许在该端口接收敲门报文")
	}
	rule.SPAPort = false
	rule.Access.Knock = ""
	if err := m.checkRule(&rule); err != nil {
		t.Fatalf("关闭 SPAPort 后应允许: %v", err)
	}
}

// fakeConnectProxy 启动一个 HTTP CONNECT 代理，记录每次请求的目标后返回 200。
func fakeConnectProxy(t *testing.T) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				got <- req.Host
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.Copy(io.Discard, br)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestTrustedSource(t *testing.T) {
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.1.2.3", true},
		{"192.168.1.10", true},
		{"172.16.0.9", true},
		{"169.254.1.1", true},
		{"100.64.0.1", true},
		{"::1", true},
		{"fc00::1", true},
		{"8.8.8.8", false},
		{"2001:4860:4860::8888", false},
	} {
		if got := trustedSource(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("trustedSource(%s)=%v，应为 %v", c.addr, got, c.want)
		}
	}
}

func TestRouteValidate(t *testing.T) {
	r := Route{Name: "GitHub", Domains: []string{"GitHub.com", "*.GitHubusercontent.com"}, Ports: "443,22", Upstream: "socks5h://u:p@127.0.0.1:1080"}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Domains, []string{"github.com", ".githubusercontent.com"}) {
		t.Fatalf("域名未规范化: %v", r.Domains)
	}
	if r.OnFailure != FailureReject {
		t.Fatalf("默认失败策略应为 reject，实际 %q", r.OnFailure)
	}
	bad := Route{Name: "x", Domains: []string{"https://github.com"}, Upstream: "direct"}
	if err := bad.Validate(); err == nil {
		t.Fatal("带协议的域名应被拒绝")
	}
	bad = Route{Name: "x", Upstream: "direct"}
	if err := bad.Validate(); err == nil {
		t.Fatal("没有域名和 IP 应被拒绝")
	}
	direct := Route{Name: "x", Domains: []string{"github.com"}}
	if err := direct.Validate(); err != nil {
		t.Fatal(err)
	}
	if direct.Upstream != "direct" {
		t.Fatalf("留空上游应规范化为 direct，实际 %q", direct.Upstream)
	}
}

func TestRouteMatch(t *testing.T) {
	r := &compiledRoute{
		domains: []string{"github.com", ".githubusercontent.com"},
		ips:     []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		ports:   []int{443, 22},
	}
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"github.com", 443, true},
		{"api.github.com", 443, false},
		{"raw.githubusercontent.com", 443, true},
		{"githubusercontent.com", 443, true},
		{"github.com", 80, false},
		{"203.0.113.9", 22, true},
		{"203.0.114.9", 22, false},
		{"example.com", 443, false},
	}
	for _, c := range cases {
		if got := r.match(c.host, c.port); got != c.want {
			t.Errorf("match(%s:%d)=%v，应为 %v", c.host, c.port, got, c.want)
		}
	}
}

func TestRouteSelection(t *testing.T) {
	githubPort, githubGot := fakeConnectProxy(t)
	defaultPort, defaultGot := fakeConnectProxy(t)
	sel := newRouteSelector()
	table, _ := compileRoutes([]Route{{
		Key: "r1", Name: "GitHub", Enable: true,
		Domains: []string{"github.com", ".githubusercontent.com"}, Ports: "443",
		Upstream: "http://127.0.0.1:" + strconv.Itoa(githubPort), OnFailure: FailureReject,
	}}, map[string]*routeStat{})
	sel.table.Store(table)
	r := newRunner(Rule{
		UpstreamProxy: "http://127.0.0.1:" + strconv.Itoa(defaultPort),
	}, testSettings(), testLogger(), sel)

	conn, err := r.dialTarget(context.Background(), "github.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := <-githubGot; got != "github.com:443" {
		t.Fatalf("GitHub 应走专用上游，实际 %q", got)
	}

	conn, err = r.dialTarget(context.Background(), "example.org", 443)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := <-defaultGot; got != "example.org:443" {
		t.Fatalf("其他域名应走默认上游，实际 %q", got)
	}
}

func TestRouteFailureDirect(t *testing.T) {
	deadPort := freePort(t)
	echo := tcpEcho(t)
	sel := newRouteSelector()
	table, _ := compileRoutes([]Route{{
		Key: "r1", Name: "回退", Enable: true,
		IPList:   []string{"127.0.0.1"},
		Upstream: "http://127.0.0.1:" + strconv.Itoa(deadPort), OnFailure: FailureDirect,
	}}, map[string]*routeStat{})
	sel.table.Store(table)
	r := newRunner(Rule{}, testSettings(), testLogger(), sel)
	conn, err := r.dialTarget(context.Background(), "127.0.0.1", echo)
	if err != nil {
		t.Fatalf("上游失败时应按设置改为直连: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("fallback")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "fallback" {
		t.Fatalf("直连数据不一致: %q", buf)
	}
}

func TestKnockPublicOnly(t *testing.T) {
	knockgate.Default.SetRules([]knockgate.Rule{{Key: "k-lan", Name: "内网免敲门", Enable: true}})
	t.Cleanup(func() {
		knockgate.Default.Clear()
		knockgate.Default.SetRules(nil)
	})
	echo := tcpEcho(t)
	port, _ := startRunner(t, Rule{
		Enable:          true,
		Protocols:       []string{ProtoSocks5},
		Access:          iplist.Access{Knock: "k-lan"},
		KnockPublicOnly: true,
	})
	conn, rep := socks5Dial(t, port, "127.0.0.1", echo, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("内网来源应免敲门，应答码 %#x", rep)
	}
	if _, err := conn.Write([]byte("lan")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
}

func TestRouteOrderAndDisable(t *testing.T) {
	sel := newRouteSelector()
	table, _ := compileRoutes([]Route{
		{Key: "a", Name: "A", Enable: true, Domains: []string{"github.com"}, Upstream: "socks5://127.0.0.1:1"},
		{Key: "b", Name: "B", Enable: true, Domains: []string{"github.com"}, Upstream: "socks5://127.0.0.1:2"},
	}, map[string]*routeStat{})
	sel.table.Store(table)
	if got := sel.match("github.com", 443); got == nil || got.key != "a" {
		t.Fatalf("应按顺序命中第一条，实际 %+v", got)
	}
	table, _ = compileRoutes([]Route{
		{Key: "a", Name: "A", Enable: false, Domains: []string{"github.com"}, Upstream: "socks5://127.0.0.1:1"},
		{Key: "b", Name: "B", Enable: true, Domains: []string{"github.com"}, Upstream: "socks5://127.0.0.1:2"},
	}, map[string]*routeStat{})
	sel.table.Store(table)
	if got := sel.match("github.com", 443); got == nil || got.key != "b" {
		t.Fatalf("停用的规则应被跳过，实际 %+v", got)
	}
}

func TestCheckRouteRejectsSelf(t *testing.T) {
	m := New()
	m.cfg.Rules = []Rule{{Key: "l1", Enable: true, ListenAddress: "127.0.0.1", ListenPorts: "1080"}}
	r := Route{Name: "loop", Domains: []string{"github.com"}, Upstream: "socks5://127.0.0.1:1080"}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := m.checkRoute(&r); err == nil {
		t.Fatal("上游指向自己的监听端口时应被拒绝")
	}
}
