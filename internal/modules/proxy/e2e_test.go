//go:build !no_knock

package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/iplist"
	"github.com/wangwanjie/gately/internal/knockgate"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
	"github.com/wangwanjie/gately/internal/modules/knock"
	"github.com/wangwanjie/gately/internal/spa"
)

// nonLoopbackIPv4 返回本机一块非回环 IPv4 地址；没有时跳过需要真实来源地址的测试。
func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, ok := a.(*net.IPNet); ok {
			if ip := p.IP.To4(); ip != nil && !ip.IsLoopback() {
				return ip.String()
			}
		}
	}
	t.Skip("没有非回环 IPv4 地址，跳过")
	return ""
}

// TestEndToEndSPAAdmission 真实启动端口敲门模块与代理模块：向代理端口发送 TCP 敲门报文前被拒绝，
// 敲门成功后 SOCKS5 可用。敲门模块拒绝放行回环地址，因此经本机非回环地址连接。
func TestEndToEndSPAAdmission(t *testing.T) {
	ip := netip.MustParseAddr(nonLoopbackIPv4(t))
	proxyPort := freePort(t)
	echoPort := tcpEcho(t)

	ctx := context.Background()
	logs := logbuf.New(200, log.New(io.Discard, "", 0))
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	enc := make([]byte, 32)
	hmac := make([]byte, 64)
	_, _ = rand.Read(enc)
	_, _ = rand.Read(hmac)
	knockCfg := map[string]any{
		"settings": map[string]any{"port": 0, "autoFirewall": false, "allowLan": true, "allowList": []string{}, "maxAge": 120},
		"rules": []any{map[string]any{
			"key": "e2e-knock", "name": "端到端敲门", "enable": true,
			"ports": []string{"tcp/" + strconv.Itoa(proxyPort)}, "firewall": false,
			"encKey":   base64.StdEncoding.EncodeToString(enc),
			"hmacKey":  base64.StdEncoding.EncodeToString(hmac),
			"hmacType": "sha256", "timeout": 60, "remark": "",
		}},
	}
	raw, _ := json.Marshal(knockCfg)
	if err := store.WriteRaw("knock", raw); err != nil {
		t.Fatal(err)
	}
	knockMod := knock.New()
	if err := knockMod.Init(module.Env{Store: store, Logs: logs}); err != nil {
		t.Fatal(err)
	}
	if err := knockMod.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = knockMod.Stop() })

	rule := Rule{
		Key: "e2e-proxy", Enable: true, ListenAddress: "0.0.0.0", ListenPorts: strconv.Itoa(proxyPort),
		Protocols: []string{ProtoSocks5}, SPAPort: true,
		Access: iplist.Access{Knock: "e2e-knock"},
	}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ID, fileConfig{Settings: testSettings(), Rules: []Rule{rule}}); err != nil {
		t.Fatal(err)
	}
	proxyMod := New()
	if err := proxyMod.Init(module.Env{Store: store, Logs: logs}); err != nil {
		t.Fatal(err)
	}
	if err := proxyMod.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyMod.Stop() })

	addr := net.JoinHostPort(ip.String(), strconv.Itoa(proxyPort))
	// 未敲门：连接被关闭
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{socks5Version, 1, socks5NoAuth})
	var b [2]byte
	if _, err := io.ReadFull(conn, b[:]); err == nil {
		t.Fatal("未敲门时应断开")
	}
	conn.Close()

	// 发送真实 SPA 报文（fwknop -P tcp 的等价物）
	pkt, err := spa.Encode(spa.Message{
		User: "e2e", Timestamp: time.Now().Unix(), Type: spa.AccessMsg,
		Access: []spa.Access{{Proto: "tcp", Port: proxyPort}},
	}, spa.Key{Enc: enc, HMAC: hmac, HMACType: spa.HMACSHA256}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conn, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	for !knockgate.Default.Allowed(ip, "e2e-knock") {
		if time.Now().After(deadline) {
			t.Fatal("敲门后没有登记授权")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 敲门成功后通过 SOCKS5 访问回显服务
	conn, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{socks5Version, 1, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	if _, err := io.ReadFull(br, b[:]); err != nil {
		t.Fatal(err)
	}
	req := []byte{socks5Version, socks5CmdConnect, 0, socks5AtypIPv4, 127, 0, 0, 1}
	req = append(req, byte(echoPort>>8), byte(echoPort))
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		t.Fatal(err)
	}
	if head[1] != socks5RepSuccess {
		t.Fatalf("敲门后 CONNECT 应成功，应答码 %#x", head[1])
	}
	var rest [6]byte
	_, _ = io.ReadFull(br, rest[:])
	if _, err := conn.Write([]byte("spa")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "spa" {
		t.Fatalf("数据不一致: %q", buf)
	}
}
