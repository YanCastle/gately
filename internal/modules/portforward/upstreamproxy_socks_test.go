package portforward

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"
)

// socks5Proxy 启动一个最小 SOCKS5 代理（RFC 1928 / 1929），只实现 CONNECT，
// 返回代理地址、收到的目标地址通道与收到的认证信息通道。
func socks5Proxy(t *testing.T, user, pass string) (string, <-chan string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	seen := make(chan string, 8)
	auths := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				var head [2]byte
				if _, err := io.ReadFull(br, head[:]); err != nil || head[0] != 5 {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				want := byte(0x00)
				if user != "" {
					want = 0x02
				}
				if !slices.Contains(methods, want) {
					_, _ = c.Write([]byte{5, 0xff})
					return
				}
				_, _ = c.Write([]byte{5, want})
				if want == 0x02 {
					var ver [1]byte
					if _, err := io.ReadFull(br, ver[:]); err != nil || ver[0] != 1 {
						return
					}
					var ulen [1]byte
					if _, err := io.ReadFull(br, ulen[:]); err != nil {
						return
					}
					u := make([]byte, int(ulen[0]))
					if _, err := io.ReadFull(br, u); err != nil {
						return
					}
					var plen [1]byte
					if _, err := io.ReadFull(br, plen[:]); err != nil {
						return
					}
					p := make([]byte, int(plen[0]))
					if _, err := io.ReadFull(br, p); err != nil {
						return
					}
					auths <- string(u) + ":" + string(p)
					if string(u) != user || string(p) != pass {
						_, _ = c.Write([]byte{1, 1})
						return
					}
					_, _ = c.Write([]byte{1, 0})
				}
				var req [3]byte
				if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				var atyp [1]byte
				if _, err := io.ReadFull(br, atyp[:]); err != nil {
					return
				}
				var host string
				switch atyp[0] {
				case 1:
					var ip [4]byte
					if _, err := io.ReadFull(br, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 4:
					var ip [16]byte
					if _, err := io.ReadFull(br, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 3:
					var l [1]byte
					if _, err := io.ReadFull(br, l[:]); err != nil {
						return
					}
					n := make([]byte, int(l[0]))
					if _, err := io.ReadFull(br, n); err != nil {
						return
					}
					host = string(n)
				default:
					return
				}
				var portb [2]byte
				if _, err := io.ReadFull(br, portb[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portb[:])
				target := net.JoinHostPort(host, strconv.Itoa(int(port)))
				seen <- target
				up, err := net.DialTimeout("tcp", target, time.Second)
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return "socks5://" + ln.Addr().String(), seen, auths
}

// TCP 转发经带认证的 SOCKS5 代理连接目标：认证信息、目标地址与数据都正确。
func TestForwardViaSocks5Proxy(t *testing.T) {
	echoPort, closeEcho := tcpEcho(t)
	defer closeEcho()
	proxy, seen, auths := socks5Proxy(t, "alice", "secret")
	proxy = "socks5://alice:secret@" + proxy[len("socks5://"):]
	listen := freePort(t, "tcp")
	rule := Rule{
		Key: "k", Enable: true, Protocols: []string{"tcp"}, ListenAddress: "127.0.0.1",
		ListenPorts: strconv.Itoa(listen), TargetAddresses: []string{"127.0.0.1"}, TargetPorts: strconv.Itoa(echoPort),
		UpstreamProxy: proxy,
	}
	startedModule(t, rule)
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(listen), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echoOnce(t, c, []byte("hello-socks")); err != nil {
		t.Fatalf("经 SOCKS5 代理应能连通: %v", err)
	}
	select {
	case got := <-seen:
		if want := "127.0.0.1:" + strconv.Itoa(echoPort); got != want {
			t.Fatalf("CONNECT 目标 = %q，期望 %q", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 代理没有收到连接")
	}
	select {
	case got := <-auths:
		if got != "alice:secret" {
			t.Fatalf("认证信息 = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 代理没有收到认证信息")
	}
}

// 代理地址使用 socks5h:// 时按同一方式处理；无认证代理同样可用。
func TestForwardViaSocks5hNoAuth(t *testing.T) {
	echoPort, closeEcho := tcpEcho(t)
	defer closeEcho()
	proxy, seen, _ := socks5Proxy(t, "", "")
	proxy = "socks5h://" + proxy[len("socks5://"):]
	listen := freePort(t, "tcp")
	rule := Rule{
		Key: "k", Enable: true, Protocols: []string{"tcp"}, ListenAddress: "127.0.0.1",
		ListenPorts: strconv.Itoa(listen), TargetAddresses: []string{"localhost"}, TargetPorts: strconv.Itoa(echoPort),
		UpstreamProxy: proxy,
	}
	startedModule(t, rule)
	if !tcpEchoes(t, listen) {
		t.Fatal("经无认证 SOCKS5 代理应能连通")
	}
	select {
	case got := <-seen:
		if got != "localhost:"+strconv.Itoa(echoPort) {
			t.Fatalf("SOCKS5 代理收到的目标 = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 代理没有收到连接")
	}
}

// 密码错误时 SOCKS5 握手失败，转发连接被关闭，不会落到直连。
func TestForwardViaSocks5BadPassword(t *testing.T) {
	echoPort, closeEcho := tcpEcho(t)
	defer closeEcho()
	proxy, seen, _ := socks5Proxy(t, "alice", "secret")
	proxy = "socks5://alice:wrong@" + proxy[len("socks5://"):]
	listen := freePort(t, "tcp")
	rule := Rule{
		Key: "k", Enable: true, Protocols: []string{"tcp"}, ListenAddress: "127.0.0.1",
		ListenPorts: strconv.Itoa(listen), TargetAddresses: []string{"127.0.0.1"}, TargetPorts: strconv.Itoa(echoPort),
		UpstreamProxy: proxy,
	}
	startedModule(t, rule)
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(listen), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("认证失败后连接应被关闭")
	}
	select {
	case target := <-seen:
		t.Fatalf("认证失败时不应连接目标，实际收到 %q", target)
	default:
	}
}
