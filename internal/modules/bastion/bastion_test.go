package bastion

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// fakeSSHBackend 启动一个只接受密码、执行 exec 时回显命令的 SSH 后端。
func fakeSSHBackend(t *testing.T) (port int, fingerprint string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSSH(raw, cfg)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(signer.PublicKey())
}

func serveFakeSSH(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range requests {
				switch req.Type {
				case "exec":
					if len(req.Payload) < 4 {
						_ = req.Reply(false, nil)
						continue
					}
					n := int(binary.BigEndian.Uint32(req.Payload[:4]))
					if 4+n > len(req.Payload) {
						_ = req.Reply(false, nil)
						continue
					}
					cmd := string(req.Payload[4 : 4+n])
					_ = req.Reply(true, nil)
					_, _ = io.WriteString(channel, "out:"+cmd+"\n")
					time.Sleep(20 * time.Millisecond)
					_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					_ = channel.Close()
				case "shell":
					_ = req.Reply(true, nil)
					_, _ = io.WriteString(channel, "fake-shell\n")
					_ = channel.Close()
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

func newTestModule(t *testing.T, hostPort int, user User) (*Module, *config.Store) {
	t.Helper()
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings := defaultSettings()
	settings.ListenAddress = "127.0.0.1"
	settings.ListenPort = freeTCPPort(t)
	settings.IdleTimeout = 0
	host := Host{Key: "h1", Name: "web", Address: "127.0.0.1", Port: hostPort, Account: "root", AuthType: "password", Password: "backend-pass", Enable: true}
	user.Key = "u1"
	if user.Name == "" {
		user.Name = "Alice"
	}
	if user.Account == "" {
		user.Account = "alice"
	}
	user.Enable = true
	user.HostKeys = []string{"h1"}
	if err := host.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := user.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ID, fileConfig{Settings: settings, Hosts: []Host{host}, Users: []User{user}}); err != nil {
		t.Fatal(err)
	}
	logs := logbuf.New(200, log.New(io.Discard, "", 0))
	m := New()
	if err := m.Init(module.Env{Store: store, Logs: logs}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop() })
	return m, store
}

func sshClient(t *testing.T, port int, user string, auth ssh.AuthMethod) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestBastionExecAndRecord(t *testing.T) {
	backendPort, fingerprint := fakeSSHBackend(t)
	m, store := newTestModule(t, backendPort, User{Password: "password123"})
	port := m.cfg.Settings.ListenPort
	client := sshClient(t, port, "alice@web", ssh.Password("password123"))
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := session.CombinedOutput("echo hello")
	if err != nil {
		t.Fatalf("exec 失败: %v，输出 %q", err, out)
	}
	if !strings.Contains(string(out), "out:echo hello") {
		t.Fatalf("输出不符合预期: %q", out)
	}
	_ = session.Close()
	_ = client.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		items, _, _ := m.records.list(sessionQuery{})
		if len(items) == 1 && items[0].Status == StatusClosed && items[0].CommandCount == 1 {
			if items[0].HostName != "web" || items[0].Account != "alice" {
				t.Fatalf("记录字段错误: %+v", items[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("访问记录未落库: %+v", items)
		}
		time.Sleep(20 * time.Millisecond)
	}
	var cfg fileConfig
	if _, err := store.Load(ID, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Hosts) != 1 || cfg.Hosts[0].HostKey != fingerprint {
		t.Fatalf("后端指纹未记录: %+v", cfg.Hosts)
	}
}

func TestBastionIPRestriction(t *testing.T) {
	backendPort, _ := fakeSSHBackend(t)
	m, _ := newTestModule(t, backendPort, User{Password: "password123", IPList: []string{"10.0.0.0/8"}})
	port := m.cfg.Settings.ListenPort
	_, err := ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &ssh.ClientConfig{
		User: "alice@web", Auth: []ssh.AuthMethod{ssh.Password("password123")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second,
	})
	if err == nil {
		t.Fatal("来源 IP 不在白名单时应认证失败")
	}
	m.mu.Lock()
	m.cfg.Users[0].IPList = []string{"127.0.0.1/32"}
	if err := m.saveLocked(); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.mu.Unlock()
	client := sshClient(t, port, "alice@web", ssh.Password("password123"))
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := session.CombinedOutput("whoami"); err != nil || !strings.Contains(string(out), "whoami") {
		t.Fatalf("放行后应成功: %v %q", err, out)
	}
}

func TestBastionPublicKeyAuth(t *testing.T) {
	backendPort, _ := fakeSSHBackend(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	m, _ := newTestModule(t, backendPort, User{PublicKeys: []string{authorized}})
	port := m.cfg.Settings.ListenPort
	client := sshClient(t, port, "alice@web", ssh.PublicKeys(signer))
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := session.CombinedOutput("id"); err != nil || !strings.Contains(string(out), "id") {
		t.Fatalf("公钥登录应成功: %v %q", err, out)
	}
}

func TestUserValidateAndSecrets(t *testing.T) {
	u := User{Account: "bob", Password: "password123", IPList: []string{"127.0.0.1", "10.0.0.0/8"}}
	if err := u.Validate(); err != nil {
		t.Fatal(err)
	}
	if !isBcrypt(u.Password) {
		t.Fatalf("密码未哈希: %q", u.Password)
	}
	if len(u.HostKeys) != 0 || u.Name != "bob" {
		t.Fatalf("默认值不正确: %+v", u)
	}
	old := u
	updated := User{Account: "bob", Password: crudSecretMask(), IPList: []string{"10.0.0.0/8"}}
	keepUserSecrets(&old, &updated)
	if updated.Password != old.Password {
		t.Fatal("掩码密码未沿用旧哈希")
	}
	bad := User{Account: "x y", Password: "password123"}
	if err := bad.Validate(); err == nil {
		t.Fatal("非法账号应被拒绝")
	}
}

func crudSecretMask() string { return "********" }

func TestIPAllowed(t *testing.T) {
	u := &User{IPList: []string{"10.0.0.0/8", "192.168.1.5"}, IPDenyList: []string{"10.1.2.3"}}
	for _, c := range []struct {
		ip string
		ok bool
	}{
		{"10.2.3.4", true},
		{"192.168.1.5", true},
		{"127.0.0.1", false},
		{"10.1.2.3", false},
	} {
		err := ipAllowed(u, c.ip)
		if (err == nil) != c.ok {
			t.Errorf("ipAllowed(%s)=%v，应为 ok=%v", c.ip, err, c.ok)
		}
	}
}
