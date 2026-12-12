package bastion

import (
	"bufio"
	"context"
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

func readUntil(t *testing.T, r *bufio.Reader, marker string) string {
	t.Helper()
	var b strings.Builder
	for {
		ch, _, err := r.ReadRune()
		if err != nil {
			t.Fatalf("读取菜单失败: %v，已读 %q", err, b.String())
		}
		b.WriteRune(ch)
		if strings.HasSuffix(b.String(), marker) {
			return b.String()
		}
	}
}

func TestBastionInteractiveHostSelection(t *testing.T) {
	backendPort, _ := fakeSSHBackend(t)
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings := defaultSettings()
	settings.ListenAddress = "127.0.0.1"
	settings.ListenPort = freeTCPPort(t)
	host1 := Host{Key: "h1", Name: "web1", Address: "127.0.0.1", Port: backendPort, Account: "root", AuthType: "password", Password: "backend-pass", Enable: true}
	host2 := Host{Key: "h2", Name: "web2", Address: "127.0.0.1", Port: backendPort, Account: "root", AuthType: "password", Password: "backend-pass", Enable: true}
	user := User{Key: "u1", Name: "Alice", Account: "alice", Password: "password123", HostKeys: []string{"h1", "h2"}, Enable: true}
	for _, h := range []*Host{&host1, &host2} {
		if err := h.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if err := user.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ID, fileConfig{Settings: settings, Hosts: []Host{host1, host2}, Users: []User{user}}); err != nil {
		t.Fatal(err)
	}
	m := New()
	if err := m.Init(module.Env{Store: store, Logs: logbuf.New(200, log.New(io.Discard, "", 0))}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop() })
	client := sshClient(t, settings.ListenPort, "alice", ssh.Password("password123"))
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdout)
	menu := readUntil(t, reader, "请输入编号：")
	if !strings.Contains(menu, "web1") || !strings.Contains(menu, "web2") {
		t.Fatalf("菜单缺少主机: %q", menu)
	}
	if _, err := io.WriteString(stdin, "2\n"); err != nil {
		t.Fatal(err)
	}
	if err := session.Start("echo chosen"); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "out:echo chosen") {
		t.Fatalf("交互选择后执行输出错误: %q", out)
	}
	_ = session.Close()
	_ = client.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		items, _, _ := m.records.list(sessionQuery{})
		if len(items) == 1 && items[0].HostName == "web2" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("交互选择未记录到 web2: %+v", items)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

var _ = net.JoinHostPort
var _ = strconv.Itoa
