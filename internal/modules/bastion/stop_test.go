package bastion

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func TestStopClosesPendingConnections(t *testing.T) {
	backendPort, _ := fakeSSHBackend(t)
	m, _ := newTestModule(t, backendPort, User{Password: "password123"})
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.Settings.ListenPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		_ = m.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop 未关闭未完成握手的连接")
	}
}
