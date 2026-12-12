package proxy

import (
	"net"
	"strconv"
	"testing"
	"time"
)

// 一个只建立 TCP 连接、不发送首字节的客户端不能让规则停止/重启阻塞到握手超时。
func TestStopClosesIdleConnections(t *testing.T) {
	port, r := startRunner(t, Rule{Name: "idle", Enable: true, Protocols: []string{ProtoSocks5}})
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		r.stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("停止规则时被空闲连接阻塞")
	}
}
