package bastion

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// proxySession 是一条已认证并已连上后端的 SSH 会话。
type proxySession struct {
	id        string
	user      User
	host      Host
	clientIP  string
	client    *ssh.Client
	onCommand func(string)
}

func (s *proxySession) logCommand(command string) {
	if s.onCommand != nil {
		s.onCommand(command)
	}
}

type preopenedSession struct {
	channel  ssh.Channel
	requests <-chan *ssh.Request
}

func (m *Module) handleConn(ctx context.Context, raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	if d := m.idleTimeout(); d > 0 {
		idle := newIdleConn(raw, d)
		defer idle.Close()
		raw = idle
	}
	serverConn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		m.logs.Logger("").Debugf("SSH 握手失败 %s: %v", raw.RemoteAddr(), err)
		return
	}
	defer serverConn.Close()
	authCtx, ok := authContextFromConn(serverConn)
	if !ok {
		m.logs.Logger("").Warnf("SSH 连接缺少认证上下文")
		return
	}
	user, ok := m.userByKey(authCtx.UserKey)
	if !ok || !user.Enable {
		rejectWithMessage(serverConn, "认证失败")
		return
	}
	if err := ipAllowed(user, authCtx.ClientIP); err != nil {
		rejectWithMessage(serverConn, "认证失败")
		return
	}
	var host *Host
	var preopened *preopenedSession
	if authCtx.HostKey != "" {
		h, ok := m.hostByKey(authCtx.HostKey)
		if !ok || !h.Enable || !slicesContains(user.HostKeys, h.Key) {
			rejectWithMessage(serverConn, "认证失败")
			return
		}
		host = h
	} else {
		host, preopened, err = m.selectInteractiveHost(serverConn, channels, user)
		if err != nil {
			m.logs.Logger("").Infof("%s 选择主机失败: %v", authCtx.ClientIP, err)
			return
		}
	}
	client, err := m.dialHost(ctx, host)
	if err != nil {
		m.records.fail(user.Account, host.Name, authCtx.ClientIP, err.Error())
		m.logs.Logger("").Warnf("账号 %s 连接主机 %s 失败: %v", user.Account, host.Name, err)
		rejectWithMessage(serverConn, err.Error())
		return
	}
	defer client.Close()
	id := m.records.start(user, host, authCtx.ClientIP)
	session := &proxySession{id: id, user: *user, host: *host, clientIP: authCtx.ClientIP, client: client, onCommand: func(command string) { m.records.addCommand(id, command) }}
	active := &activeSession{id: id, userKey: user.Key, hostKey: host.Key, conn: serverConn}
	m.mu.Lock()
	m.active[id] = active
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.active, id)
		m.mu.Unlock()
		m.records.finish(id, StatusClosed, "")
		m.logs.Logger(host.Name).Infof("账号 %s 从 %s 断开（会话 %s）", user.Account, authCtx.ClientIP, id)
	}()
	m.logs.Logger(host.Name).Infof("账号 %s 从 %s 登录（会话 %s）", user.Account, authCtx.ClientIP, id)
	mux := newChannelMux(ctx, serverConn, session, m)
	mux.serve(channels, requests, preopened)
}

func (m *Module) idleTimeout() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Settings.IdleTimeout <= 0 {
		return 0
	}
	return time.Duration(m.cfg.Settings.IdleTimeout) * time.Minute
}

func (m *Module) selectInteractiveHost(conn *ssh.ServerConn, channels <-chan ssh.NewChannel, user *User) (*Host, *preopenedSession, error) {
	hosts := m.allowedHosts(user)
	if len(hosts) == 0 {
		return nil, nil, errors.New("没有可访问的后端主机")
	}
	if len(hosts) == 1 {
		h := hosts[0]
		return &h, nil, nil
	}
	var channel ssh.Channel
	var requests <-chan *ssh.Request
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" || channel != nil {
			_ = newChannel.Reject(ssh.Prohibited, "请先选择目标主机")
			continue
		}
		var err error
		channel, requests, err = newChannel.Accept()
		if err != nil {
			return nil, nil, err
		}
		break
	}
	if channel == nil {
		return nil, nil, errors.New("客户端未打开会话通道")
	}
	_, _ = fmt.Fprint(channel, "请选择目标主机：\r\n")
	for i := range hosts {
		_, _ = fmt.Fprintf(channel, "  %d) %s (%s:%d)\r\n", i+1, hosts[i].Name, hosts[i].Address, hosts[i].Port)
	}
	_, _ = fmt.Fprint(channel, "请输入编号：")
	line, err := bufio.NewReader(channel).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		_ = channel.Close()
		return nil, nil, err
	}
	index, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || index < 1 || index > len(hosts) {
		_ = channel.Close()
		return nil, nil, errors.New("无效的主机编号")
	}
	h := hosts[index-1]
	return &h, &preopenedSession{channel: channel, requests: requests}, nil
}

func rejectWithMessage(conn *ssh.ServerConn, message string) {
	channel, requests, err := conn.OpenChannel("session", nil)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	_, _ = channel.Stderr().Write([]byte(message + "\r\n"))
	_ = channel.Close()
}

// idleConn 在指定时间内没有任何读写时关闭连接。
type idleConn struct {
	net.Conn
	timeout time.Duration
	timer   *time.Timer
	mu      sync.Mutex
	closed  bool
}

func newIdleConn(conn net.Conn, timeout time.Duration) *idleConn {
	c := &idleConn{Conn: conn, timeout: timeout}
	c.timer = time.AfterFunc(timeout, func() { _ = c.Close() })
	return c
}

func (c *idleConn) touch() {
	c.mu.Lock()
	if !c.closed && c.timer != nil {
		c.timer.Reset(c.timeout)
	}
	c.mu.Unlock()
}

func (c *idleConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c *idleConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c *idleConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	return c.Conn.Close()
}
