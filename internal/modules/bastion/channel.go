package bastion

import (
	"context"
	"encoding/binary"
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

// channelMux 处理一条客户端连接上的所有 channel 与全局请求。
type channelMux struct {
	ctx       context.Context
	conn      *ssh.ServerConn
	session   *proxySession
	module    *Module
	mu        sync.Mutex
	forwarded map[string]net.Listener
}

func newChannelMux(ctx context.Context, conn *ssh.ServerConn, session *proxySession, m *Module) *channelMux {
	return &channelMux{ctx: ctx, conn: conn, session: session, module: m, forwarded: map[string]net.Listener{}}
}

func (m *channelMux) serve(channels <-chan ssh.NewChannel, requests <-chan *ssh.Request, preopened *preopenedSession) {
	go m.handleGlobalRequests(requests)
	if preopened != nil {
		go handleSessionChannelWithConn(m.ctx, m.session, preopened.channel, preopened.requests, m.module)
	}
	for newChannel := range channels {
		go m.handleChannel(newChannel)
	}
	m.closeForwarded()
}

func (m *channelMux) handleGlobalRequests(requests <-chan *ssh.Request) {
	for req := range requests {
		switch req.Type {
		case "keepalive@openssh.com":
			replyRequest(req, true, nil)
		case "tcpip-forward":
			host, port, ok := parseForwardRequest(req.Payload)
			if !ok {
				replyRequest(req, false, nil)
				continue
			}
			listener, err := m.session.client.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				m.module.logs.Logger(m.session.host.Name).Warnf("申请远程端口转发失败: %v", err)
				replyRequest(req, false, nil)
				continue
			}
			actualPort := 0
			if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
				actualPort = tcpAddr.Port
			}
			m.mu.Lock()
			m.forwarded[forwardKey(host, port)] = listener
			if port == 0 {
				m.forwarded[forwardKey(host, actualPort)] = listener
			}
			m.mu.Unlock()
			replyRequest(req, true, ssh.Marshal(struct{ Port uint32 }{uint32(actualPort)}))
			go m.acceptForwarded(listener, host, actualPort)
		case "cancel-tcpip-forward":
			host, port, ok := parseForwardRequest(req.Payload)
			if !ok {
				replyRequest(req, false, nil)
				continue
			}
			key := forwardKey(host, port)
			m.mu.Lock()
			listener := m.forwarded[key]
			delete(m.forwarded, key)
			m.mu.Unlock()
			if listener == nil {
				replyRequest(req, false, nil)
				continue
			}
			_ = listener.Close()
			replyRequest(req, true, nil)
		default:
			replyRequest(req, false, nil)
		}
	}
}

func (m *channelMux) acceptForwarded(listener net.Listener, host string, port int) {
	for {
		backendConn, err := listener.Accept()
		if err != nil {
			return
		}
		payload := ssh.Marshal(struct {
			Addr       string
			Port       uint32
			OriginAddr string
			OriginPort uint32
		}{Addr: host, Port: uint32(port), OriginAddr: "127.0.0.1", OriginPort: 1})
		channel, requests, err := m.conn.OpenChannel("forwarded-tcpip", payload)
		if err != nil {
			_ = backendConn.Close()
			continue
		}
		go ssh.DiscardRequests(requests)
		go func() {
			defer backendConn.Close()
			defer channel.Close()
			copyBoth(channel, backendConn)
		}()
	}
}

func (m *channelMux) closeForwarded() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, listener := range m.forwarded {
		_ = listener.Close()
		delete(m.forwarded, key)
	}
}

func (m *channelMux) handleChannel(newChannel ssh.NewChannel) {
	switch newChannel.ChannelType() {
	case "session":
		handleSessionChannel(m.ctx, m.session, newChannel, m.module)
	case "direct-tcpip":
		handleDirectTCPIP(m.ctx, m.session, newChannel, m.module)
	default:
		_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel type")
	}
}

func handleSessionChannel(ctx context.Context, session *proxySession, newChannel ssh.NewChannel, m *Module) {
	channel, requests, err := newChannel.Accept()
	if err != nil {
		m.logs.Logger(session.host.Name).Warnf("接受 session 通道失败: %v", err)
		return
	}
	handleSessionChannelWithConn(ctx, session, channel, requests, m)
}

func handleSessionChannelWithConn(ctx context.Context, session *proxySession, channel ssh.Channel, requests <-chan *ssh.Request, m *Module) {
	backend, err := session.client.NewSession()
	if err != nil {
		_ = channel.Close()
		m.logs.Logger(session.host.Name).Warnf("创建后端 session 失败: %v", err)
		return
	}
	bridge := &sessionBridge{ctx: ctx, session: session, clientChannel: channel, backend: backend, module: m, done: make(chan struct{})}
	go bridge.serve(requests)
}

type sessionBridge struct {
	ctx           context.Context
	session       *proxySession
	clientChannel ssh.Channel
	backend       *ssh.Session
	module        *Module
	done          chan struct{}
	stdin         io.WriteCloser
	stdout        io.Reader
	stderr        io.Reader
	once          sync.Once
}

func (b *sessionBridge) serve(requests <-chan *ssh.Request) {
	for {
		select {
		case <-b.done:
			return
		case req, ok := <-requests:
			if !ok {
				b.close()
				return
			}
			if !b.handleRequest(req) {
				return
			}
		}
	}
}

func (b *sessionBridge) handleRequest(req *ssh.Request) bool {
	switch req.Type {
	case "pty-req":
		cols, rows, ok := parsePtyRequest(req.Payload)
		if !ok {
			replyRequest(req, false, nil)
			return true
		}
		modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
		err := b.backend.RequestPty("xterm", rows, cols, modes)
		replyRequest(req, err == nil, nil)
	case "window-change":
		cols, rows, ok := parseWindowChange(req.Payload)
		if ok {
			_ = b.backend.WindowChange(rows, cols)
		}
		replyRequest(req, false, nil)
	case "shell":
		err := b.startShell()
		replyRequest(req, err == nil, nil)
	case "exec":
		command, ok := parseStringPayload(req.Payload)
		if !ok {
			replyRequest(req, false, nil)
			return true
		}
		b.session.logCommand(command)
		err := b.startExec(command)
		if err != nil {
			_ = b.clientChannel.Close()
		}
		replyRequest(req, err == nil, nil)
	case "subsystem":
		name, ok := parseStringPayload(req.Payload)
		if !ok {
			replyRequest(req, false, nil)
			return true
		}
		err := b.startSubsystem(name)
		replyRequest(req, err == nil, nil)
	case "env", "signal":
		replyRequest(req, false, nil)
	default:
		replyRequest(req, false, nil)
	}
	return true
}

func (b *sessionBridge) startShell() error {
	stdin, stdout, stderr, err := backendPipes(b.backend)
	if err != nil {
		return err
	}
	if err = b.backend.Shell(); err != nil {
		return err
	}
	b.setPipes(stdin, stdout, stderr)
	return nil
}

func (b *sessionBridge) startExec(command string) error {
	stdin, stdout, stderr, err := backendPipes(b.backend)
	if err != nil {
		return err
	}
	if err = b.backend.Start(command); err != nil {
		return err
	}
	b.setPipes(stdin, stdout, stderr)
	return nil
}

func (b *sessionBridge) startSubsystem(name string) error {
	stdin, stdout, stderr, err := backendPipes(b.backend)
	if err != nil {
		return err
	}
	if err = b.backend.RequestSubsystem(name); err != nil {
		return err
	}
	b.setPipes(stdin, stdout, stderr)
	return nil
}

func backendPipes(session *ssh.Session) (io.WriteCloser, io.Reader, io.Reader, error) {
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	return stdin, stdout, stderr, nil
}

func (b *sessionBridge) setPipes(stdin io.WriteCloser, stdout, stderr io.Reader) {
	b.stdin = stdin
	b.stdout = stdout
	b.stderr = stderr
	b.startCopy()
}

func (b *sessionBridge) startCopy() {
	if b.stdin == nil || b.stdout == nil || b.stderr == nil {
		b.module.logs.Logger(b.session.host.Name).Errorf("SSH session 管道未完整初始化")
		return
	}
	// 等待客户端开始消费通道数据，避免后端输出早于客户端读取
	time.Sleep(20 * time.Millisecond)
	go func() {
		_, _ = io.Copy(b.stdin, b.clientChannel)
		_ = b.stdin.Close()
	}()
	go func() {
		defer b.close()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(b.clientChannel, b.stdout)
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(b.clientChannel, b.stderr)
		}()
		wg.Wait()
		waitErr := b.backend.Wait()
		status := 0
		if waitErr != nil {
			var exitErr *ssh.ExitError
			if errors.As(waitErr, &exitErr) {
				status = exitErr.ExitStatus()
			} else {
				status = 1
			}
		}
		_, _ = b.clientChannel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
	}()
}

func (b *sessionBridge) close() {
	b.once.Do(func() {
		close(b.done)
		_ = b.backend.Close()
		_ = b.clientChannel.Close()
	})
}

func handleDirectTCPIP(ctx context.Context, session *proxySession, newChannel ssh.NewChannel, m *Module) {
	host, port, ok := parseDirectTCPIP(newChannel.ExtraData())
	if !ok {
		_ = newChannel.Reject(ssh.Prohibited, "invalid direct-tcpip payload")
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	backendConn, err := session.client.Dial("tcp", addr)
	if err != nil {
		m.logs.Logger(session.host.Name).Warnf("本地端口转发拨号失败 %s: %v", addr, err)
		_ = newChannel.Reject(ssh.ConnectionFailed, "dial backend failed")
		return
	}
	channel, requests, err := newChannel.Accept()
	if err != nil {
		_ = backendConn.Close()
		return
	}
	go ssh.DiscardRequests(requests)
	go func() {
		defer channel.Close()
		defer backendConn.Close()
		copyBoth(channel, backendConn)
	}()
}

func copyBoth(client io.ReadWriteCloser, backend io.ReadWriteCloser) {
	var once sync.Once
	stop := make(chan struct{})
	closeAll := func() {
		once.Do(func() {
			close(stop)
			_ = client.Close()
			_ = backend.Close()
		})
	}
	go func() {
		_, _ = io.Copy(backend, client)
		closeAll()
	}()
	go func() {
		_, _ = io.Copy(client, backend)
		closeAll()
	}()
	<-stop
}

func replyRequest(req *ssh.Request, ok bool, payload []byte) {
	if req.WantReply {
		_ = req.Reply(ok, payload)
	}
}

func readString(payload []byte) (string, []byte, bool) {
	if len(payload) < 4 {
		return "", nil, false
	}
	length := int(binary.BigEndian.Uint32(payload[:4]))
	if length < 0 || len(payload) < 4+length {
		return "", nil, false
	}
	return string(payload[4 : 4+length]), payload[4+length:], true
}

func parseStringPayload(payload []byte) (string, bool) {
	v, _, ok := readString(payload)
	return v, ok
}

func parsePtyRequest(payload []byte) (int, int, bool) {
	_, rest, ok := readString(payload)
	if !ok || len(rest) < 8 {
		return 0, 0, false
	}
	cols := int(binary.BigEndian.Uint32(rest[:4]))
	rows := int(binary.BigEndian.Uint32(rest[4:8]))
	return cols, rows, cols > 0 && rows > 0
}

func parseWindowChange(payload []byte) (int, int, bool) {
	if len(payload) < 8 {
		return 0, 0, false
	}
	cols := int(binary.BigEndian.Uint32(payload[:4]))
	rows := int(binary.BigEndian.Uint32(payload[4:8]))
	return cols, rows, cols > 0 && rows > 0
}

func parseForwardRequest(payload []byte) (string, int, bool) {
	host, rest, ok := readString(payload)
	if !ok || len(rest) < 4 {
		return "", 0, false
	}
	port := int(binary.BigEndian.Uint32(rest[:4]))
	return host, port, port >= 0 && port < 65536
}

func parseDirectTCPIP(payload []byte) (string, int, bool) {
	host, rest, ok := readString(payload)
	if !ok || len(rest) < 4 {
		return "", 0, false
	}
	port := int(binary.BigEndian.Uint32(rest[:4]))
	return host, port, port > 0 && port < 65536
}

func forwardKey(host string, port int) string {
	return fmt.Sprintf("%s:%d", strings.TrimSpace(host), port)
}
