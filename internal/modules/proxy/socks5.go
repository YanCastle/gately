package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// SOCKS5 协议常量（RFC 1928 / RFC 1929）。
const (
	socks5Version      = 0x05
	socks5AuthVersion  = 0x01
	socks5NoAuth       = 0x00
	socks5UserPass     = 0x02
	socks5NoAcceptable = 0xff

	socks5CmdConnect = 0x01
	socks5CmdBind    = 0x02
	socks5CmdUDP     = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess          = 0x00
	socks5RepGeneralFailure   = 0x01
	socks5RepNotAllowed       = 0x02
	socks5RepHostUnreachable  = 0x04
	socks5RepConnRefused      = 0x05
	socks5RepNotSupported     = 0x07
	socks5RepAtypNotSupported = 0x08
)

// handshakeTimeout 限制 SOCKS5 与 HTTP 握手阶段的总时长，避免半开连接长期占用名额。
const handshakeTimeout = 30 * time.Second

// dummyHash 用于用户名不存在时也做一次 bcrypt 比较，使响应时间不泄露账号是否存在。
var dummyHash []byte

func init() {
	dummyHash, _ = bcrypt.GenerateFromPassword([]byte("gately-proxy-dummy"), bcrypt.DefaultCost)
}

// serveSOCKS5 处理一个 SOCKS5 客户端：协商认证方式、认证、执行 CONNECT，然后双向转发。
func (r *runner) serveSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return
	}
	if head[0] != socks5Version {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// 配置了账号就只接受用户名/密码认证，否则接受无认证
	method := byte(socks5NoAcceptable)
	if len(r.rule.Users) > 0 {
		if containsByte(methods, socks5UserPass) {
			method = socks5UserPass
		}
	} else if containsByte(methods, socks5NoAuth) {
		method = socks5NoAuth
	}
	if _, err := conn.Write([]byte{socks5Version, method}); err != nil {
		return
	}
	if method == socks5NoAcceptable {
		r.log.Debugf("%s SOCKS5 没有客户端支持的认证方式", conn.RemoteAddr())
		return
	}
	if method == socks5UserPass && !r.socks5Auth(conn, br) {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	if req[0] != socks5Version {
		return
	}
	if req[1] != socks5CmdConnect {
		r.log.Debugf("%s SOCKS5 暂不支持 %s 命令", conn.RemoteAddr(), socks5CmdName(req[1]))
		_ = writeSocks5Reply(conn, socks5RepNotSupported, nil)
		return
	}
	host, err := readSocks5Host(br, req[3])
	if err != nil {
		_ = writeSocks5Reply(conn, socks5RepAtypNotSupported, nil)
		return
	}
	port, err := readSocks5Port(br)
	if err != nil {
		return
	}
	if r.isSelf(host, port) {
		r.log.Warnf("%s SOCKS5 尝试连接代理自身 %s:%d，已拒绝", conn.RemoteAddr(), host, port)
		_ = writeSocks5Reply(conn, socks5RepNotAllowed, nil)
		return
	}
	up, err := r.dialTarget(ctx, host, port)
	if err != nil {
		r.log.Debugf("%s SOCKS5 连接 %s:%d 失败: %v", conn.RemoteAddr(), host, port, err)
		_ = writeSocks5Reply(conn, socks5ReplyOf(err), nil)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if err := writeSocks5Reply(conn, socks5RepSuccess, up.LocalAddr()); err != nil {
		up.Close()
		return
	}
	r.log.Debugf("%s SOCKS5 CONNECT %s:%d", conn.RemoteAddr(), host, port)
	r.relay(ctx, conn, br, up)
}

func containsByte(list []byte, want byte) bool {
	for _, b := range list {
		if b == want {
			return true
		}
	}
	return false
}

// socks5Auth 完成用户名/密码子协商（RFC 1929）。
func (r *runner) socks5Auth(conn net.Conn, br *bufio.Reader) bool {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return false
	}
	if head[0] != socks5AuthVersion {
		return false
	}
	user := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, user); err != nil {
		return false
	}
	var plen [1]byte
	if _, err := io.ReadFull(br, plen[:]); err != nil {
		return false
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(br, pass); err != nil {
		return false
	}
	if !r.checkPassword(string(user), string(pass)) {
		_, _ = conn.Write([]byte{socks5AuthVersion, 0x01})
		r.log.Warnf("%s SOCKS5 认证失败（用户 %q）", conn.RemoteAddr(), user)
		return false
	}
	_, err := conn.Write([]byte{socks5AuthVersion, 0x00})
	return err == nil
}

// readSocks5Host 读取目标地址。域名原样返回，交给拨号（直连时本机解析，经上游代理时代理解析）。
func readSocks5Host(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case socks5AtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case socks5AtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case socks5AtypDomain:
		n, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", errors.New("域名为空")
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", errors.New("不支持的地址类型")
}

func readSocks5Port(br *bufio.Reader) (int, error) {
	var b [2]byte
	if _, err := io.ReadFull(br, b[:]); err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(b[:])), nil
}

// writeSocks5Reply 写入 SOCKS5 应答，addr 为连接目标时本端的地址（失败时传 nil）。
func writeSocks5Reply(w io.Writer, rep byte, addr net.Addr) error {
	b := []byte{socks5Version, rep, 0x00}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if v4 := a.IP.To4(); v4 != nil {
			b = append(b, socks5AtypIPv4)
			b = append(b, v4...)
		} else if v6 := a.IP.To16(); v6 != nil {
			b = append(b, socks5AtypIPv6)
			b = append(b, v6...)
		} else {
			b = append(b, socks5AtypIPv4, 0, 0, 0, 0)
		}
		if a.Port > 0 {
			b = binary.BigEndian.AppendUint16(b, uint16(a.Port))
		} else {
			b = append(b, 0, 0)
		}
	default:
		b = append(b, socks5AtypIPv4, 0, 0, 0, 0, 0, 0)
	}
	_, err := w.Write(b)
	return err
}

// socks5ReplyOf 把拨号错误映射为 SOCKS5 应答码。
func socks5ReplyOf(err error) byte {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return socks5RepConnRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return socks5RepHostUnreachable
	}
	return socks5RepHostUnreachable
}

func socks5CmdName(cmd byte) string {
	switch cmd {
	case socks5CmdConnect:
		return "CONNECT"
	case socks5CmdBind:
		return "BIND"
	case socks5CmdUDP:
		return "UDP ASSOCIATE"
	}
	return "命令 " + strconv.Itoa(int(cmd))
}

// checkPassword 校验用户名与密码：用户名不存在时也做一次哈希比较，避免按耗时枚举账号。
func (r *runner) checkPassword(name, pass string) bool {
	for i := range r.rule.Users {
		u := &r.rule.Users[i]
		if u.Name == name {
			return bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(pass)) == nil
		}
	}
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(pass))
	return false
}
