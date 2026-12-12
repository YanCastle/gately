package proxy

import (
	"bufio"
	"errors"
	"net"
	"time"

	"github.com/wangwanjie/gately/internal/iplist"
	"github.com/wangwanjie/gately/internal/knockgate"
	"github.com/wangwanjie/gately/internal/spa"
)

// spaReadTimeout 为读取敲门报文剩余部分的最长时间：fwknop 客户端连接后一次发完报文就关闭连接。
const spaReadTimeout = 2 * time.Second

// handleSPA 读取客户端发来的敲门报文（直到对方关闭连接，最多 spa.MaxPacketLen 字节）交给端口敲门模块，
// 不回复任何数据。只有开启 SPAPort 的规则才会识别这种连接。
func (r *runner) handleSPA(conn net.Conn, br *bufio.Reader) {
	_ = conn.SetReadDeadline(time.Now().Add(spaReadTimeout))
	buf := make([]byte, 0, spa.MaxPacketLen)
	tmp := make([]byte, 2048)
	for len(buf) <= spa.MaxPacketLen {
		n, err := br.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	if len(buf) > spa.MaxPacketLen {
		r.log.Debugf("%s 敲门报文超过 %d 字节，已丢弃", conn.RemoteAddr(), spa.MaxPacketLen)
		return
	}
	if err := spa.Prefilter(buf); err != nil {
		r.log.Debugf("%s 不是有效的敲门报文，已丢弃", conn.RemoteAddr())
		return
	}
	addr, ok := iplist.AddrOf(conn.RemoteAddr())
	if !ok {
		return
	}
	// 认证结果由端口敲门模块记录日志，这里只在模块未运行时提示
	if err := knockgate.Default.Submit(buf, addr, "TCP "+r.log.Source()); errors.Is(err, knockgate.ErrUnavailable) {
		r.log.Warnf("%s 发来敲门报文，但端口敲门模块未运行", conn.RemoteAddr())
	}
}
