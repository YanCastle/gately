// Package proxy 实现带端口敲门准入的 SOCKS5 / HTTP(S) 正向代理模块。
//
// 一条规则对应一组监听端口，同一个端口同时接受 SOCKS5 与 HTTP 代理客户端（按首字节区分，
// 也可以只开放其中一种）。准入判断分两层：
//
//   - 进程内：规则引用敲门规则后（iplist.Access.Knock），每个新 TCP 连接都要求来源地址持有有效的
//     敲门授权（见 internal/knockgate），不依赖 root 权限，进程退出后也不会残留拦截规则；
//   - 系统防火墙：由端口敲门模块拦截监听端口（敲门规则开启 Firewall），未敲门的来源连 TCP 握手都建立不起来。
//     此时代理端口不能再接收 TCP 敲门报文（fwknop -P tcp），否则端口会被排除在拦截之外，见 Rule.SPAPort。
package proxy

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/iplist"
	"github.com/wangwanjie/gately/internal/l4proxy"
	"github.com/wangwanjie/gately/internal/proxyx"
)

// ID 是模块标识，同时作为配置文件名与接口前缀。
const ID = "proxy"

// 支持的代理协议。
const (
	// ProtoSocks5 为 SOCKS5（RFC 1928），支持 CONNECT、无认证与用户名/密码认证（RFC 1929）
	ProtoSocks5 = "socks5"
	// ProtoHTTP 为 HTTP 代理：HTTPS 走 CONNECT 隧道，HTTP 走绝对 URI 转发
	ProtoHTTP = "http"
)

// 规则与账号的上限。
const (
	// maxUsers 为单条规则的代理账号数上限
	maxUsers = 32
	// maxPorts 为单条规则的监听端口数上限
	maxPorts = 16
	// minPasswordLen 为代理账号密码的最短长度（按字符计）
	minPasswordLen = 8
	// maxUserNameLen 为代理账号名的最长长度
	maxUserNameLen = 64
)

// User 是一个代理账号。
type User struct {
	Name string `json:"name"`
	// Password 为 bcrypt 哈希：填写明文时保存前哈希，接口输出时始终为空；
	// 修改规则时留空表示沿用原密码（由 Merge / Copy 钩子恢复）
	Password string `json:"password,omitempty"`
}

// Rule 是一条代理规则。
type Rule struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Enable bool   `json:"enable"`
	// Group 为列表中的分组名称，只影响管理界面的展示
	Group string `json:"group"`
	// ListenAddress 为空时监听全部地址（双栈），也可填具体 IP
	ListenAddress string `json:"listenAddress"`
	// ListenPorts 为监听端口表达式，如 "1080"、"1080,8080"、"1080-1082"，最多 16 个
	ListenPorts string `json:"listenPorts"`
	// Protocols 为开放给客户端的协议：socks5、http；留空表示两者都开
	Protocols []string `json:"protocols"`
	// AutoFirewall 为 true 时在本机防火墙放行监听成功的端口（与端口转发一致）
	AutoFirewall bool `json:"autoFirewall"`
	// MaxConnections 为本规则每个端口的并发连接上限，0 表示使用全局默认值
	MaxConnections int `json:"maxConnections"`
	// MaxConnsPerSource 为单个来源（IPv4 地址、IPv6 /64）的并发连接上限，0 表示取默认值
	MaxConnsPerSource int `json:"maxConnsPerSource"`
	// DialTimeout 为连接目标（或上游代理）的超时（秒），0 表示使用全局默认值
	DialTimeout int `json:"dialTimeout"`
	// FirstDataTimeout 为连接建立后等待客户端首个字节的最长时间（秒），0 表示使用全局默认值
	FirstDataTimeout int `json:"firstDataTimeout"`
	// UpstreamProxy 为访问目标时使用的出站代理：留空直连；update 使用全局更新代理；
	// 也可填 http://、https://、socks5://（socks5h://）地址，目标域名由代理解析
	UpstreamProxy string `json:"upstreamProxy,omitempty"`
	// Users 为代理账号：为空时不要求认证（此时务必配合来源 IP 名单或敲门规则）；非空时
	// SOCKS5 使用用户名/密码认证，HTTP 使用 Proxy-Authorization: Basic
	Users []User `json:"users,omitempty"`
	// SPAPort 为 true 时在本规则监听的端口上同时接收 fwknop 的 TCP 敲门报文（-P tcp），
	// 敲门不再需要单独的 UDP 端口；端口被端口敲门模块的防火墙拦截时不能开启
	SPAPort bool `json:"spaPort"`
	// KnockPublicOnly 为 true 时只要求公网来源敲门：回环、内网、链路本地与运营商级 NAT 来源
	// 直接放行（内网无需敲门），公网来源仍需持有敲门规则的有效授权
	KnockPublicOnly bool `json:"knockPublicOnly"`
	// Access 为来源 IP 访问控制与敲门规则引用，在代理握手之前判断
	iplist.Access
	Remark string `json:"remark"`
}

// Settings 是模块级配置。
type Settings struct {
	Enable                   bool `json:"enable"`
	DefaultMaxConnections    int  `json:"defaultMaxConnections"`
	DefaultMaxConnsPerSource int  `json:"defaultMaxConnsPerSource"`
	// PerSourceExempt 为不受单来源上限约束的来源（IP 或 CIDR），例如把所有访客汇聚成同一来源的中转
	PerSourceExempt  []string `json:"perSourceExempt"`
	DialTimeout      int      `json:"dialTimeout"`
	FirstDataTimeout int      `json:"firstDataTimeout"`
}

// fileConfig 是 proxy.json 的结构。
type fileConfig struct {
	Settings Settings `json:"settings"`
	Rules    []Rule   `json:"rules"`
	Routes   []Route  `json:"routes"`
}

func defaultSettings() Settings {
	return Settings{
		Enable:                true,
		DefaultMaxConnections: 256,
		DialTimeout:           10,
		FirstDataTimeout:      60,
	}
}

// normalize 填充缺省值，保证运行时不出现 0 值导致的异常行为。
func (s *Settings) normalize() {
	d := defaultSettings()
	if s.DefaultMaxConnections <= 0 {
		s.DefaultMaxConnections = d.DefaultMaxConnections
	}
	if s.DefaultMaxConnsPerSource < 0 {
		s.DefaultMaxConnsPerSource = 0
	}
	if s.DialTimeout <= 0 {
		s.DialTimeout = d.DialTimeout
	}
	if s.FirstDataTimeout <= 0 {
		s.FirstDataTimeout = d.FirstDataTimeout
	}
	s.PerSourceExempt = cleanExempt(s.PerSourceExempt)
}

// cleanExempt 去掉空白与重复项，保持原有顺序。
func cleanExempt(list []string) []string {
	var out []string
	for _, v := range list {
		v = strings.TrimSpace(v)
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// validate 校验全局设置中用户填写的内容。
func (s *Settings) validate() error {
	for _, v := range s.PerSourceExempt {
		if _, err := l4proxy.ParseExempt([]string{v}); err != nil {
			return fmt.Errorf("不受单来源限制的来源 %q 不是 IP 或 CIDR", v)
		}
	}
	if s.DialTimeout > 300 {
		return errors.New("连接超时不能超过 300 秒")
	}
	if s.FirstDataTimeout > 3600 {
		return errors.New("等待首字节的超时不能超过 3600 秒")
	}
	return nil
}

// effectiveLimits 返回规则实际使用的连接上限。
func (s Settings) effectiveLimits(r Rule) l4proxy.Limits {
	maxConns := r.MaxConnections
	if maxConns <= 0 {
		maxConns = s.DefaultMaxConnections
	}
	limits := l4proxy.Limits{
		Max:       maxConns,
		PerSource: l4proxy.PerSourceLimit(r.MaxConnsPerSource, s.DefaultMaxConnsPerSource, maxConns),
	}
	// 保存时已校验，配置文件中手工写错的项整体忽略
	limits.Exempt, _ = l4proxy.ParseExempt(s.PerSourceExempt)
	return limits
}

// dialTimeout 返回连接目标的超时。
func (s Settings) dialTimeout(r Rule) time.Duration {
	n := r.DialTimeout
	if n <= 0 {
		n = s.DialTimeout
	}
	return time.Duration(n) * time.Second
}

// firstDataTimeout 返回等待客户端首个字节的超时。
func (s Settings) firstDataTimeout(r Rule) time.Duration {
	n := r.FirstDataTimeout
	if n <= 0 {
		n = s.FirstDataTimeout
	}
	return time.Duration(n) * time.Second
}

// hasProtocol 判断规则是否开放了某种协议。
func (r Rule) hasProtocol(proto string) bool {
	return slices.Contains(r.Protocols, proto)
}

// Validate 校验规则并清理输入中的空白。
func (r *Rule) Validate() error {
	r.Name = strings.TrimSpace(r.Name)
	if err := crud.NormalizeGroup(&r.Group); err != nil {
		return err
	}
	r.ListenAddress = strings.Trim(strings.TrimSpace(r.ListenAddress), "[]")
	if r.ListenAddress != "" && net.ParseIP(r.ListenAddress) == nil {
		return fmt.Errorf("监听地址 %q 不是有效 IP", r.ListenAddress)
	}
	ports, err := l4proxy.ParsePorts(r.ListenPorts)
	if err != nil {
		return err
	}
	if len(ports) > maxPorts {
		return fmt.Errorf("单条规则最多 %d 个端口", maxPorts)
	}
	// 留空表示两种协议都开
	if len(r.Protocols) == 0 {
		r.Protocols = []string{ProtoSocks5, ProtoHTTP}
	}
	seen := map[string]bool{}
	for _, p := range r.Protocols {
		if p != ProtoSocks5 && p != ProtoHTTP {
			return fmt.Errorf("不支持的代理协议 %q", p)
		}
		if seen[p] {
			return fmt.Errorf("协议 %q 重复", p)
		}
		seen[p] = true
	}
	var perr error
	if r.UpstreamProxy, perr = proxyx.Prepare(r.UpstreamProxy); perr != nil {
		return perr
	}
	if r.MaxConnections < 0 || r.MaxConnsPerSource < 0 {
		return errors.New("连接数不能为负数")
	}
	if r.DialTimeout < 0 || r.DialTimeout > 300 {
		return errors.New("连接超时应在 0～300 秒之间")
	}
	if r.FirstDataTimeout < 0 || r.FirstDataTimeout > 3600 {
		return errors.New("等待首字节的超时应在 0～3600 秒之间")
	}
	if err := r.normalizeUsers(); err != nil {
		return err
	}
	r.Remark = strings.TrimSpace(r.Remark)
	return r.Access.Normalize()
}

// normalizeUsers 校验账号并处理密码：明文密码保存前哈希，已是 bcrypt 哈希时原样保留（便于导入）。
func (r *Rule) normalizeUsers() error {
	if len(r.Users) > maxUsers {
		return fmt.Errorf("单条规则最多 %d 个代理账号", maxUsers)
	}
	names := map[string]bool{}
	for i := range r.Users {
		u := &r.Users[i]
		u.Name = strings.TrimSpace(u.Name)
		if u.Name == "" {
			return fmt.Errorf("第 %d 个代理账号请填写用户名", i+1)
		}
		if utf8.RuneCountInString(u.Name) > maxUserNameLen || strings.ContainsFunc(u.Name, func(c rune) bool {
			return c < 0x20 || c == 0x7f || c == ':'
		}) {
			return fmt.Errorf("代理账号 %q 的名称不能超过 %d 个字符，且不能包含冒号与控制字符", u.Name, maxUserNameLen)
		}
		lower := strings.ToLower(u.Name)
		if names[lower] {
			return fmt.Errorf("代理账号 %q 重复", u.Name)
		}
		names[lower] = true
		if strings.TrimSpace(u.Password) == "" {
			return fmt.Errorf("代理账号 %q 请填写密码", u.Name)
		}
		if isBcryptHash(u.Password) {
			continue
		}
		if utf8.RuneCountInString(u.Password) < minPasswordLen {
			return fmt.Errorf("代理账号 %q 的密码至少 %d 个字符", u.Name, minPasswordLen)
		}
		h, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("保存代理账号 %q 的密码失败: %w", u.Name, err)
		}
		u.Password = string(h)
	}
	return nil
}

// isBcryptHash 判断字符串是否已是 bcrypt 哈希。
func isBcryptHash(s string) bool {
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

// mergeUsers 把提交中留空的密码恢复为 old 中同名账号的哈希（修改规则时不必重新输入密码）。
func mergeUsers(old, updated *Rule) {
	if len(updated.Users) == 0 {
		return
	}
	hashes := make(map[string]string, len(old.Users))
	for _, u := range old.Users {
		hashes[u.Name] = u.Password
	}
	for i := range updated.Users {
		u := &updated.Users[i]
		if u.Password == "" {
			if h, ok := hashes[u.Name]; ok {
				u.Password = h
			}
		}
	}
}

// copyUsers 与 mergeUsers 类似，供复制规则时把同名账号的密码沿用过来。
func copyUsers(src, dst *Rule) { mergeUsers(src, dst) }

// maskedRule 返回密码已清空的副本，供接口输出。
func maskedRule(r Rule) Rule {
	r.Users = slices.Clone(r.Users)
	for i := range r.Users {
		r.Users[i].Password = ""
	}
	return r
}
