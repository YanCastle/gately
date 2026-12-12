package bastion

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/wangwanjie/gately/internal/httpx"
)

// authContext 是 SSH 认证成功后写入 ssh.Permissions 的最小信息；连接建立后再按 key 取最新配置。
type authContext struct {
	UserKey  string
	HostKey  string
	Account  string
	ClientIP string
}

const (
	extUserKey  = "bastion-user"
	extHostKey  = "bastion-host"
	extAccount  = "bastion-account"
	extClientIP = "bastion-client-ip"
)

func (a authContext) permissions() *ssh.Permissions {
	return &ssh.Permissions{Extensions: map[string]string{
		extUserKey: a.UserKey, extHostKey: a.HostKey,
		extAccount: a.Account, extClientIP: a.ClientIP,
	}}
}

func authContextFromConn(conn *ssh.ServerConn) (authContext, bool) {
	if conn.Permissions == nil || conn.Permissions.Extensions == nil {
		return authContext{}, false
	}
	e := conn.Permissions.Extensions
	a := authContext{UserKey: e[extUserKey], HostKey: e[extHostKey], Account: e[extAccount], ClientIP: e[extClientIP]}
	return a, a.UserKey != ""
}

func splitLogin(user string) (account, hostName string) {
	user = strings.TrimSpace(user)
	if i := strings.LastIndex(user, "@"); i > 0 && i < len(user)-1 {
		return user[:i], user[i+1:]
	}
	return user, ""
}

func clientIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr.String(), "[]")
}

func (m *Module) authenticatePassword(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	return m.authenticate(meta, string(password), nil)
}

func (m *Module) authenticatePublicKey(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	return m.authenticate(meta, "", key)
}

func (m *Module) authenticate(meta ssh.ConnMetadata, password string, key ssh.PublicKey) (*ssh.Permissions, error) {
	account, hostName := splitLogin(meta.User())
	ip := clientIP(meta.RemoteAddr())
	user, host, err := m.findLogin(account, hostName, ip)
	if err != nil {
		m.logs.Logger("").Infof("SSH 认证失败 %s@%s from %s: %v", account, hostName, ip, err)
		m.records.fail(account, hostName, ip, err.Error())
		return nil, errors.New("认证失败")
	}
	if key != nil {
		if !publicKeyAllowed(user, key) {
			m.logs.Logger("").Infof("SSH 公钥认证失败 %s@%s from %s", account, hostName, ip)
			m.records.fail(account, hostName, ip, "公钥认证失败")
			return nil, errors.New("认证失败")
		}
	} else {
		if user.Password == "" || bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password)) != nil {
			m.logs.Logger("").Infof("SSH 密码认证失败 %s@%s from %s", account, hostName, ip)
			m.records.fail(account, hostName, ip, "账号或密码错误")
			return nil, errors.New("认证失败")
		}
	}
	hostKey := ""
	if host != nil {
		hostKey = host.Key
	}
	return authContext{UserKey: user.Key, HostKey: hostKey, Account: user.Account, ClientIP: ip}.permissions(), nil
}

// findLogin 校验账号、来源 IP、主机绑定；hostName 为空表示登录后再选择主机。
func (m *Module) findLogin(account, hostName, ip string) (*User, *Host, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var user *User
	for i := range m.cfg.Users {
		if m.cfg.Users[i].Account == account {
			u := m.cfg.Users[i]
			user = &u
			break
		}
	}
	if user == nil {
		return nil, nil, errors.New("账号或密码错误")
	}
	if !user.Enable {
		return nil, nil, errors.New("账号已停用")
	}
	if err := ipAllowed(user, ip); err != nil {
		return nil, nil, err
	}
	if hostName == "" {
		return user, nil, nil
	}
	host := m.hostByNameLocked(hostName)
	if host == nil || !host.Enable {
		return nil, nil, errors.New("目标主机不存在或已停用")
	}
	if !slicesContains(user.HostKeys, host.Key) {
		return nil, nil, errors.New("账号没有该主机的访问权限")
	}
	return user, host, nil
}

func (m *Module) hostByNameLocked(name string) *Host {
	for i := range m.cfg.Hosts {
		if strings.EqualFold(m.cfg.Hosts[i].Name, name) {
			h := m.cfg.Hosts[i]
			return &h
		}
	}
	return nil
}

func (m *Module) userByKey(key string) (*User, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Users {
		if m.cfg.Users[i].Key == key {
			u := m.cfg.Users[i]
			return &u, true
		}
	}
	return nil, false
}

func (m *Module) hostByKey(key string) (*Host, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Hosts {
		if m.cfg.Hosts[i].Key == key {
			h := m.cfg.Hosts[i]
			return &h, true
		}
	}
	return nil, false
}

func (m *Module) allowedHosts(user *User) []Host {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Host
	for _, key := range user.HostKeys {
		for i := range m.cfg.Hosts {
			if m.cfg.Hosts[i].Key == key && m.cfg.Hosts[i].Enable {
				out = append(out, m.cfg.Hosts[i])
				break
			}
		}
	}
	return out
}

func ipAllowed(u *User, ip string) error {
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return fmt.Errorf("无法解析来源 IP %q", ip)
	}
	addr = addr.Unmap()
	deny, _ := httpx.ParsePrefixes(u.IPDenyList)
	for _, p := range deny {
		if p.Contains(addr) {
			return fmt.Errorf("来源 IP %s 已被拒绝", ip)
		}
	}
	allow, _ := httpx.ParsePrefixes(u.IPList)
	if len(allow) == 0 {
		return nil
	}
	for _, p := range allow {
		if p.Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("来源 IP %s 不在允许范围内", ip)
}

func publicKeyAllowed(u *User, key ssh.PublicKey) bool {
	for _, raw := range u.PublicKeys {
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(parsed.Marshal(), key.Marshal()) == 1 {
			return true
		}
	}
	return false
}

func slicesContains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
