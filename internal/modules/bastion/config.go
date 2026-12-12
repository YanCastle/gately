package bastion

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/httpx"
)

// Settings 是堡垒机模块级设置。
type Settings struct {
	Enable        bool   `json:"enable"`
	ListenAddress string `json:"listenAddress"`
	ListenPort    int    `json:"listenPort"`
	MaxSessions   int    `json:"maxSessions"`
	// IdleTimeout 为无读写的自动断开时间（分钟），0 表示不限
	IdleTimeout int `json:"idleTimeout"`
	// HostKeyPolicy 为后端主机指纹策略：tofu（首次信任）或 strict（必须预先填写指纹）
	HostKeyPolicy string `json:"hostKeyPolicy"`
	// RecordLimit 为访问记录保留条数
	RecordLimit int `json:"recordLimit"`
}

// SettingsView 是带 SSH 服务端指纹的设置。
type SettingsView struct {
	Settings
	HostKeyFingerprint string `json:"hostKeyFingerprint"`
}

const (
	defaultListenAddress = "0.0.0.0"
	defaultListenPort    = 2222
	defaultMaxSessions   = 64
	defaultRecordLimit   = 2000
)

func defaultSettings() Settings {
	return Settings{
		Enable:        true,
		ListenAddress: defaultListenAddress,
		ListenPort:    defaultListenPort,
		MaxSessions:   defaultMaxSessions,
		HostKeyPolicy: "tofu",
		RecordLimit:   defaultRecordLimit,
	}
}

func (s *Settings) normalize() {
	s.ListenAddress = strings.TrimSpace(s.ListenAddress)
	if s.ListenAddress == "" {
		s.ListenAddress = defaultListenAddress
	}
	if s.ListenPort <= 0 || s.ListenPort > 65535 {
		s.ListenPort = defaultListenPort
	}
	if s.MaxSessions <= 0 {
		s.MaxSessions = defaultMaxSessions
	}
	if s.MaxSessions > 10000 {
		s.MaxSessions = 10000
	}
	if s.IdleTimeout < 0 {
		s.IdleTimeout = 0
	}
	if s.HostKeyPolicy != "strict" {
		s.HostKeyPolicy = "tofu"
	}
	if s.RecordLimit <= 0 {
		s.RecordLimit = defaultRecordLimit
	}
	if s.RecordLimit > 100000 {
		s.RecordLimit = 100000
	}
}

func (s *Settings) validate() error {
	if s.ListenPort <= 0 || s.ListenPort > 65535 {
		return errors.New("监听端口必须在 1-65535 之间")
	}
	if s.HostKeyPolicy != "tofu" && s.HostKeyPolicy != "strict" {
		return errors.New("主机密钥策略只能是 tofu 或 strict")
	}
	return nil
}

// Host 是一台可登录的后端 SSH 主机。
type Host struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	Group string `json:"group"`
	// Address 为 IP 或域名，Port 默认 22
	Address string `json:"address"`
	Port    int    `json:"port"`
	// Account 为后端 SSH 登录账号
	Account    string `json:"account"`
	AuthType   string `json:"authType"` // password | key
	Password   string `json:"password"`
	PrivateKey string `json:"privateKey"`
	Passphrase string `json:"passphrase"`
	// HostKey 为后端主机公钥指纹（SHA256:...），留空时按 tofu 首次记录
	HostKey string `json:"hostKey"`
	Enable  bool   `json:"enable"`
	Remark  string `json:"remark"`
}

func (h *Host) Validate() error {
	h.Name = strings.TrimSpace(h.Name)
	if h.Name == "" {
		return errors.New("请填写主机名称")
	}
	h.Address = strings.Trim(strings.TrimSpace(h.Address), "[]")
	if h.Address == "" {
		return errors.New("请填写主机地址")
	}
	if strings.Contains(h.Address, "://") || strings.ContainsAny(h.Address, " /") {
		return errors.New("主机地址只填写 IP 或域名，不要带协议或路径")
	}
	if h.Port <= 0 {
		h.Port = 22
	}
	if h.Port > 65535 {
		return errors.New("主机端口必须在 1-65535 之间")
	}
	h.Account = strings.TrimSpace(h.Account)
	if h.Account == "" {
		return errors.New("请填写后端登录账号")
	}
	h.AuthType = strings.TrimSpace(h.AuthType)
	if h.AuthType == "" {
		h.AuthType = "password"
	}
	switch h.AuthType {
	case "password":
		if h.Password == "" || h.Password == crud.SecretMask {
			return errors.New("请填写后端登录密码")
		}
	case "key":
		if h.PrivateKey == "" || h.PrivateKey == crud.SecretMask {
			return errors.New("请填写后端登录私钥")
		}
		if _, err := parsePrivateKey(h.PrivateKey, h.Passphrase); err != nil {
			return fmt.Errorf("私钥无效: %w", err)
		}
	default:
		return fmt.Errorf("未知的认证方式 %q", h.AuthType)
	}
	h.HostKey = strings.TrimSpace(h.HostKey)
	if h.HostKey != "" && !strings.HasPrefix(h.HostKey, "SHA256:") {
		return errors.New("主机密钥指纹格式应为 SHA256:...")
	}
	h.Remark = strings.TrimSpace(h.Remark)
	return nil
}

func parsePrivateKey(key, passphrase string) (ssh.Signer, error) {
	if passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(passphrase))
	}
	return ssh.ParsePrivateKey([]byte(key))
}

func keepHostSecrets(old, updated *Host) {
	if updated.Password == crud.SecretMask {
		updated.Password = old.Password
	}
	if updated.PrivateKey == crud.SecretMask {
		updated.PrivateKey = old.PrivateKey
	}
	if updated.Passphrase == crud.SecretMask {
		updated.Passphrase = old.Passphrase
	}
}

func viewHost(h *Host) any {
	v := *h
	v.Password = crud.Mask(h.Password)
	v.PrivateKey = crud.Mask(h.PrivateKey)
	v.Passphrase = crud.Mask(h.Passphrase)
	return v
}

// User 是堡垒机登录账号。
type User struct {
	Key        string   `json:"key"`
	Name       string   `json:"name"`
	Group      string   `json:"group"`
	Account    string   `json:"account"`
	Password   string   `json:"password"`
	PublicKeys []string `json:"publicKeys"`
	// HostKeys 为允许访问的后端主机 key
	HostKeys []string `json:"hostKeys"`
	// IPList 为来源 IP 白名单（IP 或 CIDR），为空表示不限制
	IPList []string `json:"ipList"`
	// IPDenyList 为来源 IP 拒绝名单，优先于白名单
	IPDenyList []string `json:"ipDenyList"`
	Enable     bool     `json:"enable"`
	Remark     string   `json:"remark"`
}

func (u *User) Validate() error {
	u.Name = strings.TrimSpace(u.Name)
	u.Account = strings.TrimSpace(u.Account)
	if u.Account == "" {
		return errors.New("请填写登录账号")
	}
	if strings.ContainsAny(u.Account, "@ \t\r\n") {
		return errors.New("登录账号不能包含 @ 或空白")
	}
	if u.Name == "" {
		u.Name = u.Account
	}
	// 密码可能是明文（新设置）或 bcrypt 哈希（已保存），掩码由 Merge 恢复
	if u.Password != "" && u.Password != crud.SecretMask && !isBcrypt(u.Password) {
		if len(u.Password) < 8 {
			return errors.New("密码至少 8 位")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("密码加密失败: %w", err)
		}
		u.Password = string(hash)
	}
	var keys []string
	for _, k := range u.PublicKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k)); err != nil {
			return fmt.Errorf("公钥无效: %w", err)
		}
		keys = append(keys, k)
	}
	u.PublicKeys = dedupe(keys)
	if (u.Password == "" || u.Password == crud.SecretMask) && len(u.PublicKeys) == 0 {
		return errors.New("请至少设置密码或公钥")
	}
	u.HostKeys = dedupe(trimList(u.HostKeys))
	var err error
	if u.IPList, err = cleanIPList(u.IPList); err != nil {
		return fmt.Errorf("来源 IP 白名单: %w", err)
	}
	if u.IPDenyList, err = cleanIPList(u.IPDenyList); err != nil {
		return fmt.Errorf("来源 IP 拒绝名单: %w", err)
	}
	u.Remark = strings.TrimSpace(u.Remark)
	return nil
}

func isBcrypt(s string) bool {
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

func keepUserSecrets(old, updated *User) {
	if updated.Password == crud.SecretMask || updated.Password == "" {
		updated.Password = old.Password
	}
}

func viewUser(u *User) any {
	v := *u
	v.Password = crud.Mask(u.Password)
	return v
}

func cleanIPList(list []string) ([]string, error) {
	list = trimList(list)
	if _, err := httpx.ParsePrefixes(list); err != nil {
		return nil, err
	}
	return list, nil
}

func trimList(list []string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func dedupe(list []string) []string {
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, v := range list {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func hostAddr(h *Host) string {
	port := h.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(h.Address, fmt.Sprint(port))
}
