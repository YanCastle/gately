package apitoken

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ErrIPNotAllowed 表示令牌设置了 IP 白名单，而请求来源地址不在白名单内。
var ErrIPNotAllowed = errors.New("该令牌不允许从此 IP 地址访问")

// maxWhitelistEntries 是单个令牌可填写的白名单条目上限。
const maxWhitelistEntries = 50

// normalizeIPWhitelist 校验并规范化 IP/CIDR 白名单：去掉空项与重复项，单个 IP 写成地址本身，
// 网段写成掩码后的网络前缀。
func normalizeIPWhitelist(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		norm, err := normalizeIPEntry(entry)
		if err != nil {
			return nil, err
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	if len(out) > maxWhitelistEntries {
		return nil, fmt.Errorf("白名单地址不能超过 %d 条", maxWhitelistEntries)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// normalizeIPEntry 将单个白名单条目规范化为 IP 地址或 CIDR 网络前缀。
func normalizeIPEntry(entry string) (string, error) {
	if strings.Contains(entry, "/") {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return "", fmt.Errorf("白名单地址 %s 无效，请填写 IP 或 CIDR 网段", entry)
		}
		return prefix.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return "", fmt.Errorf("白名单地址 %s 无效，请填写 IP 或 CIDR 网段", entry)
	}
	return addr.Unmap().String(), nil
}

// IPAllowed 判断 IP 地址是否在白名单内。ip 为空或无法解析时不匹配。
func IPAllowed(whitelist []string, ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, entry := range whitelist {
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err == nil && prefix.Contains(addr) {
				return true
			}
			continue
		}
		a, err := netip.ParseAddr(entry)
		if err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// WhitelistAllows 判断该 IP 是否被任一启用中、未过期且设置了白名单的令牌允许直连，不记录使用信息。
func (m *Manager) WhitelistAllows(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, t := range m.data.Tokens {
		if t.Disabled || len(t.IPWhitelist) == 0 || (t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)) {
			continue
		}
		if IPAllowed(t.IPWhitelist, ip) {
			return true
		}
	}
	return false
}

// MatchWhitelist 返回允许该 IP 白名单直连的令牌（启用中、未过期且白名单包含该地址）。
// 命中的令牌会记录最近使用，写入磁盘与 Authenticate 一样有节流。
func (m *Manager) MatchWhitelist(ip string) []Token {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var matched []Token
	for i := range m.data.Tokens {
		t := &m.data.Tokens[i]
		if t.Disabled || len(t.IPWhitelist) == 0 || (t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)) {
			continue
		}
		if !IPAllowed(t.IPWhitelist, ip) {
			continue
		}
		t.LastUsedAt, t.LastUsedIP = &now, ip
		m.dirty = true
		matched = append(matched, cloneToken(*t))
	}
	if len(matched) > 0 && now.Sub(m.lastFlush) >= flushPeriod {
		m.flushLocked()
	}
	return matched
}

// cloneToken 复制令牌记录及其切片字段，避免调用方读到内部数据。
func cloneToken(t Token) Token {
	t.Scopes = slices.Clone(t.Scopes)
	t.IPWhitelist = slices.Clone(t.IPWhitelist)
	return t
}
