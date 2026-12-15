package apitoken

import (
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestNormalizeIPWhitelist(t *testing.T) {
	got, err := normalizeIPWhitelist([]string{" 203.0.113.0/24 ", "192.0.2.5", "203.0.113.7/24", "", "192.0.2.5", "::1", "2001:db8::/32", "::ffff:198.51.100.9"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.0/24", "192.0.2.5", "::1", "2001:db8::/32", "198.51.100.9"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got, err := normalizeIPWhitelist([]string{"", "   "}); err != nil || got != nil {
		t.Fatalf("empty whitelist: got %v, err %v", got, err)
	}
	if _, err := normalizeIPWhitelist([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, err := normalizeIPWhitelist([]string{"10.0.0.0/33"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	tooMany := make([]string, 0, maxWhitelistEntries+1)
	for i := 0; i <= maxWhitelistEntries; i++ {
		tooMany = append(tooMany, "10.0.0."+strconv.Itoa(i))
	}
	if _, err := normalizeIPWhitelist(tooMany); err == nil {
		t.Fatal("expected error for too many entries")
	}
}

func TestAuthenticateIPWhitelist(t *testing.T) {
	m, _ := newManager(t)
	v, raw, err := m.Create(Input{Name: "机器人", Scopes: []string{"ddns:read"}, IPWhitelist: []string{"203.0.113.0/24", "192.0.2.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.IPWhitelist, []string{"203.0.113.0/24", "192.0.2.5"}) {
		t.Fatalf("view whitelist = %v", v.IPWhitelist)
	}
	if _, err := m.Authenticate(raw, "203.0.113.9"); err != nil {
		t.Fatalf("allowed IP rejected: %v", err)
	}
	if _, err := m.Authenticate(raw, "192.0.2.5"); err != nil {
		t.Fatalf("allowed single IP rejected: %v", err)
	}
	if _, err := m.Authenticate(raw, "198.51.100.1"); !errors.Is(err, ErrIPNotAllowed) {
		t.Fatalf("disallowed IP: err = %v, want ErrIPNotAllowed", err)
	}
	if !m.PeekIP(raw, "203.0.113.9") {
		t.Fatal("PeekIP should allow whitelisted IP")
	}
	if m.PeekIP(raw, "198.51.100.1") {
		t.Fatal("PeekIP should reject non-whitelisted IP")
	}
	if !m.Peek(raw) {
		t.Fatal("Peek should ignore whitelist")
	}
	// 重建 Manager，确认白名单已落盘
	store := m.store
	reopened, err := Open(store, []string{"ddns", "status", "logs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Authenticate(raw, "198.51.100.1"); !errors.Is(err, ErrIPNotAllowed) {
		t.Fatalf("reopened disallowed IP: err = %v, want ErrIPNotAllowed", err)
	}
	if _, err := reopened.Authenticate(raw, "203.0.113.9"); err != nil {
		t.Fatalf("reopened allowed IP rejected: %v", err)
	}
	// 清空白名单后不再限制来源 IP；非法白名单在修改时被拒绝
	if _, err := reopened.Update(v.ID, Input{Name: "机器人", Scopes: []string{"ddns:read"}, IPWhitelist: []string{"bad"}}); err == nil {
		t.Fatal("expected error for invalid whitelist on update")
	}
	// 不提供白名单字段保持原白名单
	if _, err := reopened.Update(v.ID, Input{Name: "机器人", Scopes: []string{"ddns:read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Authenticate(raw, "198.51.100.1"); !errors.Is(err, ErrIPNotAllowed) {
		t.Fatalf("omitted whitelist should be kept: err = %v", err)
	}
	// 清空白名单后不再限制来源 IP
	if _, err := reopened.Update(v.ID, Input{Name: "机器人", Scopes: []string{"ddns:read"}, IPWhitelist: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Authenticate(raw, "198.51.100.1"); err != nil {
		t.Fatalf("cleared whitelist rejected IP: %v", err)
	}
}

func TestMatchWhitelist(t *testing.T) {
	m, _ := newManager(t)
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m.now = func() time.Time { return fixed }
	_, _, err := m.Create(Input{Name: "直连", Scopes: []string{"ddns:read"}, IPWhitelist: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = m.Create(Input{Name: "停用", Scopes: []string{"ddns:read"}, IPWhitelist: []string{"203.0.113.0/24"}, Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	expires := fixed.Add(time.Hour)
	_, _, err = m.Create(Input{Name: "过期", Scopes: []string{"ddns:read"}, IPWhitelist: []string{"203.0.113.0/24"}, ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = m.Create(Input{Name: "另一网段", Scopes: []string{"ddns:read"}, IPWhitelist: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	// 时间推进到过期时刻之后
	after := fixed.Add(2 * time.Hour)
	m.now = func() time.Time { return after }
	matched := m.MatchWhitelist("203.0.113.9")
	if len(matched) != 1 || matched[0].Name != "直连" {
		t.Fatalf("matched = %+v", matched)
	}
	if matched[0].LastUsedAt == nil || !matched[0].LastUsedAt.Equal(after) || matched[0].LastUsedIP != "203.0.113.9" {
		t.Fatalf("last used not recorded: %+v", matched[0])
	}
	if got := m.MatchWhitelist("198.51.100.1"); len(got) != 0 {
		t.Fatalf("unexpected match: %+v", got)
	}
	if !m.WhitelistAllows("192.0.2.9") || m.WhitelistAllows("198.51.100.1") {
		t.Fatal("WhitelistAllows mismatch")
	}
}
