package ssl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/dnsprovider"
)

// 认证参数名称必填、服务商必须支持 ACME DNS 验证，凭据由服务商工厂本地校验。
func TestDNSAuthValidate(t *testing.T) {
	ok := DNSAuth{Name: " 阿里云 ", Provider: "alidns", Credentials: dnsprovider.Credentials{ID: "ak", Secret: "sk"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("有效认证参数不应报错: %v", err)
	}
	if ok.Name != "阿里云" || !ok.Enable {
		t.Fatalf("名称应去空白并默认启用: %+v", ok)
	}
	bad := []DNSAuth{
		{Provider: "alidns", Credentials: dnsprovider.Credentials{ID: "ak", Secret: "sk"}},
		{Name: "x", Provider: "not-a-provider", Credentials: dnsprovider.Credentials{ID: "ak", Secret: "sk"}},
		{Name: "x", Provider: "alidns"},
		{Name: "x", Provider: "alidns", Credentials: dnsprovider.Credentials{ID: "ak"}},
	}
	for i, a := range bad {
		if err := a.Validate(); err == nil {
			t.Errorf("第 %d 个非法认证参数未报错: %+v", i, a)
		}
	}
}

// 认证参数通过独立接口管理：列表脱敏、密钥明文单独查看、修改时占位符保留原密钥、名称唯一。
func TestDNSAuthHTTP(t *testing.T) {
	m := newTestModule(t)
	s := newTestServer(t, m)

	code, resp := s.do("POST", "/dns-auths", `{"name":"ali","provider":"alidns","credentials":{"id":"ak","secret":"super-secret"}}`)
	if code != 200 {
		t.Fatalf("新增认证参数失败: %d %s", code, resp)
	}
	var created DNSAuth
	if err := json.Unmarshal([]byte(resp), &created); err != nil {
		t.Fatalf("解析新增响应失败: %v: %s", err, resp)
	}
	if created.Key == "" || created.Credentials.Secret != crud.SecretMask {
		t.Fatalf("响应应带 key 并脱敏密钥: %+v", created)
	}
	m.mu.Lock()
	if len(m.cfg.DNSAuths) != 1 || m.cfg.DNSAuths[0].Credentials.Secret != "super-secret" {
		t.Fatalf("应保存明文密钥: %+v", m.cfg.DNSAuths)
	}
	m.mu.Unlock()

	if code, resp = s.do("GET", "/dns-auths", ""); code != 200 || strings.Contains(resp, "super-secret") {
		t.Fatalf("列表不应泄露密钥: %d %s", code, resp)
	}
	if code, resp = s.do("GET", "/dns-auths/"+created.Key+"/secrets", ""); code != 200 {
		t.Fatalf("查看密钥失败: %d %s", code, resp)
	}
	var secrets map[string]string
	_ = json.Unmarshal([]byte(resp), &secrets)
	if secrets["secret"] != "super-secret" {
		t.Fatalf("密钥明文不符: %s", resp)
	}

	// 修改时密钥为占位符，应保留原值；名称改为 ali2
	code, resp = s.do("PUT", "/dns-auths/"+created.Key, `{"name":"ali2","provider":"alidns","credentials":{"id":"ak2","secret":"********"}}`)
	if code != 200 {
		t.Fatalf("修改认证参数失败: %d %s", code, resp)
	}
	m.mu.Lock()
	if m.cfg.DNSAuths[0].Credentials.Secret != "super-secret" || m.cfg.DNSAuths[0].Credentials.ID != "ak2" || m.cfg.DNSAuths[0].Name != "ali2" {
		t.Fatalf("修改后应保留密钥并更新其他字段: %+v", m.cfg.DNSAuths[0])
	}
	m.mu.Unlock()

	// 名称重复
	if code, resp = s.do("POST", "/dns-auths", `{"name":"ALI2","provider":"alidns","credentials":{"id":"x","secret":"y"}}`); code != 400 {
		t.Fatalf("重名应拒绝，实际 %d %s", code, resp)
	}
	// 服务商不支持 ACME
	if code, resp = s.do("POST", "/dns-auths", `{"name":"bad","provider":"duckdns","credentials":{"secret":"y"}}`); code != 400 {
		t.Fatalf("不支持 ACME 的服务商应拒绝，实际 %d %s", code, resp)
	}

	if code, resp = s.do("DELETE", "/dns-auths/"+created.Key, ""); code != 200 {
		t.Fatalf("删除认证参数失败: %d %s", code, resp)
	}
	m.mu.Lock()
	if len(m.cfg.DNSAuths) != 0 {
		t.Fatalf("删除后列表应为空: %+v", m.cfg.DNSAuths)
	}
	m.mu.Unlock()
}
