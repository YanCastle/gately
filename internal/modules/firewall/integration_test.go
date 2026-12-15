package firewall

// 本文件用假的 nft 命令验证模块到后端的完整链路：探测、快照、新增、删除、集合创建。

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/wangwanjie/gately/internal/fwmanage"
)

// nftRuleset 是一份最小的 `nft -j list ruleset` 输出。
const nftRuleset = `{"nftables":[
{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3"}},
{"table":{"family":"inet","name":"filter","handle":1}},
{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
{"rule":{"family":"inet","table":"filter","chain":"input","handle":5,"comment":"gately:sshd","expr":[
{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},
{"counter":{"packets":3,"bytes":180}},
{"accept":null}]}},
{"set":{"family":"inet","table":"filter","name":"blocklist","handle":1,"type":"ipv4_addr","flags":["interval"],"elements":["203.0.113.0/24"]}}
]}`

// nftEcho 是 `nft -e -j -f -` 的回显：写入的规则包在 add 里。
const nftEcho = `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"add":{"rule":{"family":"inet","table":"filter","chain":"input","handle":9,"comment":"gately:test","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}}}]}`

// nftFake 实现 fwmanage.Exec：按命令行前缀返回预置输出，并记录写入的脚本。
type nftFake struct {
	written []string
}

func (f *nftFake) LookPath(name string) string {
	if name == "nft" {
		return "/usr/sbin/nft"
	}
	return ""
}

func (f *nftFake) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	switch {
	case strings.HasPrefix(line, "nft --version"):
		return "nftables v1.0.9 (Old Doc Yak #3)\n", nil
	case strings.HasPrefix(line, "nft list tables"):
		return "table inet filter\n", nil
	case strings.HasPrefix(line, "nft -j list ruleset"):
		return nftRuleset, nil
	case strings.HasPrefix(line, "nft -e -j -f -"):
		f.written = append(f.written, stdin)
		return nftEcho, nil
	case strings.HasPrefix(line, "nft -f -"):
		f.written = append(f.written, stdin)
		return "", nil
	}
	return "", &fwmanage.CommandError{Command: line, Message: "unexpected command"}
}

// noFile 模拟没有配置文件，fw4 探测因此失败。
type noFile struct{}

func (noFile) ReadFile(string) ([]byte, error)  { return nil, os.ErrNotExist }
func (noFile) WriteFile(string, []byte) error   { return os.ErrPermission }
func (noFile) Stat(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
func (noFile) Rename(string, string) error      { return os.ErrPermission }

// newNFTModule 创建使用假 nft 命令的模块。
func newNFTModule(t *testing.T) (*Module, *nftFake) {
	t.Helper()
	m := newTestModule(t)
	fake := &nftFake{}
	m.mgr = fwmanage.NewManager(fwmanage.Deps{Exec: fake, FS: noFile{}})
	return m, fake
}

// 状态与快照：探测到 nftables，规则与集合数量正确。
func TestSnapshotThroughNFT(t *testing.T) {
	m, _ := newNFTModule(t)
	code, got := serve(t, m, "GET", "/status", "")
	if code != 200 {
		t.Fatalf("状态接口失败: %d %v", code, got)
	}
	if got["backend"] != fwmanage.BackendNFT || got["writable"] != true {
		t.Fatalf("应探测到可写的 nftables: %v", got)
	}
	if got["rules"] != float64(1) || got["sets"] != float64(1) || got["tables"] != float64(1) {
		t.Fatalf("计数不对: %v", got)
	}
	code, snap := serve(t, m, "GET", "/snapshot", "")
	if code != 200 {
		t.Fatalf("快照接口失败: %d %v", code, snap)
	}
	rules, _ := snap["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("应有一条规则: %v", snap["rules"])
	}
	first, _ := rules[0].(map[string]any)
	if first["id"] != "inet:filter:input:5" || first["editable"] != true {
		t.Fatalf("规则字段不对: %v", first)
	}
	spec, _ := first["spec"].(map[string]any)
	if spec["proto"] != "tcp" || spec["dstPort"] != "22" || spec["action"] != "accept" {
		t.Fatalf("规则解析不对: %v", spec)
	}
}

// 新增规则：写入语句正确，返回回显中的句柄。
func TestAddRuleThroughNFT(t *testing.T) {
	m, fake := newNFTModule(t)
	body := `{"spec":{"family":"inet","table":"filter","chain":"input","action":"accept","proto":"tcp","dstPort":"8080","comment":"test"}}`
	code, got := serve(t, m, "POST", "/rules", body)
	if code != 200 {
		t.Fatalf("新增规则失败: %d %v", code, got)
	}
	rule, _ := got["rule"].(map[string]any)
	if rule["handle"] != "9" || rule["id"] != "inet:filter:input:9" {
		t.Fatalf("应返回回显中的句柄: %v", got)
	}
	if len(fake.written) != 1 || !strings.Contains(fake.written[0], "add rule inet filter input tcp dport 8080 counter accept") {
		t.Fatalf("写入语句不对: %q", fake.written)
	}
	if !strings.Contains(fake.written[0], `comment "gately:test"`) {
		t.Fatalf("注释应带 gately: 前缀: %q", fake.written[0])
	}
}

// 删除规则：按句柄删除，语句正确。
func TestDeleteRuleThroughNFT(t *testing.T) {
	m, fake := newNFTModule(t)
	code, got := serve(t, m, "DELETE", "/rules/inet:filter:input:5", "")
	if code != 200 {
		t.Fatalf("删除规则失败: %d %v", code, got)
	}
	if len(fake.written) != 1 || !strings.Contains(fake.written[0], "delete rule inet filter input handle 5") {
		t.Fatalf("删除语句不对: %q", fake.written)
	}
}

// 新建集合：语句包含类型与标志。
func TestCreateSetThroughNFT(t *testing.T) {
	m, fake := newNFTModule(t)
	body := `{"spec":{"family":"inet","table":"filter","name":"blocked","type":"ipv4_addr","flags":["interval"],"timeout":3600,"members":["198.51.100.7"]}}`
	code, got := serve(t, m, "POST", "/sets", body)
	if code != 200 {
		t.Fatalf("新建集合失败: %d %v", code, got)
	}
	if len(fake.written) == 0 || !strings.Contains(fake.written[0], "add set inet filter blocked") {
		t.Fatalf("建集合语句不对: %q", fake.written)
	}
}
