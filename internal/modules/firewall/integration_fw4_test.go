package firewall

// 用假的 UCI 配置文件与 fw4 命令验证 fw4 后端的模块链路。

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/fwmanage"
)

const fw4Config = `config defaults
	option syn_flood '1'

config rule
	option name 'AllowSSH'
	option src 'wan'
	option dest_port '22'
	option proto 'tcp'
	option target 'ACCEPT'

config ipset 'allowed'
	option name 'allowed'
	option match 'ipv4_addr'
	list entry '1.2.3.4'
`

// mapFS 是内存文件系统。
type mapFS struct{ files map[string][]byte }

func newMapFS() *mapFS { return &mapFS{files: map[string][]byte{}} }

func (f *mapFS) ReadFile(path string) ([]byte, error) {
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (f *mapFS) WriteFile(path string, data []byte) error {
	f.files[path] = data
	return nil
}

func (f *mapFS) Stat(path string) (os.FileInfo, error) {
	if _, ok := f.files[path]; !ok {
		return nil, os.ErrNotExist
	}
	return fakeInfo{}, nil
}

func (f *mapFS) Rename(oldpath, newpath string) error {
	b, ok := f.files[oldpath]
	if !ok {
		return os.ErrNotExist
	}
	f.files[newpath] = b
	delete(f.files, oldpath)
	return nil
}

type fakeInfo struct{}

func (fakeInfo) Name() string       { return "firewall" }
func (fakeInfo) Size() int64        { return 0 }
func (fakeInfo) Mode() os.FileMode  { return 0o644 }
func (fakeInfo) ModTime() time.Time { return time.Time{} }
func (fakeInfo) IsDir() bool        { return false }
func (fakeInfo) Sys() any           { return nil }

// fw4Fake 实现 fwmanage.Exec。
type fw4Fake struct{ calls []string }

func (f *fw4Fake) LookPath(name string) string {
	switch name {
	case "fw4":
		return "/sbin/fw4"
	case "nft":
		return "/usr/sbin/nft"
	}
	return ""
}

func (f *fw4Fake) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	switch {
	case strings.HasPrefix(line, "fw4 -v"):
		return "fw4 (nftables)\n", nil
	case strings.HasPrefix(line, "nft -j list table inet fw4"):
		return "", errors.New("No such file or directory")
	case strings.HasPrefix(line, "fw4 check"), strings.HasPrefix(line, "fw4 reload"), strings.HasPrefix(line, "uci commit"):
		return "", nil
	}
	return "", &fwmanage.CommandError{Command: line, Message: "unexpected command"}
}

func newFW4Module(t *testing.T) (*Module, *mapFS, *fw4Fake) {
	t.Helper()
	m := newTestModule(t)
	fs := newMapFS()
	fs.files["/etc/config/firewall"] = []byte(fw4Config)
	fake := &fw4Fake{}
	m.mgr = fwmanage.NewManager(fwmanage.Deps{Exec: fake, FS: fs})
	return m, fs, fake
}

func TestFW4SnapshotThroughModule(t *testing.T) {
	m, _, _ := newFW4Module(t)
	code, got := serve(t, m, "GET", "/status", "")
	if code != 200 {
		t.Fatalf("状态接口失败: %d %v", code, got)
	}
	if got["backend"] != fwmanage.BackendFW4 || got["writable"] != true {
		t.Fatalf("应探测到可写的 fw4: %v", got)
	}
	_, snap := serve(t, m, "GET", "/snapshot", "")
	rules, _ := snap["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("应解析出一条配置规则: %v", snap["rules"])
	}
	first, _ := rules[0].(map[string]any)
	if first["editable"] != true || !strings.HasPrefix(first["id"].(string), "fw4:cfg:") {
		t.Fatalf("配置规则应可编辑且使用配置段 ID: %v", first)
	}
	sets, _ := snap["sets"].([]any)
	if len(sets) != 1 {
		t.Fatalf("应解析出 config ipset: %v", snap["sets"])
	}
}

func TestFW4AddRuleThroughModule(t *testing.T) {
	m, fs, fake := newFW4Module(t)
	body := `{"spec":{"family":"inet","table":"fw4","chain":"input","action":"accept","proto":"tcp","dstPort":"8443","src":"203.0.113.0/24","comment":"web"}}`
	code, got := serve(t, m, "POST", "/rules", body)
	if code != 200 {
		t.Fatalf("新增规则失败: %d %v", code, got)
	}
	data := string(fs.files["/etc/config/firewall"])
	if !strings.Contains(data, "option dest_port '8443'") || !strings.Contains(data, "option target 'ACCEPT'") {
		t.Fatalf("配置未写入新规则:\n%s", data)
	}
	if !strings.Contains(data, "option src_ip '203.0.113.0/24'") {
		t.Fatalf("源地址未写入:\n%s", data)
	}
	// 原有段必须保留
	if !strings.Contains(data, "option name 'AllowSSH'") {
		t.Fatalf("原有规则被破坏:\n%s", data)
	}
	joined := strings.Join(fake.calls, "\n")
	if !strings.Contains(joined, "fw4 check") || !strings.Contains(joined, "fw4 reload") {
		t.Fatalf("应执行 fw4 check 与 reload: %v", fake.calls)
	}
}
