package fwmanage

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const ipsetSaveSample = `create whitelist hash:ip family inet hashsize 1024 maxelem 65536 timeout 600 comment "trusted" 
add whitelist 1.2.3.4 timeout 300
add whitelist 5.6.7.8 timeout 30 packets 12 bytes 720
create v6set hash:net family inet6 maxelem 4096
add v6set 2001:db8::/32
`

func TestParseIPSets(t *testing.T) {
	sets := parseIPSets(strings.Split(ipsetSaveSample, "\n"))
	if len(sets) != 2 {
		t.Fatalf("集合数量错误: %d", len(sets))
	}
	white := sets[0]
	if white.Name != "whitelist" || white.Type != "hash:ip" || white.Family != FamilyIP || white.MaxElem != 65536 || white.Timeout != 600 {
		t.Fatalf("集合属性解析错误: %+v", white)
	}
	if white.Comment != `"trusted"` || white.Count != 2 || len(white.Members) != 2 {
		t.Fatalf("集合注释或成员数量错误: %+v", white)
	}
	if white.Members[0].Value != "1.2.3.4" || white.Members[0].Expires != 300 || white.Members[0].Packets != 0 {
		t.Fatalf("成员解析错误: %+v", white.Members[0])
	}
	if white.Members[1].Packets != 12 || white.Members[1].Bytes != 720 {
		t.Fatalf("成员计数解析错误: %+v", white.Members[1])
	}
	v6 := sets[1]
	if v6.Family != FamilyIP6 || v6.Type != "hash:net" || v6.Members[0].Value != "2001:db8::/32" {
		t.Fatalf("IPv6 集合解析错误: %+v", v6)
	}
}

func TestSnapshotIPSetMissing(t *testing.T) {
	sets, err := ipsetSnapshot(context.Background(), iptDeps(NewFakeExec(), NewFakeFS()))
	if err == nil || len(sets) != 0 || !strings.Contains(err.Error(), "ipset") {
		t.Fatalf("缺少 ipset 时应报错: sets=%v err=%v", sets, err)
	}
}

func TestCreateSetAndAddMembers(t *testing.T) {
	ex := NewFakeExec()
	ex.Handler(func(name string, args []string, stdin string) (string, string, error) { return "", "", nil })
	b := &iptablesBackend{deps: iptDeps(ex, NewFakeFS())}
	spec := SetSpec{Family: FamilyIP, Name: "banlist", Type: "ipv4_addr", MaxElem: 10000, Timeout: 300, Members: []string{"1.2.3.4", "5.6.7.8"}}
	if err := b.CreateSet(context.Background(), spec); err != nil {
		t.Fatalf("CreateSet 失败: %v", err)
	}
	calls := ex.Calls()
	if len(calls) != 2 {
		t.Fatalf("期望 create 与 restore 两次调用: %d", len(calls))
	}
	if got := calls[0].Line(); got != "ipset create banlist hash:ip family inet maxelem 10000 timeout 300" {
		t.Fatalf("创建语句错误: %q", got)
	}
	if calls[1].Name != cmdIPSet || len(calls[1].Args) == 0 || calls[1].Args[0] != "restore" {
		t.Fatalf("元素应通过 ipset restore 写入: %+v", calls[1])
	}
	if calls[1].Stdin != "add banlist 1.2.3.4\nadd banlist 5.6.7.8\n" {
		t.Fatalf("restore 脚本错误: %q", calls[1].Stdin)
	}
}

func TestSetMemberMutations(t *testing.T) {
	ex := NewFakeExec()
	ex.Handler(func(name string, args []string, stdin string) (string, string, error) { return "", "", nil })
	b := &iptablesBackend{deps: iptDeps(ex, NewFakeFS())}
	ref := SetRef{Name: "banlist"}
	if err := b.AddSetMembers(context.Background(), ref, []SetMember{{Value: "1.2.3.4", Timeout: 60}, {Value: "5.6.7.8"}}); err != nil {
		t.Fatalf("AddSetMembers 失败: %v", err)
	}
	if got := ex.LastCall().Stdin; got != "add banlist 1.2.3.4 timeout 60\nadd banlist 5.6.7.8 timeout 60\n" {
		t.Fatalf("添加成员脚本错误: %q", got)
	}
	if err := b.DelSetMembers(context.Background(), ref, []string{"1.2.3.4"}); err != nil {
		t.Fatalf("DelSetMembers 失败: %v", err)
	}
	if got := ex.LastCall().Stdin; got != "del banlist 1.2.3.4\n" {
		t.Fatalf("删除成员脚本错误: %q", got)
	}
	if err := b.FlushSet(context.Background(), ref); err != nil {
		t.Fatalf("FlushSet 失败: %v", err)
	}
	if got := ex.LastCall().Line(); got != "ipset flush banlist" {
		t.Fatalf("清空命令错误: %q", got)
	}
	if err := b.DeleteSet(context.Background(), ref); err != nil {
		t.Fatalf("DeleteSet 失败: %v", err)
	}
	if got := ex.LastCall().Line(); got != "ipset destroy banlist" {
		t.Fatalf("删除集合命令错误: %q", got)
	}
}

func TestDeleteSetReferenced(t *testing.T) {
	ex := NewFakeExec().Bin(cmdIPSet, "/usr/sbin/ipset").OnErr("ipset destroy banlist", "ipset: Set cannot be destroyed: it is in use by a kernel component", errors.New("exit status 1"))
	b := &iptablesBackend{deps: iptDeps(ex, NewFakeFS())}
	err := b.DeleteSet(context.Background(), SetRef{Name: "banlist"})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "集合仍被 iptables 规则引用") {
		t.Fatalf("被引用集合错误不符合预期: %v", err)
	}
}

func TestUpdateSetIncremental(t *testing.T) {
	ex := NewFakeExec().Bin(cmdIPSet, "/usr/sbin/ipset").Handler(func(name string, args []string, stdin string) (string, string, error) {
		if name == cmdIPSet && len(args) > 0 && args[0] == "save" {
			return ipsetSaveSample, "", nil
		}
		return "", "", nil
	})
	b := &iptablesBackend{deps: iptDeps(ex, NewFakeFS())}
	spec := SetSpec{Family: FamilyIP, Name: "whitelist", Type: "ipv4_addr", MaxElem: 65536, Timeout: 600, Members: []string{"1.2.3.4", "9.9.9.9"}}
	if err := b.UpdateSet(context.Background(), SetRef{ID: "whitelist"}, spec); err != nil {
		t.Fatalf("UpdateSet 失败: %v", err)
	}
	var gotDel, gotAdd string
	for _, c := range ex.Calls() {
		if c.Stdin != "" {
			if strings.Contains(c.Stdin, "del whitelist ") {
				gotDel = c.Stdin
			}
			if strings.Contains(c.Stdin, "add whitelist ") {
				gotAdd = c.Stdin
			}
		}
	}
	if gotDel != "del whitelist 5.6.7.8\n" {
		t.Fatalf("增量删除错误: %q", gotDel)
	}
	if gotAdd != "add whitelist 9.9.9.9 timeout 600\n" {
		t.Fatalf("增量添加错误: %q", gotAdd)
	}
}

func TestUpdateSetRebuild(t *testing.T) {
	ex := NewFakeExec().Bin(cmdIPSet, "/usr/sbin/ipset").Handler(func(name string, args []string, stdin string) (string, string, error) {
		if name == cmdIPSet && len(args) > 0 && args[0] == "save" {
			return ipsetSaveSample, "", nil
		}
		return "", "", nil
	})
	b := &iptablesBackend{deps: iptDeps(ex, NewFakeFS())}
	spec := SetSpec{Family: FamilyIP, Name: "whitelist", Type: "ipv4_addr", MaxElem: 100000, Timeout: 600, Members: []string{"1.2.3.4"}}
	if err := b.UpdateSet(context.Background(), SetRef{Name: "whitelist"}, spec); err != nil {
		t.Fatalf("UpdateSet 重建失败: %v", err)
	}
	var flushScript string
	var createLine string
	for _, c := range ex.Calls() {
		if strings.Contains(c.Stdin, "flush whitelist") {
			flushScript = c.Stdin
		}
		if c.Name == cmdIPSet && len(c.Args) > 1 && c.Args[0] == "create" {
			createLine = c.Line()
		}
	}
	if flushScript != "flush whitelist\ndestroy whitelist\n" {
		t.Fatalf("重建脚本错误: %q", flushScript)
	}
	if createLine != "ipset create whitelist hash:ip family inet maxelem 100000 timeout 600" {
		t.Fatalf("重建 create 命令错误: %q", createLine)
	}
}
