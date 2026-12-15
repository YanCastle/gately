package fwmanage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const fw4TestConfig = `# minimal firewall generated test

config defaults
	option syn_flood '1'
	option input 'REJECT' # keep comment

config rule
	option name 'AllowSSH'
	option src 'wan'
	option dest_port '22'
	option proto 'tcp'
	option target 'ACCEPT'

config rule 'block_bad'
	option name 'BlockBad'
	option src_ip '10.0.0.0/8'
	option target 'DROP'
	option enabled '0'

config redirect 'dnat_web'
	option name 'DNATWeb'
	option src 'wan'
	option dest 'lan'
	option proto 'tcp'
	option dest_port '80'
	option dest_ip '192.168.1.10'
	option target 'DNAT'

config ipset 'allowed_hosts'
	option name 'allowed_hosts'
	option match 'ipv4_addr'
	option timeout '60'
	list entry '1.2.3.4'
	list entry '5.6.7.8'

# trailing comment
`

func fw4TestBackend(ex *FakeExec, fs *FakeFS) *fw4Backend {
	return &fw4Backend{deps: Deps{Exec: ex, FS: fs, Now: func() time.Time { return time.Unix(1700000000, 0) }}}
}

func TestFW4Probe(t *testing.T) {
	base := func() (*FakeExec, *FakeFS) {
		ex := NewFakeExec()
		fs := NewFakeFS().Set(fw4ConfigPath, fw4TestConfig)
		return ex, fs
	}
	t.Run("with fw4", func(t *testing.T) {
		ex, fs := base()
		ex.Bin("fw4", "").On("fw4 -v", "fw4 1.0.1\n")
		p := probeFW4(context.Background(), Deps{Exec: ex, FS: fs})
		if !p.Available || !p.Writable || p.Reason != "" || p.Version != "fw4 1.0.1" {
			t.Fatalf("unexpected probe: %+v", p)
		}
	})
	t.Run("config and nft only", func(t *testing.T) {
		ex, fs := base()
		ex.Bin("nft", "")
		fs.Set(fw4InitPath, "#!/bin/sh\n")
		p := probeFW4(context.Background(), Deps{Exec: ex, FS: fs})
		if !p.Available || p.Writable || p.Reason != "permission" {
			t.Fatalf("unexpected probe: %+v", p)
		}
	})
	t.Run("missing", func(t *testing.T) {
		ex, fs := base()
		p := probeFW4(context.Background(), Deps{Exec: ex, FS: fs})
		if p.Available || p.Reason != "missing" {
			t.Fatalf("unexpected probe: %+v", p)
		}
	})
}

func TestFW4SnapshotParsesUCI(t *testing.T) {
	ex := NewFakeExec()
	ex.Bin("fw4", "").Bin("nft", "")
	ex.On("fw4 -v", "fw4 1.0\n")
	ex.OnErr("nft -j list table inet fw4", "no table", errors.New("exit status 1"))
	fs := NewFakeFS().Set(fw4ConfigPath, fw4TestConfig)
	snap, err := fw4TestBackend(ex, fs).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Warnings) == 0 || !strings.Contains(snap.Warnings[0], "读取 inet fw4 运行时表失败") {
		t.Fatalf("expected runtime warning, got %v", snap.Warnings)
	}
	if len(snap.Rules) != 3 {
		t.Fatalf("rules=%d, want 3", len(snap.Rules))
	}
	r := snap.Rules[0]
	if r.ID != "fw4:cfg:@rule[0]" || r.Handle != "@rule[0]" || !r.Editable {
		t.Fatalf("first rule metadata = %+v", r)
	}
	if r.Spec.Chain != "input" || r.Spec.Action != ActionAccept || r.Spec.DstPort != "22" || r.Spec.Proto != "tcp" || r.Spec.Comment != "AllowSSH" {
		t.Fatalf("first rule spec = %+v", r.Spec)
	}
	if !strings.Contains(r.Spec.Extra, "src=wan") {
		t.Fatalf("missing zone extra: %q", r.Spec.Extra)
	}
	blocked := snap.Rules[1]
	if !strings.Contains(blocked.Spec.Extra, "enabled=0") || !strings.Contains(blocked.EditableReason, "enabled 0") || !strings.Contains(blocked.Raw, "fw4 配置段已禁用") {
		t.Fatalf("disabled rule = %+v", blocked)
	}
	dnat := snap.Rules[2]
	if dnat.Spec.Action != ActionDNAT || dnat.Spec.Chain != "forward" || dnat.Spec.ToAddr != "192.168.1.10" || dnat.Spec.ToPort != "80" {
		t.Fatalf("dnat rule = %+v", dnat)
	}
	if len(snap.Sets) != 1 {
		t.Fatalf("sets=%d, want 1", len(snap.Sets))
	}
	s := snap.Sets[0]
	if s.Name != "allowed_hosts" || s.Type != "ipv4_addr" || s.Timeout != 60 || s.Count != 2 || !s.Editable {
		t.Fatalf("set = %+v", s)
	}
	if s.Members[0].Value != "1.2.3.4" || s.Members[1].Value != "5.6.7.8" {
		t.Fatalf("set members = %+v", s.Members)
	}
}

func fw4WriteBackend(t *testing.T, cfg string, checkErr error) (*fw4Backend, *FakeExec, *FakeFS) {
	t.Helper()
	ex := NewFakeExec()
	ex.Bin("fw4", "").On("fw4 check", "ok")
	if checkErr != nil {
		ex.OnErr("fw4 check", "bad ruleset", checkErr)
	}
	ex.On("fw4 reload", "reloaded")
	fs := NewFakeFS().Set(fw4ConfigPath, cfg)
	return fw4TestBackend(ex, fs), ex, fs
}

func TestFW4AddRule(t *testing.T) {
	b, ex, fs := fw4WriteBackend(t, fw4TestConfig, nil)
	ref, err := b.AddRule(context.Background(), RuleSpec{
		Family: FamilyINET, Table: "fw4", Chain: "input", Action: ActionAccept,
		Proto: "tcp", Src: "192.168.9.0/24", DstPort: "443", Comment: "gately test rule",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ref.ID != "fw4:cfg:gately_rule_1" || ref.Handle != "gately_rule_1" {
		t.Fatalf("added rule = %+v", ref)
	}
	text, _ := fs.Get(fw4ConfigPath)
	for _, want := range []string{
		"config rule 'gately_rule_1'",
		"option src_ip '192.168.9.0/24'",
		"option dest_port '443'",
		"option target 'ACCEPT'",
		"option enabled '1'",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	if !ex.Called("fw4 check") || !ex.Called("fw4 reload") {
		t.Fatalf("calls: %v", ex.Calls())
	}
	calls := ex.Calls()
	var checkAt, reloadAt int
	for i, c := range calls {
		if c.Line() == "fw4 check" {
			checkAt = i
		}
		if c.Line() == "fw4 reload" {
			reloadAt = i
		}
	}
	if checkAt < 0 || reloadAt < 0 || reloadAt < checkAt {
		t.Fatalf("bad check/reload order: %v", calls)
	}
}

func TestFW4UpdateRuleKeepsOtherSections(t *testing.T) {
	b, _, fs := fw4WriteBackend(t, fw4TestConfig, nil)
	updated, err := b.UpdateRule(context.Background(), RuleRef{ID: "fw4:cfg:block_bad"}, RuleSpec{
		Family: FamilyINET, Table: "fw4", Chain: "input", Action: ActionDrop,
		Proto: "tcp", Dst: "172.16.0.0/12", DstPort: "23", Comment: "renamed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != "fw4:cfg:block_bad" || updated.Spec.Comment != "renamed" {
		t.Fatalf("updated = %+v", updated)
	}
	text, _ := fs.Get(fw4ConfigPath)
	for _, want := range []string{
		"option syn_flood '1'",
		"option input 'REJECT' # keep comment",
		"option name 'AllowSSH'",
		"option dest_ip '172.16.0.0/12'",
		"option name 'renamed'",
		"# trailing comment",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Count(text, "config rule 'block_bad'") != 1 {
		t.Fatalf("duplicate section:\n%s", text)
	}
}

func TestFW4DeleteRule(t *testing.T) {
	b, _, fs := fw4WriteBackend(t, fw4TestConfig, nil)
	if err := b.DeleteRule(context.Background(), RuleRef{ID: "fw4:cfg:block_bad"}); err != nil {
		t.Fatal(err)
	}
	text, _ := fs.Get(fw4ConfigPath)
	if strings.Contains(text, "config rule 'block_bad'") {
		t.Fatalf("section still present:\n%s", text)
	}
	if !strings.Contains(text, "config redirect 'dnat_web'") {
		t.Fatalf("other section lost:\n%s", text)
	}
}

func TestFW4CheckFailureRollsBack(t *testing.T) {
	b, _, fs := fw4WriteBackend(t, fw4TestConfig, errors.New("exit status 1"))
	if _, err := b.AddRule(context.Background(), RuleSpec{
		Family: FamilyINET, Table: "fw4", Chain: "input", Action: ActionAccept, Proto: "tcp", DstPort: "443",
	}); err == nil || !strings.Contains(err.Error(), "fw4 check 失败") {
		t.Fatalf("unexpected error: %v", err)
	}
	text, _ := fs.Get(fw4ConfigPath)
	if text != fw4TestConfig {
		t.Fatalf("file not restored:\n%s", text)
	}
}

func TestFW4SetMembers(t *testing.T) {
	b, _, fs := fw4WriteBackend(t, fw4TestConfig, nil)
	if err := b.AddSetMembers(context.Background(), SetRef{ID: "fw4:cfg:allowed_hosts"}, []SetMember{{Value: "9.9.9.9"}}); err != nil {
		t.Fatal(err)
	}
	text, _ := fs.Get(fw4ConfigPath)
	if !strings.Contains(text, "list entry '9.9.9.9'") {
		t.Fatalf("member not added:\n%s", text)
	}
	if err := b.DelSetMembers(context.Background(), SetRef{Name: "allowed_hosts"}, []string{"1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	text, _ = fs.Get(fw4ConfigPath)
	if strings.Contains(text, "list entry '1.2.3.4'") || !strings.Contains(text, "list entry '5.6.7.8'") {
		t.Fatalf("member deletion wrong:\n%s", text)
	}
	if err := b.FlushSet(context.Background(), SetRef{ID: "fw4:cfg:allowed_hosts"}); err != nil {
		t.Fatal(err)
	}
	text, _ = fs.Get(fw4ConfigPath)
	if strings.Contains(text, "list entry") {
		t.Fatalf("flush failed:\n%s", text)
	}
}

func TestFW4CreateAndUpdateSet(t *testing.T) {
	b, _, fs := fw4WriteBackend(t, fw4TestConfig, nil)
	if err := b.CreateSet(context.Background(), SetSpec{
		Family: FamilyINET, Name: "blocked", Type: "ipv4_addr", Timeout: 120, Comment: "block list", Members: []string{"8.8.8.8"},
	}); err != nil {
		t.Fatal(err)
	}
	text, _ := fs.Get(fw4ConfigPath)
	for _, want := range []string{"config ipset 'gately_set_1'", "option name 'blocked'", "option match 'ipv4_addr'", "option timeout '120'", "list entry '8.8.8.8'"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	if err := b.UpdateSet(context.Background(), SetRef{ID: "fw4:cfg:allowed_hosts"}, SetSpec{
		Family: FamilyINET, Name: "allowed_hosts", Type: "ipv4_addr", Timeout: 300, Members: []string{"4.4.4.4"},
	}); err != nil {
		t.Fatal(err)
	}
	text, _ = fs.Get(fw4ConfigPath)
	if !strings.Contains(text, "option timeout '300'") || strings.Contains(text, "list entry '1.2.3.4'") {
		t.Fatalf("set update failed:\n%s", text)
	}
}

func TestFW4MoveRule(t *testing.T) {
	b, _, fs := fw4WriteBackend(t, fw4TestConfig, nil)
	if err := b.MoveRule(context.Background(), RuleRef{ID: "fw4:cfg:dnat_web"}, 1); err != nil {
		t.Fatal(err)
	}
	text, _ := fs.Get(fw4ConfigPath)
	first := strings.Index(text, "config rule\n")
	dnat := strings.Index(text, "config redirect 'dnat_web'")
	if first < 0 || dnat < 0 || dnat > first {
		t.Fatalf("move failed:\n%s", text)
	}
}

func TestFW4PersistAndReadOnly(t *testing.T) {
	ex := NewFakeExec()
	ex.Bin("fw4", "").Bin("uci", "")
	ex.On("uci commit firewall", "ok").On("fw4 reload", "ok")
	fs := NewFakeFS().Set(fw4ConfigPath, fw4TestConfig)
	b := fw4TestBackend(ex, fs)
	msg, err := b.Persist(context.Background())
	if err != nil || !strings.Contains(msg, "开机自动生效") {
		t.Fatalf("persist: %q %v", msg, err)
	}
	if !ex.Called("uci commit firewall") || !ex.Called("fw4 reload") {
		t.Fatalf("calls: %v", ex.Calls())
	}
	if err := b.DeleteRule(context.Background(), RuleRef{ID: RuleID(FamilyINET, "fw4", "input", "42")}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("runtime rule ref should be read-only: %v", err)
	}
	if err := b.AddSetMembers(context.Background(), SetRef{ID: SetID(FamilyINET, "fw4", "runtime_set")}, []SetMember{{Value: "1.1.1.1"}}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("runtime set ref should be read-only: %v", err)
	}
}
