package fwmanage

// nft 后端单元测试：所有命令用 FakeExec/FakeFS 模拟，不接触真实防火墙。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const nftRulesetJSON = `{"nftables":[
{"metainfo":{"version":"0.9.8"}},
{"table":{"family":"inet","name":"filter","handle":1}},
{"chain":{"family":"inet","table":"filter","name":"input","handle":2,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
{"set":{"family":"inet","table":"filter","name":"trusted","handle":3,"type":"ipv4_addr","flags":["interval"],"timeout":3600,"size":1000,"comment":"trusted hosts","elements":[{"elem":{"val":"192.0.2.1","expires":120,"counter":{"packets":5,"bytes":100}}},"192.0.2.2"]}}
,{"rule":{"family":"inet","table":"filter","chain":"input","handle":10,
"expr":[
{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},
{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.10"}},
{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},
{"counter":{"packets":42,"bytes":2048}},
{"accept":{}}
],"comment":"gately:ssh"}},
{"rule":{"family":"inet","table":"filter","chain":"input","handle":11,
"expr":[
{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},
{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"@":"trusted"}}},
{"drop":{}}
],"comment":"other"}}
]}`

func newTestNFT(ex *FakeExec, fs *FakeFS) *nftBackend {
	return &nftBackend{deps: Deps{Exec: ex, FS: fs, Now: func() time.Time { return time.Unix(1700000000, 0) }}}
}

func TestNFTProbe(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		r := probeNFT(context.Background(), Deps{Exec: NewFakeExec()})
		if r.Available || r.Reason != "missing" {
			t.Fatalf("missing: %+v", r)
		}
	})
	t.Run("writable", func(t *testing.T) {
		ex := NewFakeExec().Bin("nft", "")
		ex.On("nft --version", "nftables v1.0.6")
		ex.On("nft list tables", "")
		r := probeNFT(context.Background(), Deps{Exec: ex})
		if !r.Available || !r.Writable || r.Version != "nftables v1.0.6" {
			t.Fatalf("writable: %+v", r)
		}
	})
	t.Run("permission", func(t *testing.T) {
		ex := NewFakeExec().Bin("nft", "")
		ex.On("nft --version", "nftables v1.0.6")
		ex.OnErr("nft list tables", "permission denied", errors.New("exit status 1"))
		r := probeNFT(context.Background(), Deps{Exec: ex})
		if !r.Available || r.Writable || r.Reason != "permission" || r.Error != PermissionHint {
			t.Fatalf("permission: %+v", r)
		}
	})
	t.Run("error", func(t *testing.T) {
		ex := NewFakeExec().Bin("nft", "")
		ex.OnErr("nft list tables", "invalid argument", errors.New("exit status 1"))
		r := probeNFT(context.Background(), Deps{Exec: ex})
		if !r.Available || r.Writable || r.Reason != "error" || r.Error == "" {
			t.Fatalf("error: %+v", r)
		}
	})
}

func TestNFTSnapshotJSON(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	ex.On("nft -j list ruleset", nftRulesetJSON)
	b := newTestNFT(ex, NewFakeFS())
	snap, err := b.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version != "0.9.8" {
		t.Errorf("version=%q", snap.Version)
	}
	if len(snap.Tables) != 1 || snap.Tables[0].Chains != 1 || snap.Tables[0].Rules != 2 || snap.Tables[0].Sets != 1 {
		t.Errorf("tables=%+v", snap.Tables)
	}
	if len(snap.Chains) != 1 || !snap.Chains[0].Builtin || snap.Chains[0].Hook != "input" {
		t.Errorf("chains=%+v", snap.Chains)
	}
	if len(snap.Rules) != 2 {
		t.Fatalf("rules=%+v", snap.Rules)
	}
	r0 := snap.Rules[0]
	if r0.ID != "inet:filter:input:10" || r0.Handle != "10" || r0.Pos != 1 {
		t.Errorf("rule0 id/handle/pos=%s/%s/%d", r0.ID, r0.Handle, r0.Pos)
	}
	if r0.Spec.Action != ActionAccept || r0.Spec.Src != "192.0.2.10" || r0.Spec.DstPort != "22" {
		t.Errorf("rule0 spec=%+v", r0.Spec)
	}
	if r0.Packets != 42 || r0.Bytes != 2048 || !strings.Contains(r0.Raw, "accept") {
		t.Errorf("rule0 counters/raw=%d/%d/%q", r0.Packets, r0.Bytes, r0.Raw)
	}
	if !r0.Managed {
		t.Error("rule0 should be managed")
	}
	r1 := snap.Rules[1]
	if r1.ID != "inet:filter:input:11" || r1.Pos != 2 || r1.Spec.Action != ActionDrop || r1.Spec.SrcSet != "trusted" {
		t.Errorf("rule1=%+v", r1)
	}
	if strings.Join(r1.Spec.CtState, ",") != "established,related" {
		t.Errorf("ct state=%v", r1.Spec.CtState)
	}
	if len(snap.Sets) != 1 {
		t.Fatalf("sets=%+v", snap.Sets)
	}
	s := snap.Sets[0]
	if s.ID != "inet:filter:trusted" || s.Count != 2 || s.Timeout != 3600 || s.MaxElem != 1000 {
		t.Errorf("set=%+v", s)
	}
	if len(s.Members) != 2 || s.Members[0].Value != "192.0.2.1" || s.Members[0].Expires != 120 || s.Members[0].Packets != 5 {
		t.Errorf("members=%+v", s.Members)
	}
	if s.Refs != 1 {
		t.Errorf("refs=%d", s.Refs)
	}
}

func TestNFTAddRuleEcho(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	echo := "{\"nftables\":[{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\",\"handle\":77,\"expr\":[{\"tcp\":{\"dport\":22}},{\"accept\":{}}],\"comment\":\"gately:ssh\"}}]}"
	ex.On("nft -e -j -f -", echo)
	ex.On("nft -j list ruleset", nftRulesetJSON)
	b := newTestNFT(ex, NewFakeFS())
	rule, err := b.AddRule(context.Background(), RuleSpec{
		Family: FamilyINET, Table: "filter", Chain: "input", Action: ActionAccept,
		Proto: "tcp", DstPort: "22", Comment: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rule.Handle != "77" || rule.ID != "inet:filter:input:77" {
		t.Errorf("rule=%+v", rule)
	}
	var script string
	for _, c := range ex.Calls() {
		if strings.Contains(c.Line(), "-f -") {
			script = c.Stdin
		}
	}
	for _, want := range []string{"add rule inet filter input", "tcp dport 22", "counter", "accept", "comment \"gately:ssh\""} {
		if !strings.Contains(script, want) {
			t.Errorf("script %q missing %q", script, want)
		}
	}
}

func TestNFTAddRuleSignatureFallback(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	ex.OnErr("nft -e -j -f -", "echo unavailable", errors.New("exit status 1"))
	ex.On("nft -j list ruleset", nftRulesetJSON)
	ex.On("nft -f -", "")
	b := newTestNFT(ex, NewFakeFS())
	spec := RuleSpec{Family: FamilyINET, Table: "filter", Chain: "input", Action: ActionAccept, Src: "192.0.2.10", Proto: "tcp", DstPort: "22", Comment: "ssh"}
	if err := spec.Normalize(); err != nil {
		t.Fatal(err)
	}
	rule, err := b.AddRule(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Handle != "10" {
		t.Errorf("fallback handle=%s", rule.Handle)
	}
	if !ex.Called("nft -f -") {
		t.Error("expected fallback nft -f -")
	}
}

func TestNFTDeleteRule(t *testing.T) {
	t.Run("by handle via ID", func(t *testing.T) {
		ex := NewFakeExec().Bin("nft", "")
		ex.On("nft -j list ruleset", nftRulesetJSON)
		ex.On("nft -f -", "")
		b := newTestNFT(ex, NewFakeFS())
		if err := b.DeleteRule(context.Background(), RuleRef{ID: "inet:filter:input:10"}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(ex.LastCall().Stdin, "delete rule inet filter input handle 10") {
			t.Errorf("stdin=%q", ex.LastCall().Stdin)
		}
	})
	t.Run("by signature", func(t *testing.T) {
		ex := NewFakeExec().Bin("nft", "")
		ex.On("nft -j list ruleset", nftRulesetJSON)
		ex.On("nft -f -", "")
		b := newTestNFT(ex, NewFakeFS())
		var spec RuleSpec
		_ = spec
		ref := RuleRef{Family: FamilyINET, Table: "filter", Chain: "input", Signature: "inet|filter|input|drop||ip|192.0.2.10||trusted|||new,established,related|other||||"}
		// 签名无法猜测时直接从样本解析出来。
		snap, err := b.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ref.Signature = snap.Rules[1].Signature
		if err := b.DeleteRule(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(ex.LastCall().Stdin, "handle 11") {
			t.Errorf("stdin=%q", ex.LastCall().Stdin)
		}
	})
}

func TestNFTSets(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	ex.On("nft -f -", "")
	ex.On("nft -j list ruleset", nftRulesetJSON)
	b := newTestNFT(ex, NewFakeFS())
	if err := b.CreateSet(context.Background(), SetSpec{Family: FamilyINET, Table: "filter", Name: "blocked", Type: "ipv4_addr", Flags: []string{"interval"}, Timeout: 60, MaxElem: 10, Comment: "block list", Members: []string{"192.0.2.5"}}); err != nil {
		t.Fatal(err)
	}
	stmt := ex.LastCall().Stdin
	for _, want := range []string{"add set inet filter blocked {", "type ipv4_addr", "flags interval", "timeout 60s", "size 10", "comment \"block list\"", "192.0.2.5"} {
		if !strings.Contains(stmt, want) {
			t.Errorf("create statement %q missing %q", stmt, want)
		}
	}
	ex.On("nft -j list ruleset", nftRulesetJSON)
	ex.On("nft -f -", "")
	if err := b.AddSetMembers(context.Background(), SetRef{ID: "inet:filter:trusted"}, []SetMember{{Value: "192.0.2.9", Timeout: 30}}); err != nil {
		t.Fatal(err)
	}
	stmt = ex.Calls()[len(ex.Calls())-1].Stdin
	if !strings.Contains(stmt, "add element inet filter trusted {  192.0.2.9 timeout 30s, }") {
		t.Errorf("add element=%q", stmt)
	}
	if err := b.DelSetMembers(context.Background(), SetRef{ID: "inet:filter:trusted"}, []string{"192.0.2.9"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.LastCall().Stdin, "delete element inet filter trusted") {
		t.Errorf("del element=%q", ex.LastCall().Stdin)
	}
	if err := b.FlushSet(context.Background(), SetRef{ID: "inet:filter:trusted"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.LastCall().Stdin, "flush set inet filter trusted") {
		t.Errorf("flush=%q", ex.LastCall().Stdin)
	}
}

func TestNFTPersist(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	ex.On("nft list ruleset", "table inet filter {}")
	fs := NewFakeFS().Set(nftConfPath, "old config")
	b := newTestNFT(ex, fs)
	msg, err := b.Persist(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, nftConfPath) {
		t.Errorf("msg=%q", msg)
	}
	backup, ok := fs.Get(nftConfBak)
	if !ok || backup != "old config" {
		t.Errorf("backup=%q %v", backup, ok)
	}
	saved, ok := fs.Get(nftConfPath)
	if !ok || !strings.Contains(saved, "table inet filter") {
		t.Errorf("saved=%q", saved)
	}
}

func TestNFTPersistMissingFile(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	ex.On("nft list ruleset", "table inet filter {}")
	b := newTestNFT(ex, NewFakeFS())
	if _, err := b.Persist(context.Background()); err == nil || !strings.Contains(err.Error(), "手工保存") {
		t.Errorf("err=%v", err)
	}
}

func TestNFTTextFallback(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	ex.OnErr("nft -j list ruleset", "unknown option", errors.New("exit status 1"))
	ex.On("nft list ruleset", "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 accept\n }\n}")
	ex.On("nft --version", "nftables v0.9.0")
	b := newTestNFT(ex, NewFakeFS())
	snap, err := b.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Warnings) == 0 || len(snap.Rules) != 1 {
		t.Errorf("warnings=%v rules=%+v", snap.Warnings, snap.Rules)
	}
	if snap.Rules[0].Spec.Action != ActionAccept || !strings.Contains(snap.Rules[0].Raw, "tcp dport 22") {
		t.Errorf("rule=%+v", snap.Rules[0])
	}
}

func TestNFTUpdateAndMove(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "")
	var writes []string
	// 写入后快照必须反映新规则，否则按签名回读会失败；用 Handler 模拟规则集状态变化。
	ex.Handler(func(name string, args []string, stdin string) (string, string, error) {
		line := name + " " + strings.Join(args, " ")
		switch {
		case strings.Contains(line, "-e -j -f -"):
			return "", "", errors.New("no echo")
		case strings.Contains(line, "-j list ruleset"):
			if len(writes) == 0 {
				return nftRulesetJSON, "", nil
			}
			return strings.Replace(nftRulesetJSON, `"right":22`, `"right":2222`, 1), "", nil
		case strings.Contains(line, "-f -"):
			writes = append(writes, stdin)
			return "", "", nil
		}
		return "", "", errors.New("unexpected command: " + line)
	})
	b := newTestNFT(ex, NewFakeFS())
	ref := RuleRef{ID: "inet:filter:input:10"}
	spec := RuleSpec{Family: FamilyINET, Table: "filter", Chain: "input", Action: ActionAccept, Src: "192.0.2.10", Proto: "tcp", DstPort: "2222", Comment: "ssh"}
	if _, err := b.UpdateRule(context.Background(), ref, spec); err != nil {
		t.Fatal(err)
	}
	updateStmt := writes[0]
	if !strings.Contains(updateStmt, "delete rule inet filter input handle 10") || !strings.Contains(updateStmt, "position 1") || !strings.Contains(updateStmt, "tcp dport 2222") {
		t.Errorf("update=%q", updateStmt)
	}
	if err := b.MoveRule(context.Background(), ref, 2); err != nil {
		t.Fatal(err)
	}
	moveStmt := writes[len(writes)-1]
	if !strings.Contains(moveStmt, "delete rule inet filter input handle 10") || !strings.Contains(moveStmt, "position 2") {
		t.Errorf("move=%q", moveStmt)
	}
}

func TestNFTQuote(t *testing.T) {
	got := nftQuote("a\"b\\c")
	if got != "\"a\\\"b\\\\c\"" {
		t.Errorf("nftQuote=%q", got)
	}
}

// nft 语句生成的回归测试：协议与端口不能重复，裸协议名不是合法语句。
func TestNFTMatchStatements(t *testing.T) {
	// 有端口时只写 "tcp dport"，不能再单独写一个 tcp
	spec := RuleSpec{Family: FamilyINET, Table: "filter", Chain: "input", Proto: "tcp", DstPort: "22", Action: ActionAccept}
	if err := spec.Normalize(); err != nil {
		t.Fatal(err)
	}
	stmt := nftRuleStatement(spec)
	if strings.Contains(stmt, "input tcp tcp dport") {
		t.Fatalf("协议被重复输出: %q", stmt)
	}
	if !strings.Contains(stmt, "tcp dport 22") {
		t.Fatalf("端口匹配不对: %q", stmt)
	}
	// 只限制协议时写 meta l4proto
	spec = RuleSpec{Family: FamilyINET, Table: "filter", Chain: "input", Proto: "udp", Action: ActionDrop}
	if err := spec.Normalize(); err != nil {
		t.Fatal(err)
	}
	if stmt = nftRuleStatement(spec); !strings.Contains(stmt, "meta l4proto udp") {
		t.Fatalf("协议匹配应为 meta l4proto: %q", stmt)
	}
	// icmpv6 在 nft 中叫 ipv6-icmp
	spec = RuleSpec{Family: FamilyIP6, Table: "filter", Chain: "input", Proto: "icmpv6", Action: ActionAccept}
	if err := spec.Normalize(); err != nil {
		t.Fatal(err)
	}
	if stmt = nftRuleStatement(spec); !strings.Contains(stmt, "meta l4proto ipv6-icmp") {
		t.Fatalf("icmpv6 应写 ipv6-icmp: %q", stmt)
	}
}

// 解析 tcp dport 时应补出协议，否则编辑读回的规则会因缺少协议而校验失败。
func TestNFTSnapshotProtoFromPayload(t *testing.T) {
	ex := NewFakeExec().Bin("nft", "/usr/sbin/nft").
		On("nft --version", "nftables v1.0.9\n").
		On("nft list tables", "table inet filter\n").
		On("nft -j list ruleset", `{"nftables":[
			{"table":{"family":"inet","name":"filter","handle":1}},
			{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0}},
			{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"22"}},{"accept":null}]}}]}`)
	b := newTestNFT(ex, NewFakeFS())
	snap, err := b.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Rules) != 1 {
		t.Fatalf("应解析出一条规则: %+v", snap.Rules)
	}
	if got := snap.Rules[0].Spec.Proto; got != "tcp" {
		t.Fatalf("协议应从 payload 补出，实际 %q", got)
	}
	if got := snap.Rules[0].Spec.DstPort; got != "22" {
		t.Fatalf("端口解析不对: %q", got)
	}
}
