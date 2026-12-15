package fwmanage

// nftables 后端：通过 nft 命令读写规则集。写入统一走 nft -f -，从标准输入执行批量语句；
// 读取优先使用 -j JSON，老版本不支持时退回文本解析。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	managedPrefix = "gately:"

	// 保存规则的路径做成包变量，测试可以替换；不改变默认系统行为。
	nftConfPath = "/etc/nftables.conf"
	nftConfBak  = "/etc/nftables.conf.gately.bak"
)

func init() {
	registerBackend(factory{
		kind:  BackendNFT,
		probe: probeNFT,
		new: func(d Deps) Backend {
			return &nftBackend{deps: d}
		},
	})
}

type nftBackend struct {
	deps Deps
}

func (b *nftBackend) Kind() string { return BackendNFT }

func (b *nftBackend) Version(ctx Context) string {
	out, err := b.deps.Exec.Run(ctx, "", "nft", "--version")
	if err != nil {
		return ""
	}
	return trimOut(out)
}

// probeNFT 检测 nft 命令是否存在、版本以及是否有权限读取规则集。
func probeNFT(ctx context.Context, d Deps) ProbeResult {
	res := ProbeResult{Backend: BackendNFT}
	if d.Exec.LookPath("nft") == "" {
		res.Reason = "missing"
		return res
	}
	res.Available = true
	if out, err := d.Exec.Run(ctx, "", "nft", "--version"); err == nil {
		res.Version = trimOut(out)
	}
	// list tables 只需要读权限，却足以判断当前用户是否能访问内核规则集。
	if _, err := d.Exec.Run(ctx, "", "nft", "list", "tables"); err != nil {
		res.Writable = false
		if IsPermission(err) {
			res.Reason = "permission"
			res.Error = PermissionHint
		} else {
			res.Reason = "error"
			res.Error = trimError(err.Error(), 300)
		}
		return res
	}
	res.Writable = true
	return res
}

func trimError(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

// Snapshot 优先一次性读取整个规则集；-j 不可用时退回文本解析并给出提示。
func (b *nftBackend) Snapshot(ctx Context) (*Snapshot, error) {
	readAt := time.Now()
	if b.deps.Now != nil {
		readAt = b.deps.Now()
	}
	out, err := b.deps.Exec.Run(ctx, "", "nft", "-j", "list", "ruleset")
	if err == nil {
		snap, perr := parseNFTRulesetJSON([]byte(out), readAt)
		if perr == nil {
			if snap.Version == "" {
				snap.Version = b.Version(ctx)
			}
			snap.ReadAt = readAt
			return snap, nil
		}
		// JSON 格式变化时不丢弃数据，退回文本读取。
		out, err = b.deps.Exec.Run(ctx, "", "nft", "list", "ruleset")
		if err == nil {
			snap := parseNFTRulesetText(out, readAt)
			snap.Version = b.Version(ctx)
			snap.Warnings = append(snap.Warnings, "nft JSON 解析失败，已退回文本模式；部分字段只读: "+perr.Error())
			return snap, nil
		}
	}
	// -j 失败可能是老版本不支持，也可能只是权限错误，权限错误直接返回只读提示。
	if IsPermission(err) {
		return nil, fmt.Errorf("%w: %s", ErrReadOnly, PermissionHint)
	}
	text, terr := b.deps.Exec.Run(ctx, "", "nft", "list", "ruleset")
	if terr != nil {
		if IsPermission(terr) {
			return nil, fmt.Errorf("%w: %s", ErrReadOnly, PermissionHint)
		}
		return nil, terr
	}
	snap := parseNFTRulesetText(text, readAt)
	snap.Version = b.Version(ctx)
	snap.Warnings = append(snap.Warnings, "当前 nft 不支持 -j JSON 输出，已使用文本模式；未知规则只读")
	return snap, nil
}

func (b *nftBackend) runScript(ctx Context, script string) error {
	_, err := runScript(ctx, b.deps.Exec, "nft", []string{"-f", "-"}, script)
	return mapNFTErr(err)
}

// mapNFTErr 统一权限错误；其余错误保留命令原文，方便定位语句问题。
func mapNFTErr(err error) error {
	if err == nil {
		return nil
	}
	if IsPermission(err) {
		return fmt.Errorf("%w: %s", ErrReadOnly, PermissionHint)
	}
	return err
}

// nftQuote 转义 nft 字符串中的双引号与反斜杠。
func nftQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", " ")
	return "\"" + s + "\""
}

// nftAddrList 把逗号分隔的地址列表转换为 nft 语法：单个地址直接写，多个用 { ... }。
func nftAddrList(s string) string {
	parts := SplitList(s)
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// nftPortList 把端口列表转换为 nft 语法：范围 80-90 保留，多个端口使用 { 80, 443 }。
func nftPortList(s string) string {
	parts := PortList(s)
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// nftMatchStatements 按 RuleSpec 生成 nft 匹配语句，顺序固定便于签名比较与测试。
func nftMatchStatements(spec RuleSpec) []string {
	var out []string
	family := spec.Family
	if family == "" {
		family = FamilyINET
	}
	addrProto := "ip"
	if family == FamilyIP6 {
		addrProto = "ip6"
	}
	if spec.Src != "" {
		proto := addrProto
		if family == FamilyINET && strings.Contains(spec.Src, ":") {
			proto = "ip6"
		}
		out = append(out, proto+" saddr "+nftAddrList(spec.Src))
	}
	if spec.Dst != "" {
		proto := addrProto
		if family == FamilyINET && strings.Contains(spec.Dst, ":") {
			proto = "ip6"
		}
		out = append(out, proto+" daddr "+nftAddrList(spec.Dst))
	}
	if spec.SrcSet != "" {
		out = append(out, addrProto+" saddr @"+spec.SrcSet)
	}
	if spec.DstSet != "" {
		out = append(out, addrProto+" daddr @"+spec.DstSet)
	}
	// 有端口时协议由 "<proto> dport" 隐含；只限制协议而没有端口时才写 meta l4proto。
	// 裸协议名（如单独一个 tcp）不是合法的 nft 语句，nft 会拒绝整条规则。
	if spec.Proto != "" && spec.SrcPort == "" && spec.DstPort == "" {
		out = append(out, "meta l4proto "+nftL4Proto(spec.Proto))
	}
	if spec.SrcPort != "" {
		out = append(out, spec.Proto+" sport "+nftPortList(spec.SrcPort))
	}
	if spec.DstPort != "" {
		out = append(out, spec.Proto+" dport "+nftPortList(spec.DstPort))
	}
	if spec.InIface != "" {
		out = append(out, "iifname "+nftQuote(spec.InIface))
	}
	if spec.OutIface != "" {
		out = append(out, "oifname "+nftQuote(spec.OutIface))
	}
	if len(spec.CtState) > 0 {
		states := append([]string(nil), spec.CtState...)
		for i := range states {
			states[i] = nftQuote(states[i])
		}
		if len(states) == 1 {
			out = append(out, "ct state "+states[0])
		} else {
			out = append(out, "ct state { "+strings.Join(states, ", ")+" }")
		}
	}
	if spec.Extra != "" {
		out = append(out, spec.Extra)
	}
	return out
}

// nftL4Proto 把 RuleSpec 中的协议名转换为 nft 的 l4proto 名称。
func nftL4Proto(proto string) string {
	if proto == "icmpv6" {
		return "ipv6-icmp"
	}
	return proto
}

// nftActionStatement 生成动作语句，reject 使用默认 icmp 不可达响应。
func nftActionStatement(spec RuleSpec) string {
	switch spec.Action {
	case ActionDrop:
		return "drop"
	case ActionReject:
		return "reject"
	case ActionReturn:
		return "return"
	case ActionJump, ActionGoto:
		return spec.Action + " " + spec.Target
	case ActionLog:
		s := "log"
		if spec.LogPrefix != "" {
			s += " prefix " + nftQuote(spec.LogPrefix)
		}
		if spec.LogLevel != "" {
			s += " level " + spec.LogLevel
		}
		return s
	case ActionMasquerade:
		return "masquerade"
	case ActionSNAT, ActionDNAT:
		s := spec.Action + " to "
		if spec.ToAddr != "" {
			s += spec.ToAddr
		}
		if spec.ToPort != "" {
			if spec.ToAddr != "" {
				s += ":" + spec.ToPort
			} else {
				s += ":" + spec.ToPort
			}
		}
		return s
	case ActionRedirect:
		if spec.ToPort != "" {
			return "redirect to :" + spec.ToPort
		}
		return "redirect"
	case ActionMark:
		return "mark set " + nftQuote(spec.ToAddr)
	case ActionNotrack:
		return "notrack"
	default:
		return "accept"
	}
}

// nftRuleStatement 生成完整的 add rule 语句（不含位置）。
func nftRuleStatement(spec RuleSpec) string {
	family := spec.Family
	if family == "" {
		family = FamilyINET
	}
	parts := []string{"add rule", family, spec.Table, spec.Chain}
	parts = append(parts, nftMatchStatements(spec)...)
	parts = append(parts, "counter", nftActionStatement(spec))
	if spec.Comment != "" {
		parts = append(parts, "comment "+nftQuote(managedPrefix+spec.Comment))
	} else {
		parts = append(parts, "comment "+nftQuote(managedPrefix+"rule"))
	}
	return strings.Join(parts, " ")
}

// AddRule 写入规则并尝试拿回句柄；回显不可靠时按签名在链中查找。
func (b *nftBackend) AddRule(ctx Context, spec RuleSpec) (*Rule, error) {
	if err := spec.Normalize(); err != nil {
		return nil, err
	}
	family := spec.Family
	statement := nftRuleStatement(spec)
	if spec.InsertPos > 0 {
		// position 必须在匹配之前，单独拼一条语句便于阅读与测试。
		base := "add rule " + family + " " + spec.Table + " " + spec.Chain + " position " + strconv.Itoa(spec.InsertPos) + " "
		rest := strings.TrimPrefix(statement, "add rule "+family+" "+spec.Table+" "+spec.Chain+" ")
		statement = base + rest
	}
	// 优先用 -e -j 回显拿回句柄：一次调用既完成写入又得到新规则。
	echoOut, echoErr := b.deps.Exec.Run(ctx, statement+"\n", "nft", "-e", "-j", "-f", "-")
	if echoErr != nil {
		// 老版本 -e 不可用，退回普通 -f -。
		if perr := b.runScript(ctx, statement+"\n"); perr != nil {
			return nil, perr
		}
	}
	// 先用回显中的句柄，找不到再按签名在链中定位。
	if rule := findRuleByEcho(echoOut, spec); rule != nil {
		return rule, nil
	}
	return b.findRuleBySignature(ctx, spec, spec.Signature())
}

// findRuleByEcho 从 -e -j 回显中取回新规则；回显失败不影响写入结果。
func findRuleByEcho(out string, spec RuleSpec) *Rule {
	var doc nftDoc
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	for i := len(doc.Nftables) - 1; i >= 0; i-- {
		it := doc.Nftables[i]
		r := it.Rule
		// `nft -e` 回显把写入的语句包在 add / insert 里，句柄在包装内层。
		if r == nil && it.Add != nil {
			r = it.Add.Rule
		}
		if r == nil && it.Insert != nil {
			r = it.Insert.Rule
		}
		if r == nil || r.Family != spec.Family || r.Table != spec.Table || r.Chain != spec.Chain {
			continue
		}
		rule := buildNFTRule(*r, map[string]int{})
		return &rule
	}
	return nil
}

// parseRuleID 解析本后端生成的 ID：family:table:chain:handle。
func parseRuleID(id string, ref *RuleRef) {
	parts := strings.Split(id, ":")
	if len(parts) != 4 {
		return
	}
	if ref.Family == "" {
		ref.Family = parts[0]
	}
	if ref.Table == "" {
		ref.Table = parts[1]
	}
	if ref.Chain == "" {
		ref.Chain = parts[2]
	}
	if ref.Handle == "" {
		ref.Handle = parts[3]
	}
}

// parseSetID 解析本后端生成的 ID：family:table:name。
func parseSetID(id string, ref *SetRef) {
	parts := strings.Split(id, ":")
	if len(parts) != 3 {
		return
	}
	if ref.Family == "" {
		ref.Family = parts[0]
	}
	if ref.Table == "" {
		ref.Table = parts[1]
	}
	if ref.Name == "" {
		ref.Name = parts[2]
	}
}

// findRuleBySignature 在链中按签名定位规则；签名重复时拒绝操作避免误删。
func (b *nftBackend) findRuleBySignature(ctx Context, spec RuleSpec, signature string) (*Rule, error) {
	snap, err := b.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var found *Rule
	for _, r := range snap.Rules {
		if r.Family != spec.Family || r.Table != spec.Table || r.Chain != spec.Chain {
			continue
		}
		if r.Spec.Signature() != signature && r.Signature != signature {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: 规则签名不唯一，请刷新后重试", ErrNotFound)
		}
		copyRule := r
		found = &copyRule
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

// locateRule 先按句柄定位，句柄失效时按签名唯一匹配。
func (b *nftBackend) locateRule(ctx Context, ref RuleRef) (*Rule, error) {
	if ref.Handle == "" && ref.ID != "" {
		parseRuleID(ref.ID, &ref)
	}
	if ref.Handle == "" && ref.Signature == "" {
		return nil, fmt.Errorf("%w: 缺少规则定位信息", ErrNotFound)
	}
	snap, err := b.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if ref.Handle != "" {
		for _, r := range snap.Rules {
			if r.Handle != ref.Handle || r.Family != ref.Family || r.Table != ref.Table || r.Chain != ref.Chain {
				continue
			}
			copyRule := r
			return &copyRule, nil
		}
	}
	if ref.Signature == "" {
		return nil, ErrNotFound
	}
	var found *Rule
	for _, r := range snap.Rules {
		if r.Family != ref.Family || r.Table != ref.Table || r.Chain != ref.Chain {
			continue
		}
		if r.Signature != ref.Signature && r.Spec.Signature() != ref.Signature {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: 规则签名不唯一，请刷新后重试", ErrNotFound)
		}
		copyRule := r
		found = &copyRule
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

// UpdateRule 保留原位置：删除旧规则后按原位置重新插入新规则。
func (b *nftBackend) UpdateRule(ctx Context, ref RuleRef, spec RuleSpec) (*Rule, error) {
	old, err := b.locateRule(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := spec.Normalize(); err != nil {
		return nil, err
	}
	spec.InsertPos = old.Pos
	script := "delete rule " + old.Family + " " + old.Table + " " + old.Chain + " handle " + old.Handle + "\n" + nftRuleWithPos(spec) + "\n"
	if err := b.runScript(ctx, script); err != nil {
		return nil, err
	}
	return b.findRuleBySignature(ctx, spec, spec.Signature())
}

// DeleteRule 按句柄删除，句柄失效时按签名定位。
func (b *nftBackend) DeleteRule(ctx Context, ref RuleRef) error {
	rule, err := b.locateRule(ctx, ref)
	if err != nil {
		return err
	}
	line := "delete rule " + rule.Family + " " + rule.Table + " " + rule.Chain + " handle " + rule.Handle
	return b.runScript(ctx, line+"\n")
}

// MoveRule 通过删除并按目标位置重新插入实现移动。
func (b *nftBackend) MoveRule(ctx Context, ref RuleRef, pos int) error {
	rule, err := b.locateRule(ctx, ref)
	if err != nil {
		return err
	}
	if pos < 1 {
		return fmt.Errorf("%w: 位置必须从 1 开始", ErrInvalid)
	}
	spec := rule.Spec
	spec.InsertPos = pos
	script := "delete rule " + rule.Family + " " + rule.Table + " " + rule.Chain + " handle " + rule.Handle + "\n" + nftRuleWithPos(spec) + "\n"
	return b.runScript(ctx, script)
}

// nftRuleWithPos 生成带 position 的 add rule 语句。
func nftRuleWithPos(spec RuleSpec) string {
	family := spec.Family
	if family == "" {
		family = FamilyINET
	}
	prefix := "add rule " + family + " " + spec.Table + " " + spec.Chain + " "
	statement := nftRuleStatement(spec)
	rest := strings.TrimPrefix(statement, "add rule "+family+" "+spec.Table+" "+spec.Chain+" ")
	return prefix + "position " + strconv.Itoa(spec.InsertPos) + " " + rest
}

// resolveSetRef 在 ref 的字段不全时，用 ID 或快照补全 family/table。
func (b *nftBackend) resolveSetRef(ctx Context, ref SetRef) (SetRef, error) {
	if ref.Name == "" && ref.ID != "" {
		parseSetID(ref.ID, &ref)
	}
	if ref.Name == "" {
		return ref, fmt.Errorf("%w: 缺少集合名", ErrNotFound)
	}
	if ref.Family != "" && ref.Table != "" {
		return ref, nil
	}
	snap, err := b.Snapshot(ctx)
	if err != nil {
		return ref, err
	}
	for _, s := range snap.Sets {
		if s.Name != ref.Name {
			continue
		}
		if ref.Family != "" && s.Family != ref.Family {
			continue
		}
		if ref.Table != "" && s.Table != ref.Table {
			continue
		}
		ref.Family, ref.Table = s.Family, s.Table
		return ref, nil
	}
	return ref, ErrNotFound
}

// nftSetStatement 把集合属性写成 nft 语法。
func nftSetStatement(spec SetSpec, withMembers bool) string {
	var props []string
	if spec.Type != "" {
		props = append(props, "type "+spec.Type)
	}
	if len(spec.Flags) > 0 {
		props = append(props, "flags "+strings.Join(spec.Flags, ","))
	}
	if spec.Timeout > 0 {
		props = append(props, "timeout "+strconv.Itoa(spec.Timeout)+"s")
	}
	if spec.MaxElem > 0 {
		props = append(props, "size "+strconv.Itoa(spec.MaxElem))
	}
	if spec.Comment != "" {
		props = append(props, "comment "+nftQuote(spec.Comment))
	}
	if withMembers && len(spec.Members) > 0 {
		var elems []string
		for _, m := range spec.Members {
			elems = append(elems, " "+m+",")
		}
		props = append(props, "elements = {"+strings.Join(elems, "")+" }")
	}
	return "add set " + spec.Family + " " + spec.Table + " " + spec.Name + " { " + strings.Join(props, "; ") + "; }"
}

func (b *nftBackend) CreateSet(ctx Context, spec SetSpec) error {
	if err := normalizeSet(&spec, true); err != nil {
		return err
	}
	return b.runScript(ctx, nftSetStatement(spec, true)+"\n")
}

// UpdateSet 用 add set 覆盖可变属性；成员变更通过 element 语句增量处理。
func (b *nftBackend) UpdateSet(ctx Context, ref SetRef, spec SetSpec) error {
	resolved, err := b.resolveSetRef(ctx, ref)
	if err != nil {
		return err
	}
	if err := normalizeSet(&spec, false); err != nil {
		return err
	}
	spec.Family, spec.Table, spec.Name = resolved.Family, resolved.Table, resolved.Name
	script := nftSetStatement(spec, false) + "\n"
	if len(spec.Members) > 0 {
		script += nftElementStatement("add", resolved, spec.Members, 0) + "\n"
	}
	return b.runScript(ctx, script)
}

// nftElementStatement 生成 add/delete element 语句，timeout > 0 时附加过期时间。
func nftElementStatement(action string, ref SetRef, values []string, timeout int) string {
	var elems []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if timeout > 0 {
			v += " timeout " + strconv.Itoa(timeout) + "s"
		}
		elems = append(elems, " "+v+",")
	}
	return action + " element " + ref.Family + " " + ref.Table + " " + ref.Name + " { " + strings.Join(elems, "") + " }"
}

func (b *nftBackend) AddSetMembers(ctx Context, ref SetRef, members []SetMember) error {
	resolved, err := b.resolveSetRef(ctx, ref)
	if err != nil {
		return err
	}
	var lines []string
	for _, m := range members {
		if strings.TrimSpace(m.Value) == "" {
			continue
		}
		lines = append(lines, nftElementStatement("add", resolved, []string{m.Value}, m.Timeout))
	}
	if len(lines) == 0 {
		return fmt.Errorf("%w: 元素不能为空", ErrInvalid)
	}
	return b.runScript(ctx, strings.Join(lines, "\n")+"\n")
}

func (b *nftBackend) DelSetMembers(ctx Context, ref SetRef, members []string) error {
	resolved, err := b.resolveSetRef(ctx, ref)
	if err != nil {
		return err
	}
	return b.runScript(ctx, nftElementStatement("delete", resolved, members, 0)+"\n")
}

func (b *nftBackend) FlushSet(ctx Context, ref SetRef) error {
	resolved, err := b.resolveSetRef(ctx, ref)
	if err != nil {
		return err
	}
	return b.runScript(ctx, "flush set "+resolved.Family+" "+resolved.Table+" "+resolved.Name+"\n")
}

// DeleteSet 在集合仍被规则引用时会失败，把错误原样返回并补充提示。
func (b *nftBackend) DeleteSet(ctx Context, ref SetRef) error {
	resolved, err := b.resolveSetRef(ctx, ref)
	if err != nil {
		return err
	}
	err = b.runScript(ctx, "delete set "+resolved.Family+" "+resolved.Table+" "+resolved.Name+"\n")
	if err != nil && !errors.Is(err, ErrReadOnly) {
		return fmt.Errorf("%w: 集合仍被规则引用或不存在: %v", ErrInvalid, err)
	}
	return err
}

// Persist 把当前规则集写入系统配置文件，写入前保留备份，避免配置丢失。
func (b *nftBackend) Persist(ctx Context) (string, error) {
	out, err := b.deps.Exec.Run(ctx, "", "nft", "list", "ruleset")
	if err != nil {
		return "", mapNFTErr(err)
	}
	if _, err := b.deps.FS.Stat(nftConfPath); err != nil {
		return "", fmt.Errorf("没有找到 %s，当前系统可能没有 nftables 服务配置，请手工保存规则: %w", nftConfPath, err)
	}
	old, err := b.deps.FS.ReadFile(nftConfPath)
	if err != nil {
		return "", err
	}
	if err := b.deps.FS.WriteFile(nftConfBak, old); err != nil {
		return "", fmt.Errorf("备份 %s 失败: %w", nftConfPath, err)
	}
	content := "# Generated by Gately; backup at " + nftConfBak + "\n" + strings.TrimSpace(out) + "\n"
	if err := b.deps.FS.WriteFile(nftConfPath, []byte(content)); err != nil {
		return "", fmt.Errorf("写入 %s 失败: %w", nftConfPath, err)
	}
	return fmt.Sprintf("已备份 %s 到 %s，并把当前规则集写入 %s；请确认 nftables.service 已启用以开机生效", nftConfPath, nftConfBak, nftConfPath), nil
}
