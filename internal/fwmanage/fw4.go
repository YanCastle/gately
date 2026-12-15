package fwmanage

// fw4 后端把 UCI 配置当成持久层：运行时 inet fw4 只读，所有写入都落到 /etc/config/firewall。
// OpenWrt firewall4 的 fw4 脚本把 check 实现为“渲染 UCI 后交给 nft -c”，把 reload 实现为
// “渲染并重建整张 inet fw4 表”，所以直接改运行时规则会被下一次 reload 覆盖。
// 修改后先调用 fw4 check 校验渲染结果，失败就回滚文件，成功才 fw4 reload 重建运行时表。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type fw4Backend struct{ deps Deps }

func init() {
	registerBackend(factory{kind: BackendFW4, probe: probeFW4, new: func(d Deps) Backend { return &fw4Backend{deps: d} }})
}

// probeFW4 以配置文件和 fw4 命令共同判断是否是 OpenWrt fw4 环境。
func probeFW4(ctx Context, d Deps) ProbeResult {
	if d.Exec == nil || d.FS == nil {
		return ProbeResult{Backend: BackendFW4, Reason: "missing"}
	}
	if _, err := d.FS.ReadFile(fw4ConfigPath); err != nil {
		return ProbeResult{Backend: BackendFW4, Available: false, Reason: "missing"}
	}
	if _, err := d.FS.Stat(fw4ConfigPath); err != nil {
		return ProbeResult{Backend: BackendFW4, Available: false, Reason: "missing"}
	}
	fw4Cmd, nftCmd := d.Exec.LookPath("fw4"), d.Exec.LookPath("nft")
	initFile := false
	if _, err := d.FS.Stat(fw4InitPath); err == nil {
		initFile = true
	}
	if fw4Cmd == "" && !(nftCmd != "" && initFile) {
		return ProbeResult{Backend: BackendFW4, Available: false, Reason: "missing"}
	}
	version := ""
	if fw4Cmd != "" {
		if out, err := d.Exec.Run(ctx, "", "fw4", "-v"); err == nil {
			version = firstNonEmptyLine(out)
		}
	}
	result := ProbeResult{Backend: BackendFW4, Version: version, Available: true, Writable: fw4Cmd != ""}
	if !result.Writable {
		result.Reason = "permission"
	}
	return result
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if v := strings.TrimSpace(line); v != "" {
			return v
		}
	}
	return ""
}

func (b *fw4Backend) Kind() string { return BackendFW4 }

func (b *fw4Backend) Version(ctx Context) string {
	if b.deps.Exec == nil || b.deps.Exec.LookPath("fw4") == "" {
		return ""
	}
	out, err := b.deps.Exec.Run(ctx, "", "fw4", "-v")
	if err != nil {
		return ""
	}
	return firstNonEmptyLine(out)
}

type nftTableDoc struct {
	Nftables []struct {
		Table *struct {
			Chains []json.RawMessage `json:"chain"`
			Rules  []json.RawMessage `json:"rule"`
			Sets   []json.RawMessage `json:"set"`
		} `json:"table"`
		Chain *nftChainRaw `json:"chain"`
		Rule  *nftRuleRaw  `json:"rule"`
		Set   *struct {
			Name  string            `json:"name"`
			Type  string            `json:"type"`
			Flags []string          `json:"flags"`
			Elem  []json.RawMessage `json:"elem"`
		} `json:"set"`
	} `json:"nftables"`
}

type nftChainRaw struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Hook    string `json:"hook"`
	Prio    int    `json:"prio"`
	Policy  string `json:"policy"`
	Comment string `json:"comment"`
}

type nftRuleRaw struct {
	Family  string            `json:"family"`
	Table   string            `json:"table"`
	Chain   string            `json:"chain"`
	Handle  string            `json:"handle"`
	Comment string            `json:"comment"`
	Expr    []json.RawMessage `json:"expr"`
}

type nftSetElem struct {
	Timeout int `json:"timeout"`
	Expires int `json:"expires"`
}

func nowTime(d Deps) time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Snapshot 合并运行时 nft 状态与 UCI 配置：运行时只读展示，配置段可以编辑。
func (b *fw4Backend) Snapshot(ctx Context) (*Snapshot, error) {
	snap := &Snapshot{Backend: BackendFW4, Version: b.Version(ctx), ReadAt: nowTime(b.deps)}
	if b.deps.Exec == nil || b.deps.Exec.LookPath("nft") == "" {
		snap.Warnings = append(snap.Warnings, "未找到 nft 命令，跳过运行时状态读取")
	} else if out, err := b.deps.Exec.Run(ctx, "", "nft", "-j", "list", "table", "inet", "fw4"); err != nil {
		snap.Warnings = append(snap.Warnings, "读取 inet fw4 运行时表失败: "+err.Error())
	} else {
		var doc nftTableDoc
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			snap.Warnings = append(snap.Warnings, "解析 nft 输出失败: "+err.Error())
		} else {
			b.mergeRuntime(snap, doc)
		}
	}
	data, err := b.deps.FS.ReadFile(fw4ConfigPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			snap.Warnings = append(snap.Warnings, "读取 /etc/config/firewall 失败: "+err.Error())
		}
		return snap, nil
	}
	b.mergeConfig(snap, parseUCI(data))
	return snap, nil
}

func (b *fw4Backend) mergeRuntime(snap *Snapshot, doc nftTableDoc) {
	chainPos := map[string]int{}
	for _, item := range doc.Nftables {
		if item.Chain != nil {
			c := item.Chain
			snap.Chains = append(snap.Chains, Chain{Family: FamilyINET, Table: "fw4", Name: c.Name, Type: c.Type, Hook: c.Hook, Prio: c.Prio, Policy: c.Policy, Builtin: true, Comment: CleanText(strings.TrimPrefix(c.Comment, "!fw4: "))})
		}
	}
	for _, item := range doc.Nftables {
		if item.Rule == nil {
			continue
		}
		r := item.Rule
		chain := r.Chain
		if chain == "" {
			chain = "input"
		}
		chainPos[chain]++
		spec := nftRuleSpec(parseNFTExprs(r.Expr))
		spec.Family, spec.Table, spec.Chain = FamilyINET, "fw4", chain
		name := strings.TrimPrefix(r.Comment, "!fw4: ")
		if name != r.Comment && spec.Comment == "" {
			spec.Comment = name
		}
		snap.Rules = append(snap.Rules, Rule{
			ID: RuleID(FamilyINET, "fw4", chain, r.Handle), Backend: BackendFW4, Family: FamilyINET, Table: "fw4", Chain: chain, Handle: r.Handle, Pos: chainPos[chain],
			Spec: spec, Raw: nftRuleText(r.Expr), Managed: strings.HasPrefix(r.Comment, "!fw4: "), Editable: false, EditableReason: fw4RuntimeReason, Signature: spec.Signature(),
		})
	}
	for i := range snap.Chains {
		snap.Chains[i].Rules = chainPos[snap.Chains[i].Name]
	}
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		s := item.Set
		var members []SetMember
		for _, raw := range s.Elem {
			var elem struct {
				Timeout int `json:"timeout"`
				Expires int `json:"expires"`
			}
			if json.Unmarshal(raw, &elem) == nil {
				members = append(members, SetMember{Value: strings.TrimSpace(string(raw)), Timeout: elem.Timeout, Expires: elem.Expires})
			}
		}
		snap.Sets = append(snap.Sets, Set{ID: SetID(FamilyINET, "fw4", s.Name), Backend: BackendFW4, Family: FamilyINET, Table: "fw4", Name: s.Name, Type: s.Type, Flags: s.Flags, Count: len(members), Members: members, Editable: false, EditableReason: fw4RuntimeSetReason})
	}
	snap.Tables = append(snap.Tables, Table{Family: FamilyINET, Name: "fw4", Comment: "OpenWrt fw4 运行时表", Chains: len(snap.Chains), Sets: len(snap.Sets), Rules: len(snap.Rules)})
}

type nftExpr struct {
	Match *struct {
		Op    string          `json:"op"`
		Left  json.RawMessage `json:"left"`
		Right json.RawMessage `json:"right"`
	} `json:"match"`
}

type nftExprPayload struct {
	Payload struct {
		Protocol string `json:"protocol"`
		Field    string `json:"field"`
	} `json:"payload"`
}

func parseNFTExprs(expr []json.RawMessage) []nftExpr {
	out := make([]nftExpr, 0, len(expr))
	for _, raw := range expr {
		var e nftExpr
		if json.Unmarshal(raw, &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func nftExprValue(v json.RawMessage) string {
	var x any
	if json.Unmarshal(v, &x) != nil {
		return ""
	}
	switch val := x.(type) {
	case string:
		return val
	case float64:
		return strconv.Itoa(int(val))
	case []any:
		parts := make([]string, 0, len(val))
		for _, item := range val {
			parts = append(parts, fmt.Sprint(item))
		}
		return strings.Join(parts, ",")
	case map[string]any:
		for _, key := range []string{"addr", "value", "val", "address", "set"} {
			if s, ok := val[key]; ok {
				return fmt.Sprint(s)
			}
		}
	}
	return strings.TrimSpace(string(v))
}

// nftRuleText 把表达式序列化为紧凑文本，只用于只读展示。
func nftRuleText(expr []json.RawMessage) string {
	parts := make([]string, 0, len(expr))
	for _, raw := range expr {
		var v any
		if json.Unmarshal(raw, &v) == nil {
			b, _ := json.Marshal(v)
			parts = append(parts, string(b))
		}
	}
	return strings.Join(parts, " ")
}

// nftRuleSpec 把常见表达式映射到统一模型；fw4 运行时规则只读，映射不完整不影响写入。
func nftRuleSpec(exprs []nftExpr) RuleSpec {
	var spec RuleSpec
	for _, e := range exprs {
		if e.Match == nil || e.Match.Left == nil {
			continue
		}
		var p nftExprPayload
		_ = json.Unmarshal(e.Match.Left, &p)
		key := p.Payload.Protocol + "." + p.Payload.Field
		value := nftExprValue(e.Match.Right)
		switch key {
		case "ip.saddr", "ip6.saddr":
			spec.Src = value
		case "ip.daddr", "ip6.daddr":
			spec.Dst = value
		case "tcp.sport", "udp.sport":
			spec.SrcPort, spec.Proto = value, p.Payload.Protocol
		case "tcp.dport", "udp.dport":
			spec.DstPort, spec.Proto = value, p.Payload.Protocol
		}
	}
	if spec.Action == "" {
		spec.Action = ActionOther
	}
	return spec
}

// uciRule 把 config rule/redirect/nat 映射为统一规则模型。
func uciRule(s *uciSection) Rule {
	enabled := s.option("enabled")
	disabled := enabled != "" && enabled != "1" && !strings.EqualFold(enabled, "true")
	src, dest := s.option("src"), s.option("dest")
	action := fw4Action(s)
	spec := RuleSpec{
		Family: FamilyINET, Table: "fw4", Chain: fw4Chain(s.typeName, action, src, dest), Action: action,
		Proto: strings.ToLower(s.option("proto")), Src: s.option("src_ip"), Dst: s.option("dest_ip"),
		SrcPort: s.option("src_port"), DstPort: s.option("dest_port"), Comment: s.option("name"),
		InIface: s.option("in_dev"), OutIface: s.option("out_dev"),
	}
	if spec.Proto == "all" {
		spec.Proto = ""
	}
	if action == ActionDNAT || action == ActionSNAT || action == ActionRedirect {
		spec.ToAddr, spec.ToPort = s.option("dest_ip"), s.option("dest_port")
		if action == ActionDNAT || action == ActionSNAT {
			spec.Dst, spec.DstPort = "", ""
		}
	}
	var extras []string
	if src != "" {
		extras = append(extras, "src="+src)
	}
	if dest != "" {
		extras = append(extras, "dest="+dest)
	}
	for _, key := range []string{"ipset", "dest_ipset", "src_mac", "dest_mac", "ctstate", "helper", "set_mark", "set_dscp", "weekdays", "start_date", "stop_date", "start_time", "stop_time", "limit", "log"} {
		if v := s.option(key); v != "" {
			extras = append(extras, key+"="+v)
		}
	}
	if disabled {
		extras = append(extras, "enabled=0")
	}
	spec.Extra = strings.Join(extras, ";")
	reason := "可编辑：修改会写回 /etc/config/firewall 的对应段"
	if disabled {
		reason = fw4ConfigDisabled + "；" + reason
	}
	var raw []string
	for _, line := range s.lines {
		if strings.TrimSpace(line) != "" {
			raw = append(raw, line)
		}
	}
	if disabled {
		raw = append(raw, "# "+fw4ConfigDisabled)
	}
	return Rule{
		ID: "fw4:cfg:" + s.name, Backend: BackendFW4, Family: FamilyINET, Table: "fw4", Chain: spec.Chain,
		Handle: s.name, Spec: spec, Raw: strings.Join(raw, "\n"), Editable: true, EditableReason: reason,
		Managed: strings.HasPrefix(spec.Comment, "gately"), Signature: spec.Signature(),
	}
}

func fw4Action(s *uciSection) string {
	if s.typeName == "redirect" || s.typeName == "nat" {
		switch strings.ToUpper(s.option("target")) {
		case "SNAT":
			return ActionSNAT
		case "REDIRECT":
			return ActionRedirect
		default:
			return ActionDNAT
		}
	}
	switch strings.ToUpper(s.option("target")) {
	case "REJECT":
		return ActionReject
	case "DROP":
		return ActionDrop
	case "RETURN":
		return ActionReturn
	default:
		return ActionAccept
	}
}

// fw4Chain 按 fw4 的链布局推导展示链：同时有内外网段时是 forward，只有外部网段入站是 input。
func fw4Chain(kind, action, src, dest string) string {
	_ = kind
	if action == ActionDNAT || action == ActionSNAT || action == ActionRedirect {
		return "forward"
	}
	if src == "" || strings.EqualFold(src, "wan") {
		return "input"
	}
	if dest != "" {
		return "forward"
	}
	return "input"
}

// uciSet 把 config ipset 映射为集合；match 定义元素类型，entry 是元素列表。
func uciSet(s *uciSection) Set {
	typeName := strings.TrimSpace(s.option("match"))
	if typeName == "" {
		typeName = "ipv4_addr,ipv6_addr"
	}
	timeout, _ := strconv.Atoi(s.option("timeout"))
	var members []SetMember
	for _, v := range s.list("entry") {
		members = append(members, SetMember{Value: v})
	}
	return Set{
		ID: "fw4:cfg:" + s.name, Backend: BackendFW4, Family: FamilyINET, Table: "fw4",
		Name: s.option("name"), Type: typeName, Flags: []string{"interval"}, Timeout: timeout,
		Comment: s.option("comment"), Count: len(members), Members: members,
		Editable: true, EditableReason: "可编辑：修改会写回 /etc/config/firewall 的 ipset 配置",
	}
}

func (b *fw4Backend) mergeConfig(snap *Snapshot, file *uciFile) {
	chainCount := map[string]int{}
	for _, s := range file.secs {
		switch s.typeName {
		case "rule", "redirect", "nat":
			r := uciRule(s)
			chainCount[r.Chain]++
			r.Pos = chainCount[r.Chain]
			snap.Rules = append(snap.Rules, r)
		case "ipset":
			snap.Sets = append(snap.Sets, uciSet(s))
		}
	}
	for _, r := range snap.Rules {
		if r.Spec.Family != FamilyINET || r.Spec.Table != "fw4" {
			continue
		}
		found := false
		for i := range snap.Chains {
			if snap.Chains[i].Name == r.Chain {
				found = true
				break
			}
		}
		if !found {
			snap.Chains = append(snap.Chains, Chain{Family: FamilyINET, Table: "fw4", Name: r.Chain, Type: "filter", Builtin: true})
		}
	}
	if len(snap.Tables) == 0 {
		snap.Tables = append(snap.Tables, Table{Family: FamilyINET, Name: "fw4", Comment: "OpenWrt fw4 配置（运行时表未读取）"})
	}
	snap.Tables[0].Rules, snap.Tables[0].Sets, snap.Tables[0].Chains = len(snap.Rules), len(snap.Sets), len(snap.Chains)
}

// fw4ConfigID 从读取时返回的 ID 中取 UCI 段名；其他 ID 格式返回空串。
func fw4ConfigID(id string) string {
	if name, ok := strings.CutPrefix(id, "fw4:cfg:"); ok && name != "" {
		return name
	}
	return ""
}

func (b *fw4Backend) readConfig() (*uciFile, []byte, error) {
	if err := demoGuard(); err != nil {
		return nil, nil, err
	}
	if b.deps.Exec.LookPath("fw4") == "" {
		if _, err := b.deps.FS.Stat(fw4ConfigPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil, fmt.Errorf("%w: 没有 /etc/config/firewall，不是 OpenWrt fw4 环境", ErrUnsupported)
			}
			return nil, nil, fmt.Errorf("%w: 读取防火墙配置失败: %v", ErrReadOnly, err)
		}
	}
	data, err := b.deps.FS.ReadFile(fw4ConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: 没有 /etc/config/firewall，不是 OpenWrt fw4 环境", ErrUnsupported)
		}
		return nil, nil, fmt.Errorf("%w: 读取防火墙配置失败: %v", ErrReadOnly, err)
	}
	return parseUCI(data), data, nil
}

// applyConfig 写入新配置并校验；fw4 check 失败时恢复原文件，避免留下无法启动的规则集。
func (b *fw4Backend) applyConfig(ctx Context, file *uciFile, original []byte) error {
	next := []byte(file.String())
	if string(next) == string(original) {
		return nil
	}
	if err := b.deps.FS.WriteFile(fw4ConfigPath, next); err != nil {
		return fmt.Errorf("%w: 写入 /etc/config/firewall 失败: %v", ErrReadOnly, err)
	}
	if b.deps.Exec.LookPath("fw4") == "" {
		return nil
	}
	if _, err := b.deps.Exec.Run(ctx, "", "fw4", "check"); err != nil {
		_ = b.deps.FS.WriteFile(fw4ConfigPath, original)
		return fmt.Errorf("fw4 check 失败，已回滚配置: %w", err)
	}
	if _, err := b.deps.Exec.Run(ctx, "", "fw4", "reload"); err != nil {
		return fmt.Errorf("fw4 reload 失败（配置已写入，可手工执行 fw4 reload）: %w", err)
	}
	return nil
}

// resolveRule 优先按 ID 定位自己的配置段，其次按段名（Handle），最后按签名。
func resolveRule(file *uciFile, ref RuleRef) (*uciSection, error) {
	if name := fw4ConfigID(ref.ID); name != "" {
		if s, ok := file.sectionByID(name); ok && isFW4RuleSection(s.typeName) {
			return s, nil
		}
	}
	// 运行时规则 ID 以 inet:fw4: 开头；不能因为 Handle 被解析出来就误改配置段。
	if strings.HasPrefix(ref.ID, FamilyINET+":fw4:") {
		return nil, fmt.Errorf("%w: %s", ErrReadOnly, fw4RuntimeReason)
	}
	if ref.Handle != "" {
		if s, ok := file.sectionByID(ref.Handle); ok && isFW4RuleSection(s.typeName) {
			return s, nil
		}
	}
	if ref.Signature != "" {
		for _, s := range file.ruleSections() {
			if uciRule(s).Signature == ref.Signature {
				return s, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: 未找到 fw4 配置规则", ErrNotFound)
}

func isFW4RuleSection(kind string) bool { return kind == "rule" || kind == "redirect" || kind == "nat" }

// resolveSet 与规则相同：ID 优先，Name 兜底。
func resolveSet(file *uciFile, ref SetRef) (*uciSection, error) {
	if name := fw4ConfigID(ref.ID); name != "" {
		if s, ok := file.sectionByID(name); ok && s.typeName == "ipset" {
			return s, nil
		}
	}
	// 运行时集合与配置集合可能同名：ID 是运行时格式时直接拒绝写入，避免误改 UCI 段。
	if strings.HasPrefix(ref.ID, FamilyINET+":fw4:") {
		return nil, fmt.Errorf("%w: %s", ErrReadOnly, fw4RuntimeSetReason)
	}
	if ref.Name != "" {
		for _, s := range file.secs {
			if s.typeName == "ipset" && s.option("name") == ref.Name {
				return s, nil
			}
		}
		if s, ok := file.sectionByID(ref.Name); ok && s.typeName == "ipset" {
			return s, nil
		}
	}
	return nil, fmt.Errorf("%w: 未找到 fw4 ipset 配置", ErrNotFound)
}

// fw4WriteRule 根据动作选择 UCI 段类型和 target，只写 fw4 能表达的常见字段。
func fw4WriteRule(s *uciSection, spec RuleSpec) {
	for _, key := range []string{"src", "dest", "src_ip", "dest_ip", "src_port", "dest_port", "proto", "target", "name", "enabled", "ipset", "dest_ipset", "in_dev", "out_dev", "ctstate", "log", "comment"} {
		s.clearOption(key)
	}
	if spec.Comment != "" {
		s.setOption("name", spec.Comment)
	}
	s.setOption("enabled", "1")
	if spec.Proto != "" {
		s.setOption("proto", spec.Proto)
	}
	switch spec.Action {
	case ActionDNAT, ActionSNAT, ActionRedirect:
		target := "DNAT"
		if spec.Action == ActionSNAT {
			target = "SNAT"
		} else if spec.Action == ActionRedirect {
			target = "REDIRECT"
		}
		s.setOption("target", target)
		if spec.ToAddr != "" {
			s.setOption("dest_ip", spec.ToAddr)
		}
		if spec.ToPort != "" {
			s.setOption("dest_port", spec.ToPort)
		}
	default:
		target := "ACCEPT"
		switch spec.Action {
		case ActionDrop:
			target = "DROP"
		case ActionReject:
			target = "REJECT"
		case ActionReturn:
			target = "RETURN"
		}
		s.setOption("target", target)
		if spec.Src != "" {
			s.setOption("src_ip", spec.Src)
		}
		if spec.Dst != "" {
			s.setOption("dest_ip", spec.Dst)
		}
	}
	if spec.SrcPort != "" {
		s.setOption("src_port", spec.SrcPort)
	}
	if spec.DstPort != "" && (spec.Action != ActionDNAT && spec.Action != ActionSNAT && spec.Action != ActionRedirect || spec.ToPort == "") {
		s.setOption("dest_port", spec.DstPort)
	}
	if spec.DstSet != "" {
		s.setOption("dest_ipset", spec.DstSet)
	}
	if spec.SrcSet != "" {
		s.setOption("ipset", spec.SrcSet)
	}
	if spec.InIface != "" {
		s.setOption("in_dev", spec.InIface)
	}
	if spec.OutIface != "" {
		s.setOption("out_dev", spec.OutIface)
	}
	if len(spec.CtState) > 0 {
		s.setOption("ctstate", strings.Join(spec.CtState, " "))
	}
	if spec.LogPrefix != "" {
		s.setOption("log", spec.LogPrefix)
	}
	writeFW4Extra(s, spec.Extra)
}

// writeFW4Extra 把 Extra 中以分号分隔的 key=value 写回对应 UCI 选项，供读取后原样编辑。
func writeFW4Extra(s *uciSection, extra string) {
	for _, part := range SplitList(extra) {
		k, v, ok := strings.Cut(part, "=")
		if !ok || v == "" || v == "0" {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "enabled" || k == "src" || k == "dest" || k == "src_mac" || k == "dest_mac" {
			s.setOption(k, v)
		}
	}
}

func (b *fw4Backend) AddRule(ctx Context, spec RuleSpec) (*Rule, error) {
	file, original, err := b.readConfig()
	if err != nil {
		return nil, err
	}
	typeName := "rule"
	if spec.Action == ActionDNAT || spec.Action == ActionSNAT || spec.Action == ActionRedirect {
		typeName = "redirect"
	}
	s := file.appendSection(typeName, file.nextName("gately_rule_"))
	fw4WriteRule(s, spec)
	if err := b.applyConfig(ctx, file, original); err != nil {
		return nil, err
	}
	r := uciRule(s)
	return &r, nil
}

func (b *fw4Backend) UpdateRule(ctx Context, ref RuleRef, spec RuleSpec) (*Rule, error) {
	file, original, err := b.readConfig()
	if err != nil {
		return nil, err
	}
	s, err := resolveRule(file, ref)
	if err != nil {
		return nil, err
	}
	typeName := "rule"
	if spec.Action == ActionDNAT || spec.Action == ActionSNAT || spec.Action == ActionRedirect {
		typeName = "redirect"
	}
	s.typeName = typeName
	s.lines[0] = "config " + typeName + " '" + s.name + "'"
	fw4WriteRule(s, spec)
	if err := b.applyConfig(ctx, file, original); err != nil {
		return nil, err
	}
	r := uciRule(s)
	return &r, nil
}

func (b *fw4Backend) DeleteRule(ctx Context, ref RuleRef) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveRule(file, ref)
	if err != nil {
		return err
	}
	file.removeSection(s)
	return b.applyConfig(ctx, file, original)
}

// MoveRule 通过重排 UCI 段顺序调整 fw4 规则优先级。
func (b *fw4Backend) MoveRule(ctx Context, ref RuleRef, pos int) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveRule(file, ref)
	if err != nil {
		return err
	}
	var target *uciSection
	rules := file.ruleSections()
	if pos <= len(rules) {
		target = rules[pos-1]
	}
	file.moveSection(s, target)
	return b.applyConfig(ctx, file, original)
}

// writeFW4Set 把统一集合模型写成 config ipset 段。type 与 timeout 映射到 match/timeout，成员写成多条 list entry。
func writeFW4Set(s *uciSection, spec SetSpec) {
	for _, key := range []string{"name", "match", "timeout", "comment", "enabled"} {
		s.clearOption(key)
	}
	s.setOption("name", spec.Name)
	if spec.Type != "" {
		s.setOption("match", spec.Type)
	}
	if spec.Timeout > 0 {
		s.setOption("timeout", strconv.Itoa(spec.Timeout))
	}
	if spec.Comment != "" {
		s.setOption("comment", spec.Comment)
	}
	s.setOption("enabled", "1")
	s.setList("entry", spec.Members)
}

func (b *fw4Backend) CreateSet(ctx Context, spec SetSpec) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s := file.appendSection("ipset", file.nextName("gately_set_"))
	writeFW4Set(s, spec)
	return b.applyConfig(ctx, file, original)
}

func (b *fw4Backend) UpdateSet(ctx Context, ref SetRef, spec SetSpec) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveSet(file, ref)
	if err != nil {
		return err
	}
	writeFW4Set(s, spec)
	return b.applyConfig(ctx, file, original)
}

func (b *fw4Backend) DeleteSet(ctx Context, ref SetRef) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveSet(file, ref)
	if err != nil {
		return err
	}
	file.removeSection(s)
	return b.applyConfig(ctx, file, original)
}

func (b *fw4Backend) updateSetMembers(ctx Context, ref SetRef, values []string) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveSet(file, ref)
	if err != nil {
		return err
	}
	s.setList("entry", values)
	return b.applyConfig(ctx, file, original)
}

func memberValues(members []SetMember) []string {
	values := make([]string, 0, len(members))
	for _, m := range members {
		if v := strings.TrimSpace(m.Value); v != "" {
			values = append(values, v)
		}
	}
	return values
}

func (b *fw4Backend) AddSetMembers(ctx Context, ref SetRef, members []SetMember) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveSet(file, ref)
	if err != nil {
		return err
	}
	values := append(s.list("entry"), memberValues(members)...)
	s.setList("entry", values)
	return b.applyConfig(ctx, file, original)
}

func (b *fw4Backend) DelSetMembers(ctx Context, ref SetRef, members []string) error {
	file, original, err := b.readConfig()
	if err != nil {
		return err
	}
	s, err := resolveSet(file, ref)
	if err != nil {
		return err
	}
	drop := map[string]bool{}
	for _, v := range members {
		drop[strings.TrimSpace(v)] = true
	}
	var values []string
	for _, v := range s.list("entry") {
		if !drop[strings.TrimSpace(v)] {
			values = append(values, v)
		}
	}
	s.setList("entry", values)
	return b.applyConfig(ctx, file, original)
}

func (b *fw4Backend) FlushSet(ctx Context, ref SetRef) error {
	return b.updateSetMembers(ctx, ref, nil)
}

// Persist 说明配置已经持久化到 UCI；运行中的 UCI 修改用 uci commit 固化到 flash。
func (b *fw4Backend) Persist(ctx Context) (string, error) {
	if err := demoGuard(); err != nil {
		return "", err
	}
	msg := "配置已写入 /etc/config/firewall，开机自动生效"
	if b.deps.Exec.LookPath("uci") == "" {
		return msg + "；未找到 uci 命令，跳过 uci commit", nil
	}
	if _, err := b.deps.Exec.Run(ctx, "", "uci", "commit", "firewall"); err != nil {
		return "", fmt.Errorf("uci commit firewall 失败: %w", err)
	}
	if b.deps.Exec.LookPath("fw4") != "" {
		if _, err := b.deps.Exec.Run(ctx, "", "fw4", "reload"); err != nil {
			return "", fmt.Errorf("fw4 reload 失败: %w", err)
		}
	}
	return msg + "；已执行 uci commit firewall 与 fw4 reload", nil
}
