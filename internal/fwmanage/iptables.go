package fwmanage

// iptables 后端同时读取 iptables 与 ip6tables；表与链按 (*filter 等) 分块解析，
// 因为 iptables-save 是各表独立的文本格式，而 -S 只有 filter 表；两种模式共用同一套解析。
import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	cmdIPTables  = "iptables"
	cmdIP6Tables = "ip6tables"
	cmdIPTSave   = "iptables-save"
	cmdIP6TSave  = "ip6tables-save"
)

var (
	// 持久化路径用变量便于测试替换，不把宿主路径写死在逻辑中。
	ips4RulesPath = "/etc/iptables/rules.v4"
	ips6RulesPath = "/etc/iptables/rules.v6"
	ipsSetsPath   = "/etc/iptables/ipsets"
	// 保存目录不存在时给出安装提示，而不是让 os.WriteFile 报难以理解的错误。
	iptablesPersistHint = "请先安装 iptables-persistent 或使用 netfilter-persistent 创建 /etc/iptables 目录"
)

func init() {
	registerBackend(factory{
		kind:  BackendIPT,
		probe: probeIPTables,
		new:   func(d Deps) Backend { return &iptablesBackend{deps: d} },
	})
}

type iptablesBackend struct{ deps Deps }

func (b *iptablesBackend) Kind() string { return BackendIPT }

func (b *iptablesBackend) Version(ctx context.Context) string {
	return iptablesVersion(ctx, b.deps.Exec)
}

// probeIPTables 把 iptables 当作后端入口：即使 ip6tables 缺失，IPv4 规则仍可管理。
func probeIPTables(ctx context.Context, d Deps) ProbeResult {
	if d.Exec == nil || d.Exec.LookPath(cmdIPTables) == "" {
		return ProbeResult{Backend: BackendIPT, Reason: "missing"}
	}
	res := ProbeResult{Backend: BackendIPT, Version: iptablesVersion(ctx, d.Exec), Available: true}
	_, err := d.Exec.Run(ctx, "", cmdIPTables, "-w", "-S", "INPUT")
	if err == nil {
		res.Writable = true
		return res
	}
	if IsPermission(err) {
		res.Reason = "permission"
		res.Error = PermissionHint
		return res
	}
	res.Reason = "error"
	res.Error = err.Error()
	return res
}

func iptablesVersion(ctx context.Context, ex Exec) string {
	out, err := ex.Run(ctx, "", cmdIPTables, "-V")
	if err != nil {
		return ""
	}
	return trimOut(out)
}

// Snapshot 合并 IPv4 与 IPv6 的 iptables 规则，并附加 ipset 集合。
func (b *iptablesBackend) Snapshot(ctx context.Context) (*Snapshot, error) {
	snap := &Snapshot{Backend: BackendIPT, Version: iptablesVersion(ctx, b.deps.Exec), ReadAt: b.now()}
	ex := b.deps.Exec
	families := []struct{ family, save, cmd string }{
		{family: FamilyIP, save: cmdIPTSave, cmd: cmdIPTables},
	}
	if ex.LookPath(cmdIP6Tables) != "" {
		families = append(families, struct{ family, save, cmd string }{family: FamilyIP6, save: cmdIP6TSave, cmd: cmdIP6Tables})
	}
	for _, f := range families {
		var out string
		var err error
		if ex.LookPath(f.save) != "" {
			out, err = ex.Run(ctx, "", f.save)
		} else {
			out, err = iptsListAll(ctx, ex, f.cmd)
		}
		if err != nil {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("读取 %s 规则失败: %v", f.family, err))
			continue
		}
		parseIPTablesSave(out, f.family, snap)
	}
	sets, err := ipsetSnapshot(ctx, b.deps)
	if err == nil {
		snap.Sets = sets
	} else {
		// ipset 缺失只影响集合展示，不应让规则快照整体失败。
		snap.Warnings = append(snap.Warnings, err.Error())
	}
	return snap, nil
}

func (b *iptablesBackend) now() time.Time {
	if b.deps.Now != nil {
		return b.deps.Now()
	}
	return time.Now()
}

// iptsListAll 在缺少 iptables-save 时退回 -S，只能看到 filter 表，仍可满足基本浏览。
func iptsListAll(ctx context.Context, ex Exec, cmd string) (string, error) {
	out, err := ex.Run(ctx, "", cmd, "-w", "-S")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "-P ") {
			p := strings.Fields(l)
			if len(p) >= 3 {
				fmt.Fprintf(&b, ":%s %s [0:0]\n", p[1], p[2])
			}
			continue
		}
		if strings.HasPrefix(l, "-N ") {
			p := strings.Fields(l)
			if len(p) >= 2 {
				fmt.Fprintf(&b, ":%s - [0:0]\n", p[1])
			}
			continue
		}
		b.WriteString(l + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String(), nil
}

// parseIPTablesSave 解析 *table 块、链声明与 -A 规则，忽略 -I 等非追加行和注释。
func parseIPTablesSave(text, family string, snap *Snapshot) {
	table := ""
	chainPos := map[string]int{}
	tableRules := map[string]int{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			table = strings.TrimPrefix(line, "*")
			chainPos = map[string]int{}
			found := false
			for _, t := range snap.Tables {
				if t.Family == family && t.Name == table {
					found = true
					break
				}
			}
			if !found {
				snap.Tables = append(snap.Tables, Table{Family: family, Name: table})
			}
			continue
		}
		if line == "COMMIT" {
			table = ""
			continue
		}
		if table == "" {
			continue
		}
		if strings.HasPrefix(line, ":") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			name := strings.TrimPrefix(fields[0], ":")
			policy := fields[1]
			if policy == "-" {
				policy = ""
			}
			builtin := policy != ""
			snap.Chains = append(snap.Chains, Chain{Family: family, Table: table, Name: name, Type: table, Policy: policy, Builtin: builtin})
			snap.Tables[len(snap.Tables)-1].Chains++
			continue
		}
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		chain := fields[1]
		key := table + "\u0000" + chain
		chainPos[key]++
		pos := chainPos[key]
		spec := parseIPTablesRule(fields[2:])
		spec.Family, spec.Table, spec.Chain = family, table, chain
		handle := strconv.Itoa(pos)
		rule := Rule{
			ID:        RuleID(family, table, chain, handle),
			Backend:   BackendIPT,
			Family:    family,
			Table:     table,
			Chain:     chain,
			Handle:    handle,
			Pos:       pos,
			Spec:      spec,
			Raw:       strings.TrimSpace(raw),
			Signature: spec.Signature(),
		}
		// 带 gately 前缀的注释视为由界面管理；其他规则只读展示，避免误改系统规则。
		rule.Managed = strings.HasPrefix(strings.ToLower(spec.Comment), "gately:")
		rule.Editable = true
		rule.EditableReason = "iptables 使用序号定位，链被其他程序改动后需要刷新"
		snap.Rules = append(snap.Rules, rule)
		tableRules[table]++
	}
	for i := range snap.Chains {
		c := &snap.Chains[i]
		c.Rules = chainPos[c.Table+"\u0000"+c.Name]
	}
	for i := range snap.Tables {
		t := &snap.Tables[i]
		t.Rules = tableRules[t.Name]
	}
}

// parseIPTablesRule 将 -A 之后的参数转成 RuleSpec。未知匹配直接进 Extra，Raw 保留完整原文。
func parseIPTablesRule(args []string) RuleSpec {
	var s RuleSpec
	var extra []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		peek := func() string {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		take := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a {
		case "-s", "--source":
			s.Src = take()
		case "-d", "--destination":
			s.Dst = take()
		case "-p", "--protocol":
			s.Proto = take()
		case "--dport", "--dports":
			s.DstPort = strings.ReplaceAll(take(), ":", "-")
		case "--sport", "--sports":
			s.SrcPort = strings.ReplaceAll(take(), ":", "-")
		case "-i", "--in-interface":
			s.InIface = take()
		case "-o", "--out-interface":
			s.OutIface = take()
		case "--state", "--ctstate":
			s.CtState = append(s.CtState, SplitList(take())...)
		case "--match-set":
			name := take()
			dir := take()
			switch dir {
			case "src":
				s.SrcSet = name
			case "dst":
				s.DstSet = name
			default:
				extra = append(extra, "--match-set "+name+" "+dir)
			}
		case "--comment":
			comment := take()
			if s.Comment != "" {
				s.Comment += " "
			}
			s.Comment += comment
		case "--log-prefix":
			s.LogPrefix = take()
		case "--log-level":
			s.LogLevel = take()
		case "-j", "--jump":
			target := take()
			switch strings.ToLower(target) {
			case "accept":
				s.Action = ActionAccept
			case "drop":
				s.Action = ActionDrop
			case "reject":
				s.Action = ActionReject
				if peek() == "--reject-with" {
					extra = append(extra, "--reject-with "+take())
				}
			case "return":
				s.Action = ActionReturn
			case "log":
				s.Action = ActionLog
			case "masquerade":
				s.Action = ActionMasquerade
			case "snat":
				s.Action = ActionSNAT
			case "dnat":
				s.Action = ActionDNAT
			case "redirect":
				s.Action = ActionRedirect
			case "mark", "notrack":
				s.Action = ActionOther
				extra = append(extra, "-j "+target)
			default:
				// 自定义链的名称直接跟在 -j 后，按 jump 记录目标。
				s.Action = ActionJump
				s.Target = target
			}
		case "--to-destination", "--to-source":
			s.ToAddr = take()
			if strings.HasPrefix(peek(), "--to-ports") {
				p := strings.TrimPrefix(take(), "--to-ports=")
				if p == "--to-ports" {
					p = take()
				}
				s.ToPort = p
			}
		case "--to-ports":
			p := strings.TrimPrefix(a, "--to-ports=")
			if p == a {
				p = take()
			}
			s.ToPort = strings.ReplaceAll(p, ":", "-")
		case "-m", "--match":
			mod := take()
			switch mod {
			case "comment":
				if peek() == "--comment" {
					comment := take()
					take()
					if s.Comment != "" {
						s.Comment += " "
					}
					s.Comment += comment
				}
			case "state", "conntrack":
				// -m 之后的 --state/--ctstate 已由顶层分支处理，这里只消费模块名。
			case "multiport", "set", "tcp", "udp", "sctp", "icmp", "icmpv6":
				// 这些模块的匹配参数由顶层分支处理，这里不重复记录。
			default:
				extra = append(extra, "-m "+mod)
			}
		default:
			extra = append(extra, a)
		}
	}
	s.CtState = NormalizeStates(s.CtState)
	if len(extra) > 0 {
		s.Extra = strings.Join(extra, " ")
	}
	return s
}

func knownIPTablesTable(name string) bool {
	switch name {
	case "filter", "nat", "mangle", "raw", "security":
		return true
	}
	return false
}

// AddRule 按位置插入或追加规则。
func (b *iptablesBackend) AddRule(ctx context.Context, spec RuleSpec) (*Rule, error) {
	if err := demoGuard(); err != nil {
		return nil, err
	}
	if err := iptsValidateRule(&spec); err != nil {
		return nil, err
	}
	args := []string{"-w", "-t", spec.Table}
	if spec.InsertPos > 0 {
		args = append(args, "-I", spec.Chain, strconv.Itoa(spec.InsertPos))
	} else {
		args = append(args, "-A", spec.Chain)
	}
	args = append(args, ruleArgs(spec)...)
	if _, err := b.deps.Exec.Run(ctx, "", iptsCmd(spec.Family), args...); err != nil {
		return nil, wrapIPTWriteErr(err)
	}
	return iptsBuiltRule(spec), nil
}

func iptsValidateRule(spec *RuleSpec) error {
	if err := spec.Normalize(); err != nil {
		return err
	}
	if spec.Family == FamilyINET {
		spec.Family = FamilyIP
	}
	if spec.Table == "" {
		spec.Table = "filter"
	}
	if !knownIPTablesTable(spec.Table) {
		return fmt.Errorf("%w: iptables 表 %q 不支持", ErrInvalid, spec.Table)
	}
	switch spec.Action {
	case ActionAccept, ActionDrop, ActionReject, ActionReturn, ActionJump, ActionLog,
		ActionMasquerade, ActionSNAT, ActionDNAT, ActionRedirect:
	default:
		// goto、mark、notrack 在 iptables 中没有统一写法，需要由 Extra 透传目标语句。
		if strings.TrimSpace(spec.Extra) == "" {
			return fmt.Errorf("%w: iptables 动作 %q 不支持", ErrInvalid, spec.Action)
		}
	}
	switch spec.Action {
	case ActionJump:
		if spec.Target == "" {
			return fmt.Errorf("%w: jump 动作需要目标链", ErrInvalid)
		}
	case ActionGoto:
		return fmt.Errorf("%w: iptables 不支持通用 goto 动作", ErrInvalid)
	}
	return nil
}

func iptsCmd(family string) string {
	if family == FamilyIP6 {
		return cmdIP6Tables
	}
	return cmdIPTables
}

func ruleArgs(spec RuleSpec) []string {
	var args []string
	if spec.Src != "" {
		args = append(args, "-s", spec.Src)
	}
	if spec.Dst != "" {
		args = append(args, "-d", spec.Dst)
	}
	if spec.Proto != "" {
		args = append(args, "-p", spec.Proto)
	}
	args = append(args, iptsPortArgs("--sport", "--sports", spec.SrcPort)...)
	args = append(args, iptsPortArgs("--dport", "--dports", spec.DstPort)...)
	if spec.InIface != "" {
		args = append(args, "-i", spec.InIface)
	}
	if spec.OutIface != "" {
		args = append(args, "-o", spec.OutIface)
	}
	if len(spec.CtState) > 0 {
		args = append(args, "-m", "conntrack", "--ctstate", strings.Join(spec.CtState, ","))
	}
	if spec.SrcSet != "" {
		args = append(args, "-m", "set", "--match-set", spec.SrcSet, "src")
	}
	if spec.DstSet != "" {
		args = append(args, "-m", "set", "--match-set", spec.DstSet, "dst")
	}
	if spec.Extra != "" {
		args = append(args, spec.Extra)
	}
	args = append(args, iptsTargetArgs(spec)...)
	if spec.Comment != "" {
		args = append(args, "-m", "comment", "--comment", spec.Comment)
	}
	return args
}

// iptsPortArgs 把端口列表转换为 multiport 或范围写法，避免误把列表传给单端口选项。
func iptsPortArgs(single, multi, ports string) []string {
	items := PortList(ports)
	if len(items) == 0 {
		return nil
	}
	if len(items) == 1 {
		return []string{single, items[0]}
	}
	parts := append([]string(nil), items...)
	for i, p := range parts {
		if IsPortRange(p) {
			parts[i] = strings.ReplaceAll(p, "-", ":")
		}
	}
	return []string{"-m", "multiport", multi, strings.Join(parts, ",")}
}

func iptsTargetArgs(spec RuleSpec) []string {
	var args []string
	switch spec.Action {
	case ActionAccept, ActionDrop, ActionReturn, ActionLog, ActionMasquerade:
		args = append(args, "-j", strings.ToUpper(spec.Action))
	case ActionGoto:
		// iptables 没有通用 goto；把目标链放在 Extra 中由调用方显式给出。
		args = append(args, spec.Extra)
	case ActionReject:
		args = append(args, "-j", "REJECT")
	case ActionJump:
		args = append(args, "-j", spec.Target)
	case ActionSNAT:
		args = append(args, "-j", "SNAT")
		if spec.ToAddr != "" {
			args = append(args, "--to-source", spec.ToAddr)
		}
	case ActionDNAT:
		args = append(args, "-j", "DNAT")
		if spec.ToAddr != "" {
			args = append(args, "--to-destination", spec.ToAddr)
		}
	case ActionRedirect:
		args = append(args, "-j", "REDIRECT")
	}
	if spec.ToPort != "" && (spec.Action == ActionDNAT || spec.Action == ActionSNAT || spec.Action == ActionRedirect) {
		args = append(args, "--to-ports", spec.ToPort)
	}
	if spec.Action == ActionLog {
		if spec.LogPrefix != "" {
			args = append(args, "--log-prefix", spec.LogPrefix)
		}
		if spec.LogLevel != "" {
			args = append(args, "--log-level", spec.LogLevel)
		}
	}
	return args
}

func iptsBuiltRule(spec RuleSpec) *Rule {
	pos := spec.InsertPos
	handle := "0"
	if pos > 0 {
		handle = strconv.Itoa(pos)
	}
	return &Rule{
		ID:        RuleID(spec.Family, spec.Table, spec.Chain, handle),
		Backend:   BackendIPT,
		Family:    spec.Family,
		Table:     spec.Table,
		Chain:     spec.Chain,
		Handle:    handle,
		Spec:      spec,
		Editable:  true,
		Signature: spec.Signature(),
	}
}

// UpdateRule 优先原地替换；老版本 iptables 的 -R 不支持时会退回先删后插。
func (b *iptablesBackend) UpdateRule(ctx context.Context, ref RuleRef, spec RuleSpec) (*Rule, error) {
	if err := demoGuard(); err != nil {
		return nil, err
	}
	applyRefID(&ref)
	if err := iptsValidateRule(&spec); err != nil {
		return nil, err
	}
	pos, err := iptsResolveRule(ctx, b.deps.Exec, ref)
	if err != nil {
		return nil, err
	}
	args := []string{"-w", "-t", spec.Table, "-R", spec.Chain, strconv.Itoa(pos)}
	args = append(args, ruleArgs(spec)...)
	if _, err := b.deps.Exec.Run(ctx, "", iptsCmd(spec.Family), args...); err == nil {
		out := iptsBuiltRule(spec)
		out.Pos, out.Handle = pos, strconv.Itoa(pos)
		out.ID = RuleID(spec.Family, spec.Table, spec.Chain, out.Handle)
		return out, nil
	} else if !iptsReplaceFailed(err) {
		return nil, wrapIPTWriteErr(err)
	}
	// -R 失败多数是因为老版本不支持；按原位置删除再插入，内容一致时位置不变。
	delArgs := []string{"-w", "-t", spec.Table, "-D", spec.Chain, strconv.Itoa(pos)}
	if _, err := b.deps.Exec.Run(ctx, "", iptsCmd(spec.Family), delArgs...); err != nil {
		return nil, wrapIPTWriteErr(err)
	}
	insArgs := []string{"-w", "-t", spec.Table, "-I", spec.Chain, strconv.Itoa(pos)}
	insArgs = append(insArgs, ruleArgs(spec)...)
	if _, err := b.deps.Exec.Run(ctx, "", iptsCmd(spec.Family), insArgs...); err != nil {
		return nil, wrapIPTWriteErr(err)
	}
	out := iptsBuiltRule(spec)
	out.Pos, out.Handle = pos, strconv.Itoa(pos)
	out.ID = RuleID(spec.Family, spec.Table, spec.Chain, out.Handle)
	return out, nil
}

// iptsReplaceFailed 只在 -R 明确不受支持时退回；权限与位置失效等错误应保持原样。
func iptsReplaceFailed(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "invalid option") || strings.Contains(msg, "unknown option") || strings.Contains(msg, "unknown args")
}

func iptsResolveRule(ctx context.Context, ex Exec, ref RuleRef) (int, error) {
	// 先按当前链的内容解析规则，避免外部插入规则后旧序号指向另一条规则。
	lines, err := runCapture(ctx, ex, iptsCmd(ref.Family), "-w", "-t", ref.Table, "-S", ref.Chain)
	if err != nil {
		return 0, err
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	b.WriteString("COMMIT\n")
	snap := &Snapshot{}
	parseIPTablesSave(b.String(), ref.Family, snap)
	var chainRules []Rule
	for _, r := range snap.Rules {
		if r.Chain == ref.Chain {
			chainRules = append(chainRules, r)
		}
	}
	if ref.Signature != "" {
		var found []Rule
		for _, r := range chainRules {
			if r.Signature == ref.Signature {
				found = append(found, r)
			}
		}
		if len(found) == 1 {
			return found[0].Pos, nil
		}
		if len(found) > 1 {
			return 0, fmt.Errorf("%w: 签名匹配到 %d 条规则", ErrNotFound, len(found))
		}
		// 签名不匹配时继续按序号查找：调用方可能只回传了 id 与序号。
	}
	pos := ref.Pos
	if pos == 0 {
		pos, _ = strconv.Atoi(ref.Handle)
	}
	if pos < 1 {
		return 0, fmt.Errorf("%w: 规则定位信息不足", ErrNotFound)
	}
	if pos > len(chainRules) {
		return 0, fmt.Errorf("%w: 规则序号 %d 不在链内", ErrNotFound, pos)
	}
	return chainRules[pos-1].Pos, nil
}

func applyRefID(ref *RuleRef) {
	// ID 可能为 "ip:filter:INPUT:3"；只有在字段缺失时才解析，避免覆盖调用方已填好的定位。
	if ref.ID == "" || (ref.Handle != "" && ref.Pos > 0) {
		return
	}
	parts := strings.Split(ref.ID, ":")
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
	if ref.Handle == "" && ref.Pos == 0 {
		if n, err := strconv.Atoi(parts[3]); err == nil && n > 0 {
			ref.Handle = parts[3]
			ref.Pos = n
		}
	}
}

func wrapIPTWriteErr(err error) error {
	if err == nil {
		return nil
	}
	if IsPermission(err) {
		return fmt.Errorf("%w: %s", ErrReadOnly, PermissionHint)
	}
	return err
}

func (b *iptablesBackend) DeleteRule(ctx context.Context, ref RuleRef) error {
	if err := demoGuard(); err != nil {
		return err
	}
	applyRefID(&ref)
	pos, err := iptsResolveRule(ctx, b.deps.Exec, ref)
	if err != nil {
		return err
	}
	_, err = b.deps.Exec.Run(ctx, "", iptsCmd(ref.Family), "-w", "-t", ref.Table, "-D", ref.Chain, strconv.Itoa(pos))
	return wrapIPTWriteErr(err)
}

func (b *iptablesBackend) MoveRule(ctx context.Context, ref RuleRef, pos int) error {
	if err := demoGuard(); err != nil {
		return err
	}
	if pos < 1 {
		return fmt.Errorf("%w: 位置必须从 1 开始", ErrInvalid)
	}
	applyRefID(&ref)
	old, err := iptsResolveRule(ctx, b.deps.Exec, ref)
	if err != nil {
		return err
	}
	if old == pos {
		return nil
	}
	// iptables 没有原子移动：按目标位置插入，再删除原位置之后的副本；位置校验依赖 -S 的链内顺序。
	lines, err := runCapture(ctx, b.deps.Exec, iptsCmd(ref.Family), "-w", "-t", ref.Table, "-S", ref.Chain)
	if err != nil {
		return err
	}
	if old < 1 || old > len(lines) {
		return fmt.Errorf("%w: 规则序号 %d 不在链内", ErrNotFound, old)
	}
	fields := strings.Fields(lines[old-1])
	if len(fields) < 3 || fields[0] != "-A" {
		return fmt.Errorf("%w: 规则格式无法识别", ErrInvalid)
	}
	args := append([]string{"-w", "-t", ref.Table, "-I", fields[1], strconv.Itoa(pos)}, fields[2:]...)
	if _, err := b.deps.Exec.Run(ctx, "", iptsCmd(ref.Family), args...); err != nil {
		return wrapIPTWriteErr(err)
	}
	delPos := old
	if old >= pos {
		delPos = old + 1
	}
	_, err = b.deps.Exec.Run(ctx, "", iptsCmd(ref.Family), "-w", "-t", ref.Table, "-D", ref.Chain, strconv.Itoa(delPos))
	return wrapIPTWriteErr(err)
}

func (b *iptablesBackend) Persist(ctx context.Context) (string, error) {
	if err := demoGuard(); err != nil {
		return "", err
	}
	if _, err := b.deps.FS.Stat(filepath.Dir(ips4RulesPath)); err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalid, iptablesPersistHint)
	}
	ex := b.deps.Exec
	targets := []struct{ cmd, path string }{
		{cmd: cmdIPTSave, path: ips4RulesPath},
	}
	if ex.LookPath(cmdIP6Tables) != "" {
		targets = append(targets, struct{ cmd, path string }{cmd: cmdIP6TSave, path: ips6RulesPath})
	}
	var saved []string
	for _, t := range targets {
		if ex.LookPath(t.cmd) == "" {
			continue
		}
		out, err := ex.Run(ctx, "", t.cmd)
		if err != nil {
			return "", err
		}
		if err := b.deps.FS.WriteFile(t.path, []byte(out)); err != nil {
			return "", err
		}
		saved = append(saved, t.path)
	}
	if ex.LookPath(cmdIPSet) != "" {
		out, err := ex.Run(ctx, "", cmdIPSet, "save")
		if err != nil {
			return "", err
		}
		if err := b.deps.FS.WriteFile(ipsSetsPath, []byte(out)); err != nil {
			return "", err
		}
		saved = append(saved, ipsSetsPath)
	}
	return "已保存到 " + strings.Join(saved, "、"), nil
}
