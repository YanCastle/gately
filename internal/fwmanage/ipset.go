package fwmanage

// ipset 是 iptables 的集合实现；它没有表概念，Table 在快照里留空，用 family 区分地址族。
import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const (
	cmdIPSet        = "ipset"
	ipsetRefHint    = "集合仍被 iptables 规则引用，请先删除引用它的规则"
	ipsetMissingMsg = "未找到 ipset 命令，无法显示或管理集合"
)

func ipsetSnapshot(ctx context.Context, d Deps) ([]Set, error) {
	if d.Exec == nil || d.Exec.LookPath(cmdIPSet) == "" {
		return nil, fmt.Errorf("%s", ipsetMissingMsg)
	}
	lines, err := runCapture(ctx, d.Exec, cmdIPSet, "save")
	if err != nil {
		return nil, err
	}
	sets := parseIPSets(lines)
	for i := range sets {
		sets[i].Editable = true
		sets[i].EditableReason = "删除正在被 iptables 规则引用的集合会失败"
	}
	return sets, nil
}

// parseIPSets 解析 ipset save 的 create / add 行；其他指令（如 swap）不识别，忽略即可。
func parseIPSets(lines []string) []Set {
	var sets []Set
	byName := map[string]int{}
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "create":
			s := Set{Name: fields[1], Type: fields[2], Backend: BackendIPT, Family: FamilyIP}
			var commentParts []string
			for i := 3; i+1 < len(fields); i += 2 {
				switch fields[i] {
				case "family":
					if fields[i+1] == "inet6" {
						s.Family = FamilyIP6
					}
				case "maxelem":
					s.MaxElem, _ = strconv.Atoi(fields[i+1])
				case "timeout":
					s.Timeout, _ = strconv.Atoi(fields[i+1])
				case "comment":
					commentParts = append(commentParts, fields[i+1])
				}
			}
			s.Comment = strings.Join(commentParts, " ")
			s.ID = SetID(s.Family, "", s.Name)
			byName[s.Name] = len(sets)
			sets = append(sets, s)
		case "add":
			idx, ok := byName[fields[1]]
			if !ok {
				continue
			}
			m := SetMember{Value: fields[2]}
			for i := 3; i+1 < len(fields); i += 2 {
				switch fields[i] {
				case "timeout":
					// ipset save 的 timeout 是剩余秒数，不是创建时给的超时。
					m.Expires, _ = strconv.Atoi(fields[i+1])
				case "packets":
					m.Packets, _ = strconv.ParseUint(fields[i+1], 10, 64)
				case "bytes":
					m.Bytes, _ = strconv.ParseUint(fields[i+1], 10, 64)
				}
			}
			sets[idx].Members = append(sets[idx].Members, m)
			sets[idx].Count++
		}
	}
	return sets
}

func (b *iptablesBackend) CreateSet(ctx context.Context, spec SetSpec) error {
	if err := demoGuard(); err != nil {
		return err
	}
	if err := iptsNormalizeSet(&spec); err != nil {
		return err
	}
	if _, err := b.deps.Exec.Run(ctx, "", cmdIPSet, ipsetCreateArgs(spec)...); err != nil {
		return ipsetWriteErr(err)
	}
	return ipsetAddMembers(ctx, b.deps.Exec, spec.Name, spec.Members, 0)
}

func iptsNormalizeSet(spec *SetSpec) error {
	spec.Name = strings.TrimSpace(spec.Name)
	if !safeName.MatchString(spec.Name) {
		return fmt.Errorf("%w: 集合名 %q 不合法", ErrInvalid, spec.Name)
	}
	spec.Type = strings.TrimSpace(spec.Type)
	if spec.Type == "" {
		return fmt.Errorf("%w: 集合类型不能为空", ErrInvalid)
	}
	if spec.Timeout < 0 || spec.MaxElem < 0 {
		return fmt.Errorf("%w: 超时与上限不能为负数", ErrInvalid)
	}
	return nil
}

func ipsetCreateArgs(spec SetSpec) []string {
	typ := spec.Type
	switch typ {
	case "ipv4_addr", "ipv6_addr", "ipv4_addr,ipv6_addr":
		typ = "hash:ip"
	case "inet_service":
		typ = "hash:port"
	case "ether_addr":
		typ = "hash:mac"
	case "ifname":
		typ = "hash:net,iface"
	}
	family := spec.Family
	if family == FamilyINET || family == "" {
		family = FamilyIP
	}
	inetFamily := "inet"
	if family == FamilyIP6 {
		inetFamily = "inet6"
	}
	args := []string{"create", spec.Name, typ, "family", inetFamily}
	if spec.MaxElem > 0 {
		args = append(args, "maxelem", strconv.Itoa(spec.MaxElem))
	}
	if spec.Timeout > 0 {
		args = append(args, "timeout", strconv.Itoa(spec.Timeout))
	}
	if spec.Comment != "" {
		args = append(args, "comment")
	}
	return args
}

func ipsetAddMembers(ctx context.Context, ex Exec, name string, members []string, timeout int) error {
	if len(members) == 0 {
		return nil
	}
	var b strings.Builder
	for _, m := range members {
		if m = strings.TrimSpace(m); m == "" {
			continue
		}
		if timeout > 0 {
			fmt.Fprintf(&b, "add %s %s timeout %d\n", name, m, timeout)
		} else {
			fmt.Fprintf(&b, "add %s %s\n", name, m)
		}
	}
	_, err := runScript(ctx, ex, cmdIPSet, []string{"restore"}, b.String())
	return ipsetWriteErr(err)
}

func ipsetDelMembers(ctx context.Context, ex Exec, name string, values []string) error {
	if len(values) == 0 {
		return nil
	}
	var b strings.Builder
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			fmt.Fprintf(&b, "del %s %s\n", name, v)
		}
	}
	_, err := runScript(ctx, ex, cmdIPSet, []string{"restore"}, b.String())
	return ipsetWriteErr(err)
}

func ipsetWriteErr(err error) error {
	if err == nil {
		return nil
	}
	if IsPermission(err) {
		return fmt.Errorf("%w: %s", ErrReadOnly, PermissionHint)
	}
	if strings.Contains(strings.ToLower(err.Error()), "referenced") || strings.Contains(strings.ToLower(err.Error()), "in use") {
		return fmt.Errorf("%w: %s", ErrInvalid, ipsetRefHint)
	}
	return err
}

func ipsetResolveName(ref SetRef) string {
	if ref.Name != "" {
		return ref.Name
	}
	// SetID 在无表时就是集合名，这里兼容界面只回传 id 的情况。
	return ref.ID
}

func (b *iptablesBackend) UpdateSet(ctx context.Context, ref SetRef, spec SetSpec) error {
	if err := demoGuard(); err != nil {
		return err
	}
	name := ipsetResolveName(ref)
	if name == "" {
		return fmt.Errorf("%w: 未指定集合名", ErrInvalid)
	}
	if err := iptsNormalizeSet(&spec); err != nil {
		return err
	}
	sets, err := ipsetSnapshot(ctx, b.deps)
	if err != nil {
		return err
	}
	var current *Set
	for i := range sets {
		if sets[i].Name == name {
			current = &sets[i]
			break
		}
	}
	if current == nil {
		return fmt.Errorf("%w: 集合 %q 不存在", ErrNotFound, name)
	}
	ex := b.deps.Exec
	if ipsetAttrsChanged(*current, spec) {
		// ipset 不允许原地改 type/family/maxelem/timeout 等属性，只能重建；
		// 重建会短暂清空集合，因此先读出旧成员再重新加入。
		_, err = runScript(ctx, ex, cmdIPSet, nil, "flush "+name+"\ndestroy "+name+"\n")
		if err != nil {
			return ipsetWriteErr(err)
		}
		create := spec
		create.Name = name
		if _, err := ex.Run(ctx, "", cmdIPSet, ipsetCreateArgs(create)...); err != nil {
			return ipsetWriteErr(err)
		}
		return ipsetAddMembers(ctx, ex, name, spec.Members, spec.Timeout)
	}
	want := map[string]bool{}
	for _, m := range spec.Members {
		want[m] = true
	}
	have := map[string]bool{}
	var toDel []string
	for _, m := range current.Members {
		have[m.Value] = true
		if !want[m.Value] {
			toDel = append(toDel, m.Value)
		}
	}
	var toAdd []string
	for _, m := range spec.Members {
		if !have[m] {
			toAdd = append(toAdd, m)
		}
	}
	if err := ipsetDelMembers(ctx, ex, name, toDel); err != nil {
		return err
	}
	return ipsetAddMembers(ctx, ex, name, toAdd, spec.Timeout)
}

func ipsetAttrsChanged(cur Set, spec SetSpec) bool {
	curType := cur.Type
	switch curType {
	case "hash:ip":
		curType = "ipv4_addr"
	case "hash:port":
		curType = "inet_service"
	case "hash:mac":
		curType = "ether_addr"
	case "hash:net,iface":
		curType = "ifname"
	}
	return curType != spec.Type || cur.Family != spec.Family || cur.MaxElem != spec.MaxElem || cur.Timeout != spec.Timeout
}

func (b *iptablesBackend) DeleteSet(ctx context.Context, ref SetRef) error {
	if err := demoGuard(); err != nil {
		return err
	}
	name := ipsetResolveName(ref)
	if name == "" {
		return fmt.Errorf("%w: 未指定集合名", ErrInvalid)
	}
	_, err := b.deps.Exec.Run(ctx, "", cmdIPSet, "destroy", name)
	return ipsetWriteErr(err)
}

func (b *iptablesBackend) AddSetMembers(ctx context.Context, ref SetRef, members []SetMember) error {
	if err := demoGuard(); err != nil {
		return err
	}
	name := ipsetResolveName(ref)
	if name == "" {
		return fmt.Errorf("%w: 未指定集合名", ErrInvalid)
	}
	values := make([]string, 0, len(members))
	var timeout int
	for _, m := range members {
		if v := strings.TrimSpace(m.Value); v != "" {
			values = append(values, v)
		}
		if m.Timeout > timeout {
			timeout = m.Timeout
		}
	}
	return ipsetAddMembers(ctx, b.deps.Exec, name, values, timeout)
}

func (b *iptablesBackend) DelSetMembers(ctx context.Context, ref SetRef, members []string) error {
	if err := demoGuard(); err != nil {
		return err
	}
	name := ipsetResolveName(ref)
	if name == "" {
		return fmt.Errorf("%w: 未指定集合名", ErrInvalid)
	}
	return ipsetDelMembers(ctx, b.deps.Exec, name, members)
}

func (b *iptablesBackend) FlushSet(ctx context.Context, ref SetRef) error {
	if err := demoGuard(); err != nil {
		return err
	}
	name := ipsetResolveName(ref)
	if name == "" {
		return fmt.Errorf("%w: 未指定集合名", ErrInvalid)
	}
	_, err := b.deps.Exec.Run(ctx, "", cmdIPSet, "flush", name)
	return ipsetWriteErr(err)
}
