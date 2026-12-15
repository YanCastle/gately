package fwmanage

// nft -j 输出解析：把 JSON 规则集拆成表、链、规则、集合与元素，并把常见匹配映射到 RuleSpec。
// 这里只识别 nftables 常见表达式形态；读不出来的语句保留文本放在 Extra 中，Raw 始终保留完整语句。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// nftDoc 对应 nft -j list ruleset 的顶层数组。
type nftDoc struct {
	Nftables []nftItem `json:"nftables"`
}

// nftItem 是数组中的一项；nftables 每个对象只占一个字段。
type nftItem struct {
	Metainfo *nftMetainfo `json:"metainfo,omitempty"`
	Table    *nftTable    `json:"table,omitempty"`
	Chain    *nftChain    `json:"chain,omitempty"`
	Rule     *nftRule     `json:"rule,omitempty"`
	Set      *nftSet      `json:"set,omitempty"`
	Element  *nftElement  `json:"element,omitempty"`
	Map      *nftSet      `json:"map,omitempty"`
	// Add / Insert 是 `nft -e` 回显的外层包装：写入的语句会原样回显为
	// {"add": {"rule": {...}}}，句柄就在其中。list 输出没有这两个字段。
	Add    *nftOp `json:"add,omitempty"`
	Insert *nftOp `json:"insert,omitempty"`
}

// nftOp 是回显中的一条写入操作。
type nftOp struct {
	Rule    *nftRule    `json:"rule,omitempty"`
	Set     *nftSet     `json:"set,omitempty"`
	Element *nftElement `json:"element,omitempty"`
}

type nftMetainfo struct {
	Version string `json:"version"`
}

type nftTable struct {
	Family  string `json:"family"`
	Name    string `json:"name"`
	Handle  int    `json:"handle"`
	Comment string `json:"comment,omitempty"`
}

type nftChain struct {
	Family  string `json:"family"`
	Table   string `json:"table"`
	Name    string `json:"name"`
	Handle  int    `json:"handle"`
	Type    string `json:"type,omitempty"`
	Hook    string `json:"hook,omitempty"`
	Prio    int    `json:"prio,omitempty"`
	Policy  string `json:"policy,omitempty"`
	Comment string `json:"comment,omitempty"`
}

type nftRule struct {
	Family  string            `json:"family"`
	Table   string            `json:"table"`
	Chain   string            `json:"chain"`
	Handle  int               `json:"handle"`
	Comment string            `json:"comment,omitempty"`
	Expr    []json.RawMessage `json:"expr"`
}

// nftSet 同时用于 set 与 map（结构基本一致，map 多一个 map 字段表示值类型）。
type nftSet struct {
	Family   string            `json:"family"`
	Table    string            `json:"table"`
	Name     string            `json:"name"`
	Handle   int               `json:"handle"`
	Type     string            `json:"type,omitempty"`
	MapTo    string            `json:"map,omitempty"`
	Flags    []string          `json:"flags,omitempty"`
	Timeout  int               `json:"timeout,omitempty"`
	Size     int               `json:"size,omitempty"`
	Comment  string            `json:"comment,omitempty"`
	Refs     int               `json:"refs,omitempty"`
	Elements []json.RawMessage `json:"elements,omitempty"`
}

type nftElement struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Elem   json.RawMessage `json:"elem"`
}

// nftLeft 描述 match 语句左侧表达式，Text 为还原出的 nft 语法片段。
type nftLeft struct {
	Proto string
	Field string
	Text  string
}

// nftRight 描述 match 语句右侧表达式。
type nftRight struct {
	Text   string
	Values []string
	SetRef string
	Range  []string
	Prefix string
}

// parseNFTRulesetJSON 把 nft -j list ruleset 的输出解析成快照。
func parseNFTRulesetJSON(raw []byte, readAt time.Time) (*Snapshot, error) {
	var doc nftDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("解析 nft JSON 失败: %w", err)
	}
	snap := &Snapshot{Backend: BackendNFT, ReadAt: readAt}
	tableIdx := map[string]int{}
	chainRuleCount := map[string]int{}
	for _, item := range doc.Nftables {
		switch {
		case item.Metainfo != nil:
			snap.Version = item.Metainfo.Version
		case item.Table != nil:
			t := item.Table
			key := t.Family + ":" + t.Name
			if _, ok := tableIdx[key]; ok {
				continue
			}
			tableIdx[key] = len(snap.Tables)
			snap.Tables = append(snap.Tables, Table{Family: t.Family, Name: t.Name, Comment: t.Comment})
		case item.Chain != nil:
			c := item.Chain
			snap.Chains = append(snap.Chains, Chain{
				Family: c.Family, Table: c.Table, Name: c.Name,
				Type: c.Type, Hook: c.Hook, Prio: c.Prio, Policy: strings.ToLower(c.Policy),
				Comment: c.Comment, Builtin: c.Hook != "",
			})
			key := c.Family + ":" + c.Table + ":" + c.Name
			chainRuleCount[key] = 0
			if ti, ok := tableIdx[c.Family+":"+c.Table]; ok {
				snap.Tables[ti].Chains++
			}
		case item.Rule != nil:
			r := item.Rule
			rule := buildNFTRule(*r, chainRuleCount)
			snap.Rules = append(snap.Rules, rule)
			key := r.Family + ":" + r.Table + ":" + r.Chain
			chainRuleCount[key]++
			if ti, ok := tableIdx[r.Family+":"+r.Table]; ok {
				snap.Tables[ti].Rules++
			}
			for ci := range snap.Chains {
				cc := snap.Chains[ci]
				if cc.Family == r.Family && cc.Table == r.Table && cc.Name == r.Chain {
					snap.Chains[ci].Rules++
				}
			}
		case item.Set != nil:
			set := buildNFTSet(*item.Set)
			snap.Sets = append(snap.Sets, set)
			if ti, ok := tableIdx[item.Set.Family+":"+item.Set.Table]; ok {
				snap.Tables[ti].Sets++
			}
		case item.Element != nil:
			e := item.Element
			member := parseNFTElem(e.Elem)
			if member.Value == "" {
				continue
			}
			for si := range snap.Sets {
				s := snap.Sets[si]
				if s.Family == e.Family && s.Table == e.Table && s.Name == e.Name {
					snap.Sets[si].Members = append(snap.Sets[si].Members, member)
					snap.Sets[si].Count = len(snap.Sets[si].Members)
				}
			}
		}
	}
	// nft 的 JSON 通常不带 refs，用规则中的集合引用次数估算，供界面提示删除影响。
	for si := range snap.Sets {
		if snap.Sets[si].Refs != 0 {
			continue
		}
		for _, r := range snap.Rules {
			if r.Spec.SrcSet == snap.Sets[si].Name || r.Spec.DstSet == snap.Sets[si].Name {
				snap.Sets[si].Refs++
			}
		}
	}
	return snap, nil
}

// buildNFTRule 把一条 nft 规则转换成统一模型。
func buildNFTRule(r nftRule, posMap map[string]int) Rule {
	// 写入时加的 managedPrefix 是后端标记，从 Spec 中去掉才能让签名与调用方的 RuleSpec 对上。
	spec := RuleSpec{Family: r.Family, Table: r.Table, Chain: r.Chain, Comment: strings.TrimPrefix(r.Comment, managedPrefix), Action: ActionOther}
	var texts []string
	var packets, bytes uint64
	for _, raw := range r.Expr {
		kind, body := nftExprKind(raw)
		texts = append(texts, nftExprText(kind, body, raw))
		switch kind {
		case "match":
			var m struct {
				Left  json.RawMessage `json:"left"`
				Right json.RawMessage `json:"right"`
			}
			if json.Unmarshal(body, &m) == nil {
				applyNFTMatch(&spec, parseNFTLeft(m.Left), parseNFTRight(m.Right))
			}
		case "counter":
			var c struct {
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			}
			if json.Unmarshal(body, &c) == nil {
				packets, bytes = c.Packets, c.Bytes
			}
		case "accept":
			spec.Action = ActionAccept
		case "drop":
			spec.Action = ActionDrop
		case "reject":
			spec.Action = ActionReject
		case "return":
			spec.Action = ActionReturn
		case "jump", "goto":
			var j struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(body, &j)
			if kind == "jump" {
				spec.Action = ActionJump
			} else {
				spec.Action = ActionGoto
			}
			spec.Target = j.Target
		case "log":
			spec.Action = ActionLog
			var l struct {
				Prefix string `json:"prefix"`
				Level  string `json:"level"`
			}
			if json.Unmarshal(body, &l) == nil {
				spec.LogPrefix, spec.LogLevel = l.Prefix, l.Level
			}
		case "masquerade":
			spec.Action = ActionMasquerade
		case "snat", "dnat":
			if kind == "snat" {
				spec.Action = ActionSNAT
			} else {
				spec.Action = ActionDNAT
			}
			var t struct {
				Addr json.RawMessage `json:"addr"`
				Port json.RawMessage `json:"port"`
			}
			if json.Unmarshal(body, &t) == nil {
				spec.ToAddr = nftScalarText(t.Addr)
				spec.ToPort = nftScalarText(t.Port)
			}
		case "redirect":
			spec.Action = ActionRedirect
			var t struct {
				Port json.RawMessage `json:"port"`
			}
			if json.Unmarshal(body, &t) == nil {
				spec.ToPort = nftScalarText(t.Port)
			}
		case "notrack":
			spec.Action = ActionNotrack
		case "meta":
			// meta mark set ... 表示打标记；其余 meta 已由 match 处理。
			spec.Action = ActionMark
		default:
			// 未知语句原样放入 Extra，保证再次写入时不丢失。
			spec.Extra = strings.TrimSpace(spec.Extra + " " + nftExprText(kind, body, raw))
		}
	}
	key := r.Family + ":" + r.Table + ":" + r.Chain
	handle := strconv.Itoa(r.Handle)
	return Rule{
		ID:      RuleID(r.Family, r.Table, r.Chain, handle),
		Backend: BackendNFT, Family: r.Family, Table: r.Table, Chain: r.Chain,
		Handle: handle, Pos: posMap[key] + 1,
		Spec: spec, Raw: strings.Join(texts, " "), Packets: packets, Bytes: bytes,
		Managed:  strings.HasPrefix(r.Comment, managedPrefix),
		Editable: true, Signature: spec.Signature(),
	}
}

// buildNFTSet 把 nft 的 set / map 转换成统一模型。
func buildNFTSet(s nftSet) Set {
	typeName := s.Type
	if s.MapTo != "" {
		typeName = s.Type + " : " + s.MapTo
	}
	members := parseNFTElements(s.Elements)
	return Set{
		ID: SetID(s.Family, s.Table, s.Name), Backend: BackendNFT,
		Family: s.Family, Table: s.Table, Name: s.Name,
		Type: typeName, Flags: s.Flags, Timeout: s.Timeout, MaxElem: s.Size,
		Comment: s.Comment, Count: len(members), Refs: s.Refs, Members: members,
		Editable: true,
	}
}

// parseNFTElements 兼容 elements 数组里的 {"elem":...} 包装与直接值。
func parseNFTElements(raws []json.RawMessage) []SetMember {
	var out []SetMember
	for _, raw := range raws {
		var wrapper struct {
			Elem json.RawMessage `json:"elem"`
		}
		elem := raw
		if json.Unmarshal(raw, &wrapper) == nil && len(wrapper.Elem) > 0 {
			elem = wrapper.Elem
		}
		m := parseNFTElem(elem)
		if m.Value != "" {
			out = append(out, m)
		}
	}
	return out
}

func parseNFTElem(raw json.RawMessage) SetMember {
	var m SetMember
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		m.Value = nftScalarText(raw)
		return m
	}
	if v, ok := obj["val"]; ok {
		m.Value = nftScalarText(v)
	} else if v, ok := obj["elem"]; ok {
		return parseNFTElem(v)
	} else {
		m.Value = nftScalarText(raw)
	}
	if v, ok := obj["expires"]; ok {
		m.Expires, _ = strconv.Atoi(nftScalarText(v))
	}
	if v, ok := obj["timeout"]; ok {
		m.Timeout, _ = strconv.Atoi(nftScalarText(v))
	}
	if v, ok := obj["counter"]; ok {
		var c struct {
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		}
		if json.Unmarshal(v, &c) == nil {
			m.Packets, m.Bytes = c.Packets, c.Bytes
		}
	}
	m.Value = strings.Trim(m.Value, "\"")
	return m
}

// nftExprKind 取出表达式的唯一操作名与参数体。
func nftExprKind(raw json.RawMessage) (string, json.RawMessage) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || len(obj) != 1 {
		return "", nil
	}
	for k, v := range obj {
		return k, v
	}
	return "", nil
}

// parseNFTLeft 解析 match 左侧，Text 为还原出的 nft 语法。
func parseNFTLeft(raw json.RawMessage) nftLeft {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nftLeft{Text: string(raw)}
	}
	if v, ok := obj["payload"]; ok {
		var p struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		}
		if json.Unmarshal(v, &p) == nil {
			prefix := ""
			if p.Protocol != "" {
				prefix = p.Protocol + " "
			}
			return nftLeft{Proto: p.Protocol, Field: p.Field, Text: strings.TrimSpace(prefix + p.Field)}
		}
	}
	if v, ok := obj["meta"]; ok {
		var m struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(v, &m) == nil {
			text := "meta " + m.Key
			if m.Key == "iifname" || m.Key == "oifname" {
				text = m.Key
			}
			return nftLeft{Proto: "meta", Field: m.Key, Text: text}
		}
	}
	if v, ok := obj["ct"]; ok {
		var c struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(v, &c) == nil {
			return nftLeft{Proto: "ct", Field: c.Key, Text: "ct " + c.Key}
		}
	}
	if v, ok := obj["@"]; ok {
		var name string
		_ = json.Unmarshal(v, &name)
		return nftLeft{Proto: "set", Field: "@" + name, Text: "@" + name}
	}
	return nftLeft{Text: string(raw)}
}

// parseNFTRight 解析 match 右侧的标量、集合、范围、前缀与命名集合引用。
func parseNFTRight(raw json.RawMessage) nftRight {
	out := nftRight{}
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return out
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		out.Text, out.Values = s, []string{s}
		return out
	}
	switch x := v.(type) {
	case string:
		out.Text, out.Values = x, []string{x}
		return out
	case json.Number:
		out.Text, out.Values = x.String(), []string{x.String()}
		return out
	case map[string]interface{}:
		if name, ok := x["@"].(string); ok {
			out.SetRef, out.Text, out.Values = name, "@"+name, []string{"@" + name}
			return out
		}
		if items, ok := x["set"].([]interface{}); ok {
			var vals, texts []string
			for _, it := range items {
				b, _ := json.Marshal(it)
				r := parseNFTRight(b)
				vals = append(vals, r.Values...)
				texts = append(texts, r.Text)
			}
			out.Values = vals
			out.Text = "{ " + strings.Join(texts, ", ") + " }"
			return out
		}
		if items, ok := x["range"].([]interface{}); ok && len(items) == 2 {
			var parts []string
			for _, it := range items {
				b, _ := json.Marshal(it)
				parts = append(parts, parseNFTRight(b).Text)
			}
			out.Range = parts
			out.Text = parts[0] + "-" + parts[1]
			out.Values = []string{out.Text}
			return out
		}
		if p, ok := x["prefix"].(map[string]interface{}); ok {
			addr := fmt.Sprintf("%v", p["addr"])
			out.Prefix = fmt.Sprintf("%s/%v", addr, p["len"])
			out.Text, out.Values = out.Prefix, []string{out.Prefix}
			return out
		}
	}
	out.Text, out.Values = s, []string{s}
	return out
}

// applyNFTMatch 把一次 match 映射到 RuleSpec，字段为空表示不限。
func applyNFTMatch(spec *RuleSpec, left nftLeft, right nftRight) {
	appendVal := func(dst *string, val string) {
		if *dst == "" {
			*dst = val
		} else if !strings.Contains(*dst, val) {
			*dst = *dst + "," + val
		}
	}
	val := right.Text
	if len(right.Values) > 1 && right.SetRef == "" {
		val = strings.Join(right.Values, ",")
	}
	switch {
	case left.Field == "saddr" && (left.Proto == "ip" || left.Proto == "ip6"):
		if right.SetRef != "" {
			if spec.SrcSet == "" {
				spec.SrcSet = right.SetRef
			}
		} else {
			appendVal(&spec.Src, val)
		}
	case left.Field == "daddr" && (left.Proto == "ip" || left.Proto == "ip6"):
		if right.SetRef != "" {
			if spec.DstSet == "" {
				spec.DstSet = right.SetRef
			}
		} else {
			appendVal(&spec.Dst, val)
		}
	case left.Field == "sport":
		// payload 的 protocol 就是 tcp/udp/sctp，端口匹配隐含了协议，补进 Spec 供编辑时回填
		if left.Proto != "" && spec.Proto == "" && left.Proto != "ip" && left.Proto != "ip6" {
			spec.Proto = left.Proto
		}
		if right.SetRef != "" {
			spec.Extra = strings.TrimSpace(spec.Extra + " " + left.Text + " " + right.Text)
		} else {
			appendVal(&spec.SrcPort, val)
		}
	case left.Field == "dport":
		if left.Proto != "" && spec.Proto == "" && left.Proto != "ip" && left.Proto != "ip6" {
			spec.Proto = left.Proto
		}
		if right.SetRef != "" {
			spec.Extra = strings.TrimSpace(spec.Extra + " " + left.Text + " " + right.Text)
		} else {
			appendVal(&spec.DstPort, val)
		}
	case left.Field == "iifname":
		spec.InIface = strings.Trim(right.Text, "\"")
	case left.Field == "oifname":
		spec.OutIface = strings.Trim(right.Text, "\"")
	case left.Proto == "ct" && left.Field == "state":
		for _, state := range right.Values {
			state = strings.Trim(state, "\"")
			if state != "" {
				spec.CtState = append(spec.CtState, state)
			}
		}
	case left.Proto == "meta" && left.Field == "l4proto":
		switch right.Text {
		case "tcp", "udp", "sctp", "icmp", "icmpv6":
			spec.Proto = right.Text
		default:
			spec.Extra = strings.TrimSpace(spec.Extra + " " + left.Text + " " + right.Text)
		}
	case left.Proto == "icmp" && left.Field == "type":
		spec.Extra = strings.TrimSpace(spec.Extra + " " + left.Text + " " + right.Text)
	default:
		spec.Extra = strings.TrimSpace(spec.Extra + " " + left.Text + " " + right.Text)
	}
}

// nftExprText 把表达式还原成接近 nft 命令的语句文本。
func nftExprText(kind string, body json.RawMessage, raw json.RawMessage) string {
	switch kind {
	case "match":
		var m struct {
			Left  json.RawMessage `json:"left"`
			Right json.RawMessage `json:"right"`
		}
		if json.Unmarshal(body, &m) == nil {
			return strings.TrimSpace(parseNFTLeft(m.Left).Text + " " + parseNFTRight(m.Right).Text)
		}
	case "counter":
		var c struct {
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		}
		if json.Unmarshal(body, &c) == nil {
			return fmt.Sprintf("counter packets %d bytes %d", c.Packets, c.Bytes)
		}
	case "accept", "drop", "return", "masquerade", "notrack", "reject":
		return kind
	case "jump", "goto":
		var j struct {
			Target string `json:"target"`
		}
		if json.Unmarshal(body, &j) == nil {
			return kind + " " + j.Target
		}
	case "log":
		var l struct {
			Prefix string `json:"prefix"`
			Level  string `json:"level"`
		}
		if json.Unmarshal(body, &l) == nil {
			s := "log"
			if l.Prefix != "" {
				s += " prefix " + strconv.Quote(l.Prefix)
			}
			if l.Level != "" {
				s += " level " + l.Level
			}
			return s
		}
	case "snat", "dnat", "redirect":
		var t struct {
			Addr json.RawMessage `json:"addr"`
			Port json.RawMessage `json:"port"`
		}
		if json.Unmarshal(body, &t) == nil {
			s := kind
			if a := nftScalarText(t.Addr); a != "" {
				s += " to " + a
			}
			if p := nftScalarText(t.Port); p != "" {
				if strings.Contains(s, " to ") {
					s += ":" + p
				} else {
					s += " to :" + p
				}
			}
			return s
		}
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return string(raw)
	}
	return string(b)
}

// nftScalarText 把 JSON 标量（字符串、数字、数组）转换为 nft 语法文本。
func nftScalarText(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		return s
	}
	switch x := v.(type) {
	case string:
		return strings.Trim(x, "\"")
	case json.Number:
		return x.String()
	case []interface{}:
		var parts []string
		for _, e := range x {
			parts = append(parts, fmt.Sprintf("%v", e))
		}
		return strings.Join(parts, "-")
	}
	return s
}

// parseNFTRulesetText 是旧版本 nft 不支持 -j 时的兜底：只识别表、链与规则原文，
// Spec 仅填 Action + Extra，界面仍能浏览但不能精确编辑。
func parseNFTRulesetText(out string, readAt time.Time) *Snapshot {
	snap := &Snapshot{Backend: BackendNFT, ReadAt: readAt}
	var table *Table
	var chain *Chain
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "table ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				t := Table{Family: fields[1], Name: strings.TrimSuffix(fields[2], "{")}
				snap.Tables = append(snap.Tables, t)
				table = &snap.Tables[len(snap.Tables)-1]
				chain = nil
			}
			continue
		}
		if strings.HasPrefix(line, "chain ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				family, name := "", strings.TrimSuffix(fields[1], "{")
				if table != nil {
					family = table.Family
					table.Chains++
				}
				c := Chain{Family: family, Table: tableName(table), Name: name}
				snap.Chains = append(snap.Chains, c)
				chain = &snap.Chains[len(snap.Chains)-1]
			}
			continue
		}
		if strings.HasPrefix(line, "type ") && chain != nil {
			if strings.Contains(line, "hook ") {
				chain.Builtin = true
				if fields := strings.Fields(line); len(fields) > 1 {
					chain.Type = fields[1]
				}
				if i := strings.Index(line, "hook "); i >= 0 {
					rest := strings.Fields(line[i+5:])
					if len(rest) > 0 {
						chain.Hook = rest[0]
					}
				}
			}
			if i := strings.Index(line, "policy "); i >= 0 {
				fields := strings.Fields(line[i+7:])
				if len(fields) > 0 {
					chain.Policy = strings.ToLower(fields[0])
				}
			}
			continue
		}
		if chain == nil || line == "}" || strings.HasPrefix(line, "set ") || strings.HasPrefix(line, "map ") {
			continue
		}
		// 链内其余非空行视为规则原文。
		spec := RuleSpec{Family: chain.Family, Table: chain.Table, Chain: chain.Name, Action: ActionOther, Extra: line}
		if action := nftTextAction(line); action != "" {
			spec.Action = action
		}
		handle := strconv.Itoa(len(snap.Rules) + 1)
		r := Rule{
			ID:      RuleID(chain.Family, chain.Table, chain.Name, handle),
			Backend: BackendNFT, Family: chain.Family, Table: chain.Table, Chain: chain.Name,
			Handle: handle, Pos: chain.Rules + 1, Spec: spec, Raw: line,
			Managed:  strings.HasPrefix(commentOfText(line), managedPrefix),
			Editable: true, Signature: spec.Signature(),
		}
		snap.Rules = append(snap.Rules, r)
		chain.Rules++
		if table != nil {
			table.Rules++
		}
	}
	return snap
}

func tableName(t *Table) string {
	if t == nil {
		return ""
	}
	return t.Name
}

// nftTextAction 从文本规则末尾提取动作关键字。
func nftTextAction(line string) string {
	fields := strings.Fields(line)
	for i := len(fields) - 1; i >= 0; i-- {
		switch fields[i] {
		case "accept":
			return ActionAccept
		case "drop":
			return ActionDrop
		case "reject":
			return ActionReject
		case "return":
			return ActionReturn
		case "masquerade":
			return ActionMasquerade
		}
	}
	return ""
}

// commentOfText 提取文本规则中的注释，用于判断是否由 Gately 写入。
func commentOfText(line string) string {
	i := strings.Index(line, "comment ")
	if i < 0 {
		return ""
	}
	return strings.Trim(strings.TrimSpace(line[i+8:]), "\"")
}
