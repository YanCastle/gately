package fwmanage

// 本文件只在内存里解析和序列化 /etc/config/firewall。fw4 每次 reload 都重新渲染 UCI 配置，
// 按段块保留原文可以让无关配置与注释原样落盘，避免改写整个文件的缩进和引用风格。

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	fw4ConfigPath       = "/etc/config/firewall"
	fw4InitPath         = "/etc/init.d/firewall"
	fw4RuntimeReason    = "fw4 运行时规则由 /etc/config/firewall 生成，请编辑配置规则"
	fw4RuntimeSetReason = "fw4 运行时集合由 /etc/config/firewall 生成，请编辑 ipset 配置"
	fw4ConfigDisabled   = "fw4 配置段已禁用（enabled 0）"
)

// uciFile 把文件拆成原样文本行与段节点；只有修改过的段会重写，段重排时整块移动。
type uciFile struct {
	nodes []uciNode
	secs  []*uciSection
}

type uciNode struct {
	text string
	sec  *uciSection
}

type uciSection struct {
	typeName string
	name     string
	lines    []string
	options  map[string]*uciOption
	lists    map[string]*uciList
}

type uciOption struct {
	indent  string
	value   string
	changed bool
	removed bool
	inLines bool
}

type uciList struct {
	indent  string
	values  []string
	changed bool
	inLines bool
}

// parseUCI 解析 UCI 配置。匿名段名按 UCI 的 @type[index] 约定生成，便于写入时定位。
func parseUCI(data []byte) *uciFile {
	f := &uciFile{}
	var cur *uciSection
	counts := map[string]int{}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "config" {
			cur = &uciSection{typeName: fields[1], options: map[string]*uciOption{}, lists: map[string]*uciList{}}
			switch {
			case len(fields) >= 4 && fields[2] == "'":
				cur.name = fields[3]
			case len(fields) >= 4 && strings.HasPrefix(fields[3], "'") && strings.HasSuffix(fields[3], "'"):
				cur.name = strings.Trim(fields[3], "'")
			case len(fields) >= 3 && strings.HasPrefix(fields[2], "'") && strings.HasSuffix(fields[2], "'"):
				cur.name = strings.Trim(fields[2], "'")
			default:
				counts[cur.typeName]++
				cur.name = fmt.Sprintf("@%s[%d]", cur.typeName, counts[cur.typeName]-1)
			}
			cur.lines = append(cur.lines, line)
			f.nodes = append(f.nodes, uciNode{sec: cur})
			f.secs = append(f.secs, cur)
			continue
		}
		if cur == nil {
			f.nodes = append(f.nodes, uciNode{text: line})
			continue
		}
		cur.lines = append(cur.lines, line)
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "option":
			cur.options[uciKey(fields[1])] = &uciOption{indent: uciIndent(line), value: uciValue(fields[2]), inLines: true}
		case "list":
			key := uciKey(fields[1])
			l := cur.lists[key]
			if l == nil {
				l = &uciList{indent: uciIndent(line), inLines: true}
				cur.lists[key] = l
			}
			l.values = append(l.values, uciValue(fields[2]))
		}
	}
	return f
}

func uciKey(s string) string { return strings.Trim(s, "'\"") }

func uciValue(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func uciIndent(line string) string { return line[:len(line)-len(strings.TrimLeft(line, " \t"))] }

// String 只替换被修改的 option/list 行，未改动的注释、空行和引用风格原样保留。
func (f *uciFile) String() string {
	var out []string
	for _, node := range f.nodes {
		if node.sec == nil {
			out = append(out, node.text)
			continue
		}
		out = append(out, node.sec.String()...)
	}
	return strings.Join(out, "\n")
}

func (s *uciSection) String() []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range s.lines {
		fields := strings.Fields(line)
		if len(fields) >= 3 && (fields[0] == "option" || fields[0] == "list") {
			key := uciKey(fields[1])
			if fields[0] == "option" {
				o := s.options[key]
				if o != nil && (o.changed || o.removed) {
					if !seen["option:"+key] {
						if o.changed && !o.removed {
							out = append(out, uciRender("option", o.indent, key, o.value))
						}
						seen["option:"+key] = true
					}
					continue
				}
			} else {
				l := s.lists[key]
				if l != nil && l.changed {
					if !seen["list:"+key] {
						for _, value := range l.values {
							out = append(out, uciRender("list", l.indent, key, value))
						}
						seen["list:"+key] = true
					}
					continue
				}
			}
		}
		out = append(out, line)
	}
	keys := make([]string, 0, len(s.options))

	for key, o := range s.options {
		if o.changed && !o.removed && !o.inLines && !seen["option:"+key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		o := s.options[key]
		out = append(out, uciRender("option", o.indent, key, o.value))
	}
	keys = keys[:0]
	for key, l := range s.lists {
		if l.changed && !l.inLines && len(l.values) > 0 && !seen["list:"+key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		l := s.lists[key]
		for _, value := range l.values {
			out = append(out, uciRender("list", l.indent, key, value))
		}
	}
	return out
}

// uciRender 统一给新值加单引号；UCI 接受这种写法，且避免空格或分号破坏配置。
func uciRender(kind, indent, key, value string) string {
	return indent + kind + " " + key + " '" + strings.ReplaceAll(value, "'", "") + "'"
}

func (s *uciSection) option(key string) string {
	if o := s.options[key]; o != nil {
		return o.value
	}
	return ""
}

func (s *uciSection) setOption(key, value string) {
	if o := s.options[key]; o != nil {
		o.value, o.changed, o.removed = value, true, false
		return
	}
	s.options[key] = &uciOption{indent: s.childIndent(), value: value, changed: true}
}

func (s *uciSection) clearOption(key string) {
	if o := s.options[key]; o != nil {
		o.removed, o.changed = true, false
	}
}

func (s *uciSection) list(key string) []string {
	if l := s.lists[key]; l != nil {
		return append([]string(nil), l.values...)
	}
	return nil
}

func (s *uciSection) setList(key string, values []string) {
	l := s.lists[key]
	if l == nil {
		l = &uciList{indent: s.childIndent()}
		s.lists[key] = l
	}
	if len(values) == 0 {
		l.values = nil
	} else {
		l.values = append([]string(nil), values...)
	}
	l.changed = true
}

func (s *uciSection) childIndent() string {
	for _, line := range s.lines {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "option" || f[0] == "list") {
			return uciIndent(line)
		}
	}
	return "\t"
}

func (f *uciFile) appendSection(typeName, name string) *uciSection {
	s := &uciSection{typeName: typeName, name: name, options: map[string]*uciOption{}, lists: map[string]*uciList{}}
	s.lines = append(s.lines, "config "+typeName+" '"+name+"'")
	f.nodes = append(f.nodes, uciNode{sec: s})
	f.secs = append(f.secs, s)
	return s
}

func (f *uciFile) sectionByID(id string) (*uciSection, bool) {
	for _, s := range f.secs {
		if s.name == id {
			return s, true
		}
	}
	return nil, false
}

func (f *uciFile) ruleSections() []*uciSection {
	var out []*uciSection
	for _, s := range f.secs {
		if isFW4RuleSection(s.typeName) {
			out = append(out, s)
		}
	}
	return out
}

func (f *uciFile) removeSection(s *uciSection) {
	for i, sec := range f.secs {
		if sec == s {
			f.secs = append(f.secs[:i], f.secs[i+1:]...)
			break
		}
	}
	for i, node := range f.nodes {
		if node.sec == s {
			f.nodes = append(f.nodes[:i], f.nodes[i+1:]...)
			return
		}
	}
}

// moveSection 把整段移动到 before 之前；before 为 nil 时移动到文件末尾。
func (f *uciFile) moveSection(s, before *uciSection) {
	from := -1
	for i, node := range f.nodes {
		if node.sec == s {
			from = i
			break
		}
	}
	if from < 0 {
		return
	}
	node := f.nodes[from]
	f.nodes = append(f.nodes[:from], f.nodes[from+1:]...)
	if before == nil {
		f.nodes = append(f.nodes, node)
		return
	}
	for i, n := range f.nodes {
		if n.sec == before {
			f.nodes = append(f.nodes, uciNode{})
			copy(f.nodes[i+1:], f.nodes[i:])
			f.nodes[i] = node
			return
		}
	}
	f.nodes = append(f.nodes, node)
}

func (f *uciFile) nextName(prefix string) string {
	used := map[string]bool{}
	for _, s := range f.secs {
		used[s.name] = true
	}
	for i := 1; ; i++ {
		name := prefix + strconv.Itoa(i)
		if !used[name] {
			return name
		}
	}
}
