// Package fwmanage 提供系统防火墙的只读浏览与规则、集合管理，兼容 nftables、fw4 与 iptables。
//
// 各后端实现 Backend 接口：读取整份规则快照（表、链、规则、集合），并按统一的结构化规则模型
// （RuleSpec）写入。结构化模型只覆盖常见匹配条件，无法表达的部分放在 Extra 中原样透传，
// 读取时始终附带原始文本 Raw，界面对未知规则只读展示。
package fwmanage

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 后端类型，与 Status.Backend 一致。
const (
	BackendFW4  = "fw4"
	BackendNFT  = "nftables"
	BackendIPT  = "iptables"
	BackendNone = "none"
)

// 规则动作，RuleSpec.Action 取值。
const (
	ActionAccept     = "accept"
	ActionDrop       = "drop"
	ActionReject     = "reject"
	ActionReturn     = "return"
	ActionJump       = "jump"
	ActionGoto       = "goto"
	ActionLog        = "log"
	ActionSNAT       = "snat"
	ActionDNAT       = "dnat"
	ActionMasquerade = "masquerade"
	ActionRedirect   = "redirect"
	ActionMark       = "mark"
	ActionNotrack    = "notrack"
	ActionOther      = "other"
)

// 地址族，与 nftables 的 family 一致；iptables 后端只有 ip 与 ip6。
const (
	FamilyIP   = "ip"
	FamilyIP6  = "ip6"
	FamilyINET = "inet"
)

// 错误。
var (
	// ErrNotFound 表示规则或集合已不存在（可能被其他程序删除），界面应刷新后重试。
	ErrNotFound = errors.New("规则或集合不存在")
	// ErrReadOnly 表示当前后端只读：没有权限，或规则由其他程序管理（如 fw4 的运行时规则）。
	ErrReadOnly = errors.New("当前防火墙只读")
	// ErrUnsupported 表示当前系统没有可用的防火墙后端。
	ErrUnsupported = errors.New("没有可用的防火墙后端")
	// ErrInvalid 表示规则内容不合法。
	ErrInvalid = errors.New("规则内容不合法")
)

// safeName 限制表名、链名与集合名，防止异常名称破坏命令行参数。
var safeName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,64}$`)

// ifaceName 限制网卡名。
var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]{1,32}$`)

// RuleSpec 是写入规则时使用的结构化描述。字段为空表示不限制。
type RuleSpec struct {
	// Family 为地址族：ip、ip6 或 inet（nftables 双栈）。iptables 后端只用 ip / ip6。
	Family string `json:"family"`
	// Table 为表名；Chain 为链名。
	Table string `json:"table"`
	Chain string `json:"chain"`
	// Action 为动作：accept、drop、reject、return、jump、goto、log、snat、dnat、masquerade、redirect、mark、notrack。
	Action string `json:"action"`
	// Target 为 jump / goto 的目标链。
	Target string `json:"target,omitempty"`
	// Proto 为协议：tcp、udp、sctp、icmp、icmpv6 等，空表示不限。
	Proto string `json:"proto,omitempty"`
	// Src / Dst 为源、目的地址或网段，可逗号分隔多个。
	Src string `json:"src,omitempty"`
	Dst string `json:"dst,omitempty"`
	// SrcSet / DstSet 为源、目的集合（nft 命名集合或 ipset 集合）。
	SrcSet string `json:"srcSet,omitempty"`
	DstSet string `json:"dstSet,omitempty"`
	// SrcPort / DstPort 为端口，支持单个、范围（80-90）与列表（80,443）。
	SrcPort string `json:"srcPort,omitempty"`
	DstPort string `json:"dstPort,omitempty"`
	// InIface / OutIface 为入、出网卡。
	InIface  string `json:"inIface,omitempty"`
	OutIface string `json:"outIface,omitempty"`
	// CtState 为连接状态限制，如 new、established、related、invalid。
	CtState []string `json:"ctState,omitempty"`
	// Comment 为备注，写入后端时作为规则注释。
	Comment string `json:"comment,omitempty"`
	// LogPrefix / LogLevel 用于 log 动作。
	LogPrefix string `json:"logPrefix,omitempty"`
	LogLevel  string `json:"logLevel,omitempty"`
	// ToAddr / ToPort 用于 snat、dnat、redirect 的目标地址与端口。
	ToAddr string `json:"toAddr,omitempty"`
	ToPort string `json:"toPort,omitempty"`
	// Extra 为结构化字段无法表达的附加匹配或语句，原样拼接在匹配部分之后。
	Extra string `json:"extra,omitempty"`
	// InsertPos 为插入位置（从 1 开始），0 表示追加到链尾。
	InsertPos int `json:"insertPos,omitempty"`
}

// Rule 是读取到的一条规则。
type Rule struct {
	// ID 由后端生成，用于编辑与删除。
	ID      string `json:"id"`
	Backend string `json:"backend"`
	Family  string `json:"family"`
	Table   string `json:"table"`
	Chain   string `json:"chain"`
	// Handle 为 nftables 的规则句柄或 iptables 的规则序号。
	Handle string `json:"handle,omitempty"`
	// Pos 为规则在链中的位置，从 1 开始。
	Pos int `json:"pos"`
	// Spec 为解析出的结构化内容，无法识别时只有 Action 与 Extra 有值。
	Spec RuleSpec `json:"spec"`
	// Raw 为后端输出的原始文本。
	Raw string `json:"raw"`
	// Packets / Bytes 为内核统计的匹配数据包与字节数。
	Packets uint64 `json:"packets,omitempty"`
	Bytes   uint64 `json:"bytes,omitempty"`
	// Managed 表示规则由 Gately 写入（带 gately 注释前缀）。
	Managed bool `json:"managed,omitempty"`
	// Editable 表示可以在界面中编辑或删除，Reason 说明不可编辑的原因。
	Editable       bool   `json:"editable"`
	EditableReason string `json:"editableReason,omitempty"`
	// Signature 为规则内容签名，用于句柄变化后仍能定位规则。
	Signature string `json:"signature"`
}

// RuleRef 定位一条规则。Handle 与 Signature 至少提供一个：句柄优先，
// 句柄失效时按签名在同一链中查找唯一匹配。
type RuleRef struct {
	// ID 为读取时返回的规则 ID，后端可优先按它定位（例如 fw4 的配置段名）。
	ID        string `json:"id,omitempty"`
	Family    string `json:"family"`
	Table     string `json:"table"`
	Chain     string `json:"chain"`
	Handle    string `json:"handle,omitempty"`
	Signature string `json:"signature,omitempty"`
	// Pos 为 iptables 后端的规则序号，Handle 为空时使用。
	Pos int `json:"pos,omitempty"`
}

// SetRef 定位一个集合。
type SetRef struct {
	// ID 为读取时返回的集合 ID，后端可优先按它定位。
	ID     string `json:"id,omitempty"`
	Family string `json:"family,omitempty"`
	Table  string `json:"table,omitempty"`
	Name   string `json:"name"`
}

// SetSpec 是创建或修改集合时使用的描述。
type SetSpec struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	// Type 为元素类型：ipv4_addr、ipv6_addr、inet_service、ether_addr、ifname 等。
	Type string `json:"type"`
	// Flags 为集合标志，如 interval、timeout、dynamic。
	Flags []string `json:"flags,omitempty"`
	// Timeout 为元素默认超时（秒），0 表示不过期。
	Timeout int `json:"timeout,omitempty"`
	// MaxElem 为最大元素数，0 表示不限制。
	MaxElem int      `json:"maxElem,omitempty"`
	Comment string   `json:"comment,omitempty"`
	Members []string `json:"members,omitempty"`
}

// SetMember 是集合中的一个元素。
type SetMember struct {
	Value string `json:"value"`
	// Timeout 为写入时的超时（秒）；Expires 为剩余秒数（读取时由后端计算）。
	Timeout int `json:"timeout,omitempty"`
	Expires int `json:"expires,omitempty"`
	// Packets / Bytes 为 nftables 统计的命中次数与字节数（需要 counter 标志）。
	Packets uint64 `json:"packets,omitempty"`
	Bytes   uint64 `json:"bytes,omitempty"`
}

// Set 是读取到的一个集合：nftables 命名集合或 ipset 集合。
type Set struct {
	ID      string   `json:"id"`
	Backend string   `json:"backend"`
	Family  string   `json:"family"`
	Table   string   `json:"table"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Flags   []string `json:"flags,omitempty"`
	Timeout int      `json:"timeout,omitempty"`
	MaxElem int      `json:"maxElem,omitempty"`
	Comment string   `json:"comment,omitempty"`
	// Count 为元素数量；Refs 为引用该集合的规则数（nftables）。
	Count   int         `json:"count"`
	Refs    int         `json:"refs,omitempty"`
	Members []SetMember `json:"members,omitempty"`
	// Editable 表示可以增删成员或删除集合。
	Editable       bool   `json:"editable"`
	EditableReason string `json:"editableReason,omitempty"`
}

// Chain 是一条链。
type Chain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	// Type 为 filter、nat、route 等；Hook 为基础链的挂载点（input、forward 等），普通链为空。
	Type   string `json:"type,omitempty"`
	Hook   string `json:"hook,omitempty"`
	Prio   int    `json:"prio,omitempty"`
	Policy string `json:"policy,omitempty"`
	// Packets / Bytes 为链的统计（nftables 基础链）。
	Packets uint64 `json:"packets,omitempty"`
	Bytes   uint64 `json:"bytes,omitempty"`
	Rules   int    `json:"rules"`
	Comment string `json:"comment,omitempty"`
	// Builtin 表示由系统或其他程序创建，界面不提供删除。
	Builtin bool `json:"builtin"`
}

// Table 是一张表。
type Table struct {
	Family  string `json:"family"`
	Name    string `json:"name"`
	Comment string `json:"comment,omitempty"`
	Chains  int    `json:"chains"`
	Sets    int    `json:"sets"`
	Rules   int    `json:"rules"`
}

// Snapshot 是一次读取到的完整防火墙状态。
type Snapshot struct {
	Backend string    `json:"backend"`
	Version string    `json:"version,omitempty"`
	Tables  []Table   `json:"tables"`
	Chains  []Chain   `json:"chains"`
	Rules   []Rule    `json:"rules"`
	Sets    []Set     `json:"sets"`
	ReadAt  time.Time `json:"readAt"`
	// Warnings 为读取过程中可以跳过的错误（例如某条链没有权限），界面据此提示。
	Warnings []string `json:"warnings,omitempty"`
}

// BackendInfo 描述一个检测到的后端。
type BackendInfo struct {
	Kind    string `json:"kind"`
	Version string `json:"version,omitempty"`
	// Available 表示命令存在；Writable 表示有权限修改（通常是 root）。
	Available bool   `json:"available"`
	Writable  bool   `json:"writable"`
	Error     string `json:"error,omitempty"`
}

// Status 是防火墙后端的整体状态。
type Status struct {
	// Backend 为当前使用的后端，none 表示没有可用后端。
	Backend string `json:"backend"`
	Version string `json:"version,omitempty"`
	// Available 表示找到了后端命令；Writable 表示可以修改规则。
	Available bool `json:"available"`
	Writable  bool `json:"writable"`
	// Reason 为不可用或只读的原因代码，由前端翻译：os、missing、permission、demo、error。
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
	// Backends 为检测到的全部后端，界面据此展示兼容情况。
	Backends []BackendInfo `json:"backends"`
	// Counts 为最近一次快照的统计，未读取时为 0。
	Tables int `json:"tables"`
	Chains int `json:"chains"`
	Rules  int `json:"rules"`
	Sets   int `json:"sets"`
	// PersistHint 为保存规则以便开机生效的方式说明，后端不支持时为空。
	PersistHint string    `json:"persistHint,omitempty"`
	CheckedAt   time.Time `json:"checkedAt"`
}

// Backend 是防火墙后端需要实现的接口。读取方法返回完整快照；写入方法使用结构化规则。
// 实现必须可被多个 goroutine 并发调用（Manager 已加锁，后端自身无需再加锁）。
type Backend interface {
	// Kind 返回后端类型。
	Kind() string
	// Version 返回后端版本，读取失败时返回空串。
	Version(ctx Context) string
	// Snapshot 读取完整规则快照。
	Snapshot(ctx Context) (*Snapshot, error)
	// AddRule 写入一条规则，返回写入后的规则（含句柄）。
	AddRule(ctx Context, spec RuleSpec) (*Rule, error)
	// UpdateRule 用 spec 替换 ref 指向的规则。
	UpdateRule(ctx Context, ref RuleRef, spec RuleSpec) (*Rule, error)
	// DeleteRule 删除 ref 指向的规则。
	DeleteRule(ctx Context, ref RuleRef) error
	// MoveRule 把 ref 指向的规则移动到链中的第 pos 位（从 1 开始）。
	MoveRule(ctx Context, ref RuleRef, pos int) error
	// CreateSet 创建集合。
	CreateSet(ctx Context, spec SetSpec) error
	// UpdateSet 修改集合属性或元素。
	UpdateSet(ctx Context, ref SetRef, spec SetSpec) error
	// DeleteSet 删除集合。
	DeleteSet(ctx Context, ref SetRef) error
	// AddSetMembers 向集合添加元素。
	AddSetMembers(ctx Context, ref SetRef, members []SetMember) error
	// DelSetMembers 从集合删除元素。
	DelSetMembers(ctx Context, ref SetRef, members []string) error
	// FlushSet 清空集合元素。
	FlushSet(ctx Context, ref SetRef) error
	// Persist 把当前规则保存为开机生效的配置，返回执行说明。
	Persist(ctx Context) (string, error)
}

// Context 是后端方法使用的上下文别名，便于各后端文件只依赖 fwmanage 包。
type Context = context.Context

// Normalize 校验并规范化规则描述。
func (s *RuleSpec) Normalize() error {
	s.Family = strings.ToLower(strings.TrimSpace(s.Family))
	if s.Family == "" {
		s.Family = FamilyINET
	}
	if !ValidFamily(s.Family) {
		return fmt.Errorf("%w: 地址族 %q 不支持", ErrInvalid, s.Family)
	}
	s.Table = strings.TrimSpace(s.Table)
	s.Chain = strings.TrimSpace(s.Chain)
	if s.Table != "" && !safeName.MatchString(s.Table) {
		return fmt.Errorf("%w: 表名 %q 不合法", ErrInvalid, s.Table)
	}
	if s.Chain == "" || !safeName.MatchString(s.Chain) {
		return fmt.Errorf("%w: 链名 %q 不合法", ErrInvalid, s.Chain)
	}
	s.Action = strings.ToLower(strings.TrimSpace(s.Action))
	if s.Action == "" {
		s.Action = ActionAccept
	}
	if !ValidAction(s.Action) {
		return fmt.Errorf("%w: 动作 %q 不支持", ErrInvalid, s.Action)
	}
	s.Target = strings.TrimSpace(s.Target)
	if s.Action == ActionJump || s.Action == ActionGoto {
		if s.Target == "" || !safeName.MatchString(s.Target) {
			return fmt.Errorf("%w: %s 动作需要目标链", ErrInvalid, s.Action)
		}
	} else {
		s.Target = ""
	}
	s.Proto = strings.ToLower(strings.TrimSpace(s.Proto))
	if s.Proto == "all" {
		s.Proto = ""
	}
	if s.Proto != "" && !safeName.MatchString(s.Proto) {
		return fmt.Errorf("%w: 协议 %q 不合法", ErrInvalid, s.Proto)
	}
	var err error
	if s.Src, err = NormalizeAddrs(s.Src); err != nil {
		return fmt.Errorf("%w: 源地址 %v", ErrInvalid, err)
	}
	if s.Dst, err = NormalizeAddrs(s.Dst); err != nil {
		return fmt.Errorf("%w: 目的地址 %v", ErrInvalid, err)
	}
	for name, v := range map[string]string{"源集合": s.SrcSet, "目的集合": s.DstSet} {
		if v != "" && !safeName.MatchString(v) {
			return fmt.Errorf("%w: %s名 %q 不合法", ErrInvalid, name, v)
		}
	}
	if s.SrcPort, err = NormalizePorts(s.SrcPort); err != nil {
		return fmt.Errorf("%w: 源端口 %v", ErrInvalid, err)
	}
	if s.DstPort, err = NormalizePorts(s.DstPort); err != nil {
		return fmt.Errorf("%w: 目的端口 %v", ErrInvalid, err)
	}
	if s.SrcPort != "" || s.DstPort != "" {
		if s.Proto == "" {
			return fmt.Errorf("%w: 指定端口时必须指定协议（tcp 或 udp）", ErrInvalid)
		}
	}
	s.InIface = strings.TrimSpace(s.InIface)
	s.OutIface = strings.TrimSpace(s.OutIface)
	for _, v := range []string{s.InIface, s.OutIface} {
		if v != "" && !ifaceName.MatchString(v) {
			return fmt.Errorf("%w: 网卡名 %q 不合法", ErrInvalid, v)
		}
	}
	s.CtState = NormalizeStates(s.CtState)
	s.Comment = CleanText(s.Comment)
	if len(s.Comment) > 255 {
		s.Comment = s.Comment[:255]
	}
	s.LogPrefix = CleanText(s.LogPrefix)
	s.LogLevel = strings.ToLower(strings.TrimSpace(s.LogLevel))
	s.ToAddr = strings.TrimSpace(s.ToAddr)
	if s.ToAddr != "" {
		if _, err := netip.ParseAddr(s.ToAddr); err != nil {
			if _, perr := netip.ParsePrefix(s.ToAddr); perr != nil {
				return fmt.Errorf("%w: 转换地址 %q 不合法", ErrInvalid, s.ToAddr)
			}
		}
	}
	if s.ToPort != "" {
		if _, err := NormalizePorts(s.ToPort); err != nil {
			return fmt.Errorf("%w: 转换端口 %v", ErrInvalid, err)
		}
	}
	s.Extra = CleanText(s.Extra)
	if s.InsertPos < 0 {
		s.InsertPos = 0
	}
	return nil
}

// Signature 返回规则内容签名：同一链中内容相同的规则签名相同，用于句柄失效后定位规则。
func (s RuleSpec) Signature() string {
	parts := []string{s.Family, s.Table, s.Chain, s.Action, s.Target, s.Proto, s.Src, s.Dst,
		s.SrcSet, s.DstSet, s.SrcPort, s.DstPort, s.InIface, s.OutIface,
		strings.Join(s.CtState, ","), s.Comment, s.ToAddr, s.ToPort, s.Extra}
	return strings.Join(parts, "|")
}

// ValidFamily 判断地址族是否受支持。
func ValidFamily(f string) bool {
	switch f {
	case FamilyIP, FamilyIP6, FamilyINET:
		return true
	}
	return false
}

// ValidAction 判断动作是否受支持。
func ValidAction(a string) bool {
	switch a {
	case ActionAccept, ActionDrop, ActionReject, ActionReturn, ActionJump, ActionGoto,
		ActionLog, ActionSNAT, ActionDNAT, ActionMasquerade, ActionRedirect, ActionMark, ActionNotrack, ActionOther:
		return true
	}
	return false
}

// CleanText 去掉控制字符与首尾空白，避免破坏命令行与配置文件的单行结构。
func CleanText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == 0 {
			return ' '
		}
		return r
	}, s))
}

// SplitList 按逗号切分并去掉空项。
func SplitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// NormalizeAddrs 校验地址列表并规范为逗号分隔（IPv6 网段保留前缀）。
func NormalizeAddrs(s string) (string, error) {
	parts := SplitList(s)
	if len(parts) == 0 {
		return "", nil
	}
	for i, p := range parts {
		if a, err := netip.ParseAddr(p); err == nil {
			parts[i] = a.String()
			continue
		}
		if pre, err := netip.ParsePrefix(p); err == nil {
			parts[i] = pre.Masked().String()
			continue
		}
		return "", fmt.Errorf("地址 %q 不合法", p)
	}
	return strings.Join(parts, ","), nil
}

// NormalizePorts 校验端口表达式：单个端口、范围（80-90）或以逗号分隔的列表。
func NormalizePorts(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	parts := SplitList(s)
	if len(parts) == 0 {
		return "", nil
	}
	for i, p := range parts {
		if strings.Contains(p, "-") {
			ab := strings.SplitN(p, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(ab[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(ab[1]))
			if err1 != nil || err2 != nil || lo < 0 || hi > 65535 || lo > hi {
				return "", fmt.Errorf("端口范围 %q 不合法", p)
			}
			parts[i] = fmt.Sprintf("%d-%d", lo, hi)
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 65535 {
			return "", fmt.Errorf("端口 %q 不合法", p)
		}
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ","), nil
}

// PortList 返回端口表达式中的各项。
func PortList(s string) []string { return SplitList(s) }

// IsPortRange 判断端口项是否为范围。
func IsPortRange(p string) bool { return strings.Contains(p, "-") }

// NormalizeStates 规范化连接状态列表，只保留已知状态。
func NormalizeStates(in []string) []string {
	known := map[string]bool{"new": true, "established": true, "related": true, "invalid": true, "untracked": true}
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if !known[s] || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ValidSetType 判断集合元素类型是否受支持。
func ValidSetType(t string) bool {
	switch t {
	case "ipv4_addr", "ipv6_addr", "inet_service", "ether_addr", "ifname", "mark", "ct_state", "ipv4_addr,ipv6_addr":
		return true
	}
	return false
}

// SetID 生成集合的稳定标识。
func SetID(family, table, name string) string {
	if table == "" {
		return name
	}
	return family + ":" + table + ":" + name
}

// RuleID 生成规则的稳定标识。
func RuleID(family, table, chain, handle string) string {
	return family + ":" + table + ":" + chain + ":" + handle
}
