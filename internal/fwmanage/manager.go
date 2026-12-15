package fwmanage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wangwanjie/gately/internal/demo"
)

// ProbeResult 是后端探测结果。
type ProbeResult struct {
	// Backend 为后端类型，探测成功时填写。
	Backend   string
	Version   string
	Available bool
	Writable  bool
	Reason    string
	Error     string
}

// factory 是一个后端的注册项。probe 只做开销很小的检查（一条查询命令或一次文件读取），
// new 只在 probe 报告可用时调用。
type factory struct {
	kind  string
	probe func(ctx context.Context, d Deps) ProbeResult
	new   func(d Deps) Backend
}

// factories 按优先级排列：fw4 最具体（OpenWrt 用 UCI 管理，运行时规则由它生成），
// 其次是 nftables，最后是 iptables。各后端在自己的文件中 init 注册。
var factories []factory

// registerBackend 由后端文件在 init 中调用，按调用顺序决定优先级，因此注册顺序由文件名决定；
// 为避免依赖文件顺序，优先级在 probe 时统一排序（见 priority）。
func registerBackend(f factory) { factories = append(factories, f) }

// priority 返回后端优先级，数字小的优先。
func priority(kind string) int {
	switch kind {
	case BackendFW4:
		return 0
	case BackendNFT:
		return 1
	case BackendIPT:
		return 2
	}
	return 9
}

// detectTTL 是探测结果的有效期：命令可能在程序运行期间安装或卸载，过期后重新探测。
var detectTTL = 30 * time.Second

// Manager 选择可用的防火墙后端并串行化全部操作。
type Manager struct {
	deps Deps

	mu       sync.Mutex
	be       Backend
	probe    ProbeResult
	backends []BackendInfo
	at       time.Time
}

// NewManager 创建管理器，首次使用时探测后端。
func NewManager(deps Deps) *Manager {
	if deps.Exec == nil || deps.FS == nil {
		deps = DefaultDeps()
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &Manager{deps: deps}
}

// Deps 返回管理器使用的依赖，供后端在测试中复用。
func (m *Manager) Deps() Deps { return m.deps }

// Kind 返回当前后端类型，未探测时返回空串。
func (m *Manager) Kind() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.probe.kind()
}

// kind 是 ProbeResult 的辅助方法。
func (p ProbeResult) kind() string { return p.Backend }

// Refresh 强制重新探测后端。
func (m *Manager) Refresh(ctx context.Context) {
	m.mu.Lock()
	m.at = time.Time{}
	m.mu.Unlock()
	m.ensure(ctx)
}

// ensure 在缓存过期时重新探测。
func (m *Manager) ensure(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.detectLocked(ctx)
}

func (m *Manager) detectLocked(ctx context.Context) {
	if m.at.IsZero() || m.deps.Now().Sub(m.at) > detectTTL {
		m.detectNowLocked(ctx)
	}
}

func (m *Manager) detectNowLocked(ctx context.Context) {
	m.be = nil
	m.probe = ProbeResult{Backend: BackendNone, Reason: "missing"}
	m.backends = nil
	m.at = m.deps.Now()
	sorted := make([]factory, len(factories))
	copy(sorted, factories)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && priority(sorted[j].kind) < priority(sorted[j-1].kind); j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	for _, f := range sorted {
		p := f.probe(ctx, m.deps)
		m.backends = append(m.backends, BackendInfo{Kind: f.kind, Version: p.Version, Available: p.Available, Writable: p.Writable, Error: p.Error})
		if m.be != nil || !p.Available {
			continue
		}
		m.be = f.new(m.deps)
		p.Backend = f.kind
		m.probe = p
	}
	if m.be == nil {
		if len(m.backends) == 0 {
			m.probe.Error = "没有找到 nft、fw4 或 iptables 命令"
		}
	}
}

// Status 返回后端状态。
func (m *Manager) Status(ctx context.Context) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.detectLocked(ctx)
	s := Status{
		Backend:   m.probe.Backend,
		Version:   m.probe.Version,
		Available: m.probe.Available,
		Writable:  m.probe.Writable,
		Reason:    m.probe.Reason,
		Error:     m.probe.Error,
		Backends:  append([]BackendInfo(nil), m.backends...),
		CheckedAt: m.at,
	}
	if s.Backend == "" {
		s.Backend = BackendNone
	}
	if m.be != nil {
		s.PersistHint = persistHint(m.probe.Backend)
	}
	if demo.Enabled() {
		s.Writable = false
		s.Reason = "demo"
		s.Error = demo.Message
	}
	return s
}

// persistHint 返回各后端保存规则的方式说明。
func persistHint(kind string) string {
	switch kind {
	case BackendNFT:
		return "nft list ruleset > /etc/nftables.conf"
	case BackendIPT:
		return "iptables-save > /etc/iptables/rules.v4"
	case BackendFW4:
		return "uci commit firewall && fw4 reload"
	}
	return ""
}

// backend 返回当前后端，没有可用后端时返回 ErrUnsupported。
func (m *Manager) backend(ctx context.Context) (Backend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.detectLocked(ctx)
	if m.be == nil {
		if m.probe.Error != "" {
			return nil, fmt.Errorf("%w: %s", ErrUnsupported, m.probe.Error)
		}
		return nil, ErrUnsupported
	}
	return m.be, nil
}

// writableBackend 返回可写后端，演示模式或没有权限时返回 ErrReadOnly。
func (m *Manager) writableBackend(ctx context.Context) (Backend, error) {
	if err := demoGuard(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.detectLocked(ctx)
	be, writable, reason := m.be, m.probe.Writable, m.probe.Reason
	m.mu.Unlock()
	if be == nil {
		return nil, ErrUnsupported
	}
	if !writable {
		if reason == "permission" {
			return nil, fmt.Errorf("%w: %s", ErrReadOnly, PermissionHint)
		}
		return nil, ErrReadOnly
	}
	return be, nil
}

// Snapshot 读取完整规则快照。
func (m *Manager) Snapshot(ctx context.Context) (*Snapshot, error) {
	be, err := m.backend(ctx)
	if err != nil {
		return nil, err
	}
	snap, err := be.Snapshot(ctx)
	if err != nil {
		m.noteError(err)
		return nil, err
	}
	m.mu.Lock()
	if m.probe.Version == "" {
		m.probe.Version = snap.Version
	}
	if snap.Version != "" {
		m.probe.Version = snap.Version
	}
	m.mu.Unlock()
	return snap, nil
}

// noteError 在读取遇到权限问题时把后端标记为只读，界面据此隐藏编辑入口。
func (m *Manager) noteError(err error) {
	if !IsPermission(err) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probe.Writable = false
	m.probe.Reason = "permission"
	m.probe.Error = PermissionHint
}

// AddRule 写入规则。
func (m *Manager) AddRule(ctx context.Context, spec RuleSpec) (*Rule, error) {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return nil, err
	}
	if err := spec.Normalize(); err != nil {
		return nil, err
	}
	return be.AddRule(ctx, spec)
}

// UpdateRule 替换规则。
func (m *Manager) UpdateRule(ctx context.Context, ref RuleRef, spec RuleSpec) (*Rule, error) {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return nil, err
	}
	if err := spec.Normalize(); err != nil {
		return nil, err
	}
	return be.UpdateRule(ctx, ref, spec)
}

// DeleteRule 删除规则。
func (m *Manager) DeleteRule(ctx context.Context, ref RuleRef) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	return be.DeleteRule(ctx, ref)
}

// MoveRule 移动规则位置。
func (m *Manager) MoveRule(ctx context.Context, ref RuleRef, pos int) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	if pos < 1 {
		return fmt.Errorf("%w: 位置必须从 1 开始", ErrInvalid)
	}
	return be.MoveRule(ctx, ref, pos)
}

// CreateSet 创建集合。
func (m *Manager) CreateSet(ctx context.Context, spec SetSpec) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	if err := normalizeSet(&spec, true); err != nil {
		return err
	}
	return be.CreateSet(ctx, spec)
}

// UpdateSet 修改集合。
func (m *Manager) UpdateSet(ctx context.Context, ref SetRef, spec SetSpec) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	if err := normalizeSet(&spec, false); err != nil {
		return err
	}
	return be.UpdateSet(ctx, ref, spec)
}

// DeleteSet 删除集合。
func (m *Manager) DeleteSet(ctx context.Context, ref SetRef) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	return be.DeleteSet(ctx, ref)
}

// AddSetMembers 向集合添加元素。
func (m *Manager) AddSetMembers(ctx context.Context, ref SetRef, members []SetMember) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return fmt.Errorf("%w: 元素不能为空", ErrInvalid)
	}
	return be.AddSetMembers(ctx, ref, members)
}

// DelSetMembers 从集合删除元素。
func (m *Manager) DelSetMembers(ctx context.Context, ref SetRef, members []string) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return fmt.Errorf("%w: 元素不能为空", ErrInvalid)
	}
	return be.DelSetMembers(ctx, ref, members)
}

// FlushSet 清空集合。
func (m *Manager) FlushSet(ctx context.Context, ref SetRef) error {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return err
	}
	return be.FlushSet(ctx, ref)
}

// Persist 把规则保存为开机生效的配置。
func (m *Manager) Persist(ctx context.Context) (string, error) {
	be, err := m.writableBackend(ctx)
	if err != nil {
		return "", err
	}
	return be.Persist(ctx)
}

// normalizeSet 校验集合并补全默认值。
func normalizeSet(spec *SetSpec, create bool) error {
	spec.Family = strings.ToLower(strings.TrimSpace(spec.Family))
	if spec.Family == "" {
		spec.Family = FamilyINET
	}
	if !ValidFamily(spec.Family) {
		return fmt.Errorf("%w: 地址族 %q 不支持", ErrInvalid, spec.Family)
	}
	spec.Name = strings.TrimSpace(spec.Name)
	if !safeName.MatchString(spec.Name) {
		return fmt.Errorf("%w: 集合名 %q 不合法", ErrInvalid, spec.Name)
	}
	spec.Table = strings.TrimSpace(spec.Table)
	if spec.Table != "" && !safeName.MatchString(spec.Table) {
		return fmt.Errorf("%w: 表名 %q 不合法", ErrInvalid, spec.Table)
	}
	if create {
		spec.Type = strings.ToLower(strings.TrimSpace(spec.Type))
		if spec.Type == "" {
			switch spec.Family {
			case FamilyIP6:
				spec.Type = "ipv6_addr"
			case FamilyINET:
				spec.Type = "ipv4_addr,ipv6_addr"
			default:
				spec.Type = "ipv4_addr"
			}
		}
		if !ValidSetType(spec.Type) {
			return fmt.Errorf("%w: 集合类型 %q 不支持", ErrInvalid, spec.Type)
		}
	}
	if spec.Timeout < 0 || spec.MaxElem < 0 {
		return fmt.Errorf("%w: 超时与上限不能为负数", ErrInvalid)
	}
	spec.Comment = CleanText(spec.Comment)
	var members []string
	for _, m := range spec.Members {
		if m = strings.TrimSpace(m); m != "" {
			members = append(members, m)
		}
	}
	spec.Members = members
	return nil
}

// IsReadOnly 判断错误是否表示只读或不可用。
func IsReadOnly(err error) bool {
	return errors.Is(err, ErrReadOnly) || errors.Is(err, ErrUnsupported)
}
