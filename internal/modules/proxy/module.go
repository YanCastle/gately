package proxy

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/fwopen"
	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/iplist"
	"github.com/wangwanjie/gately/internal/knockgate"
	"github.com/wangwanjie/gately/internal/l4proxy"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// Module 是正向代理模块。
type Module struct {
	mu      sync.Mutex
	store   *config.Store
	logs    *logbuf.Buffer
	cfg     fileConfig
	ctx     context.Context
	runners map[string]*runner
	// errors 记录规则级启动错误（规则 key -> 错误信息）
	errors map[string]string
	// fw 管理各规则的自动放行防火墙
	fw *fwopen.Group
	// routes 为当前生效的分流规则，热更新时原子替换；routeStats 按规则 key 沿用统计
	routes     *routeSelector
	routeStats map[string]*routeStat
}

// New 创建模块实例。
func New() *Module {
	return &Module{
		runners:    map[string]*runner{},
		errors:     map[string]string{},
		fw:         fwopen.NewGroup("px"),
		routes:     newRouteSelector(),
		routeStats: map[string]*routeStat{},
	}
}

// ID 实现 module.Module。
func (m *Module) ID() string { return ID }

// Title 实现 module.Module。
func (m *Module) Title() string { return "正向代理" }

// Init 实现 module.Module。
func (m *Module) Init(env module.Env) error {
	m.store = env.Store
	m.logs = env.Logs
	m.cfg = fileConfig{Settings: defaultSettings()}
	if _, err := m.store.Load(ID, &m.cfg); err != nil {
		return err
	}
	m.cfg.Settings.normalize()
	// 模块启动前先登记一次，敲门规则与 IP 列表页即可看到引用
	m.publishKnockLocked()
	m.publishRoutesLocked()
	return nil
}

// Start 实现 module.Module。
func (m *Module) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	if !m.cfg.Settings.Enable {
		m.logs.Add(logbuf.LevelInfo, "", "正向代理模块已禁用")
		return nil
	}
	for _, rule := range m.cfg.Rules {
		if rule.Enable {
			m.startRuleLocked(rule)
		}
	}
	return nil
}

// Stop 实现 module.Module。
func (m *Module) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.runners {
		m.stopRuleLocked(key)
	}
	m.fw.ClearAll()
	knockgate.Default.SetSPAPorts(ID, nil)
	return nil
}

func (m *Module) startRuleLocked(rule Rule) {
	if m.ctx == nil {
		return
	}
	r := newRunner(rule, m.cfg.Settings, m.logs.Logger(ruleLabel(rule)), m.routes)
	if err := r.start(m.ctx); err != nil {
		m.errors[rule.Key] = err.Error()
		m.fw.Want(rule.Key, nil, nil)
		return
	}
	delete(m.errors, rule.Key)
	m.runners[rule.Key] = r
	m.syncFirewallLocked(rule, r)
}

func (m *Module) stopRuleLocked(key string) {
	if r, ok := m.runners[key]; ok {
		r.stop()
		delete(m.runners, key)
		r.log.Infof("已停止")
	}
	delete(m.errors, key)
	m.fw.Want(key, nil, nil)
}

// restartLocked 按当前配置重启一条规则：监听参数（地址、端口、连接上限）变化后需要重新监听，
// 已建立的连接会断开。规则不存在或已禁用时只停止。
func (m *Module) restartLocked(key string) {
	m.stopRuleLocked(key)
	if !m.cfg.Settings.Enable {
		return
	}
	for _, rule := range m.cfg.Rules {
		if rule.Key == key && rule.Enable {
			m.startRuleLocked(rule)
		}
	}
}

func (m *Module) saveLocked() error {
	return m.store.Save(ID, m.cfg)
}

func (m *Module) syncFirewallLocked(rule Rule, r *runner) {
	if !rule.AutoFirewall {
		m.fw.Want(rule.Key, nil, nil)
		return
	}
	m.fw.Want(rule.Key, r.firewallPorts(), r.log)
}

// publishKnockLocked 登记各规则引用的敲门规则与接收 TCP 敲门报文的端口，供端口敲门模块展示引用、
// 阻止删除仍被引用的规则，并把接收敲门报文的端口排除在防火墙拦截之外。调用方持有 mu（或处于 Init）。
func (m *Module) publishKnockLocked() {
	iplist.PublishUsers(ID, m.cfg.Rules, func(r *Rule) (*iplist.Access, string) {
		return &r.Access, ID + " / " + ruleLabel(*r)
	})
	knockgate.Default.SetSPAPorts(ID, m.spaPortsLocked())
}

// spaPortsLocked 返回启用的规则中开启 SPAPort 的监听端口。
func (m *Module) spaPortsLocked() []int {
	if !m.cfg.Settings.Enable {
		return nil
	}
	var out []int
	for _, r := range m.cfg.Rules {
		if !r.Enable || !r.SPAPort {
			continue
		}
		ports, err := l4proxy.ParsePorts(r.ListenPorts)
		if err != nil {
			continue
		}
		out = append(out, ports...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// checkRule 做依赖其他配置的校验：敲门的端口冲突、同一端口被多条规则重复监听等。
// 由 crud.Check 在持锁状态下调用。
func (m *Module) checkRule(r *Rule) error {
	if err := r.Access.CheckSets(); err != nil {
		return err
	}
	if !r.Enable {
		return nil
	}
	ports, err := l4proxy.ParsePorts(r.ListenPorts)
	if err != nil {
		return err
	}
	if r.SPAPort {
		for _, p := range ports {
			if knockgate.Default.Protected("tcp", p) {
				return fmt.Errorf("端口 %d 已被端口敲门模块的防火墙拦截，不能再接收 TCP 敲门报文；请改用敲门模块的 UDP 端口，或关闭该规则对 tcp/%d 的拦截", p, p)
			}
		}
	}
	for _, other := range m.cfg.Rules {
		if other.Key == r.Key || !other.Enable {
			continue
		}
		// 监听地址都为空（全部地址）或完全相同时才可能抢同一个端口
		if other.ListenAddress != r.ListenAddress {
			continue
		}
		otherPorts, err := l4proxy.ParsePorts(other.ListenPorts)
		if err != nil {
			continue
		}
		for _, p := range ports {
			if slices.Contains(otherPorts, p) {
				return fmt.Errorf("端口 %d 已被规则「%s」监听", p, ruleLabel(other))
			}
		}
	}
	return nil
}

func ruleLabel(r Rule) string {
	if r.Name != "" {
		return r.Name
	}
	if r.ListenPorts != "" {
		return r.ListenPorts
	}
	return r.Key
}

// RuleView 是带运行状态的规则，用于 API 输出。
type RuleView struct {
	Rule
	Running bool          `json:"running"`
	Error   string        `json:"error,omitempty"`
	Details []string      `json:"details,omitempty"`
	Stats   StatsSnapshot `json:"stats"`
	// Firewall 为自动放行防火墙的结果说明，未开启或规则未运行时为空
	Firewall string `json:"firewall,omitempty"`
	// FirewallFailed 表示自动放行有端口放行失败（例如没有权限）
	FirewallFailed bool `json:"firewallFailed,omitempty"`
	// Anonymous 表示规则没有任何认证与来源限制，对任何能连上监听端口的来源开放
	Anonymous bool `json:"anonymous,omitempty"`
}

func (m *Module) viewLocked(rule Rule) RuleView {
	rule = maskedRule(rule)
	v := RuleView{Rule: rule, Error: m.errors[rule.Key], Anonymous: anonymous(rule)}
	if r, ok := m.runners[rule.Key]; ok {
		v.Running = true
		v.Stats = r.snapshot()
		v.Details = r.listenErrors
		if rule.AutoFirewall {
			v.Firewall = m.fw.Status(rule.Key)
			v.FirewallFailed = m.fw.Failed(rule.Key)
			if v.Firewall == "" && fwopen.IsLoopback(rule.ListenAddress) {
				v.Firewall = fwopen.LoopbackNote
			}
		}
	}
	return v
}

// anonymous 判断规则是否对任何来源开放：没有账号、没有名单、不要求敲门。
func anonymous(r Rule) bool {
	return len(r.Users) == 0 && r.IPMode == iplist.ModeOff && r.Knock == "" &&
		len(r.IPDenyList) == 0 && len(r.IPDenySets) == 0
}

// Routes 实现 module.Module。
func (m *Module) Routes(r module.Router) {
	rules := &crud.Collection[Rule]{
		Mu:          &m.mu,
		Items:       &m.cfg.Rules,
		Save:        m.saveLocked,
		Key:         func(x *Rule) *string { return &x.Key },
		Enabled:     func(x *Rule) *bool { return &x.Enable },
		Group:       func(x *Rule) *string { return &x.Group },
		Validate:    func(x *Rule) error { return x.Validate() },
		Check:       m.checkRule,
		CheckEnable: m.checkRule,
		Merge:       func(old, updated *Rule) { mergeUsers(old, updated) },
		Copy:        func(src, dst *Rule) { copyUsers(src, dst) },
		View:        func(x *Rule) any { return m.viewLocked(*x) },
		Changed: func(key string) {
			m.publishKnockLocked()
			m.restartLocked(key)
		},
		Removed: func(key string) {
			m.publishKnockLocked()
			m.restartLocked(key)
		},
	}
	rules.Register(r, "/rules")

	routes := &crud.Collection[Route]{
		Mu:       &m.mu,
		Items:    &m.cfg.Routes,
		Save:     m.saveLocked,
		Key:      func(x *Route) *string { return &x.Key },
		Enabled:  func(x *Route) *bool { return &x.Enable },
		Validate: func(x *Route) error { return x.Validate() },
		Check:    m.checkRoute,
		Merge:    func(old, updated *Route) { keepRoutePass(old, updated) },
		Copy:     func(src, dst *Route) { keepRoutePass(src, dst) },
		View:     func(x *Route) any { return m.routeViewLocked(*x) },
		Changed:  func(string) { m.publishRoutesLocked() },
		Removed:  func(string) { m.publishRoutesLocked() },
	}
	routes.Register(r, "/routes")

	r.HandleFunc("GET /settings", m.handleGetSettings)
	r.HandleFunc("PUT /settings", m.handlePutSettings)
	module.DocOf(r, "GET /settings", module.Doc{Summary: "读取正向代理设置", Resp: &Settings{}})
	module.DocOf(r, "PUT /settings", module.Doc{Summary: "保存正向代理设置", Req: &Settings{}, Resp: &Settings{}})
}

// publishRoutesLocked 重新编译分流规则；监听器无需重启，新连接立即使用新规则。
func (m *Module) publishRoutesLocked() {
	table, stats := compileRoutes(m.cfg.Routes, m.routeStats)
	m.routeStats = stats
	m.routes.table.Store(table)
}

func (m *Module) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	httpx.OK(w, m.cfg.Settings)
}

func (m *Module) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var s Settings
	if err := httpx.ReadJSON(r, &s); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	s.normalize()
	if err := s.validate(); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.cfg.Settings
	m.cfg.Settings = s
	if err := m.saveLocked(); err != nil {
		m.cfg.Settings = old
		httpx.Error(w, http.StatusInternalServerError, "保存失败: %v", err)
		return
	}
	// 模块开关可能变化：重新发布接收敲门报文的端口
	m.publishKnockLocked()
	// 全局参数影响所有规则：逐条重启使新的上限与超时生效
	for _, rule := range m.cfg.Rules {
		m.restartLocked(rule.Key)
	}
	httpx.OK(w, s)
}

// LogSources 实现 module.LogSourcer。
func (m *Module) LogSources() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.cfg.Rules))
	for _, r := range m.cfg.Rules {
		out = append(out, ruleLabel(r))
	}
	return out
}

// String 便于日志与测试输出。
func (m *Module) String() string {
	return strings.Join([]string{ID, fmt.Sprint(len(m.cfg.Rules))}, "/")
}
