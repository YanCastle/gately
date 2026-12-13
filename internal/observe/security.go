package observe

import (
	"sort"
	"sync"

	"github.com/wangwanjie/gately/internal/events"
)

// securityEventTypes 列出写入安全流关心的事件类型（取自 internal/events）：
// WAFBlocked（WAF 拦截）、AuthFailed / FileAuthFailed（认证与文件服务登录失败）、
// AuthBanned / AuthFlood（认证封禁、疑似分布式爆破）、GuardBanned（入侵防护封禁）、
// KnockOpened / KnockFailed（端口敲门成功与拒绝）、LoginNewIP（后台新地址登录）、
// AuditAccess（访问敏感内容）、SystemSecurity（安全更新）。
// 其中 AuthBanned 与 GuardBanned 是 events 包现有的 Ban 相关类型；events 包没有 Unban 类型，故不新增。
// 其它事件（如 DDNSChanged、BackupDone、NotifyTest 等）不进入安全指标。
var securityEventTypes = map[string]bool{
	events.WAFBlocked:     true,
	events.AuthFailed:     true,
	events.FileAuthFailed: true,
	events.AuthBanned:     true,
	events.AuthFlood:      true,
	events.GuardBanned:    true,
	events.KnockOpened:    true,
	events.KnockFailed:    true,
	events.LoginNewIP:     true,
	events.AuditAccess:    true,
	events.SystemSecurity: true,
}

// securityKey 是安全事件的聚合维度：类型、级别、来源模块。
type securityKey struct {
	Type   string
	Level  string
	Source string
}

// securitySource 从事件总线统计安全事件，只保留每个采集周期内的聚合计数，不保存原始事件。
type securitySource struct {
	mu     sync.Mutex
	counts map[securityKey]int64
	active bool
	cancel func()
}

// init 注册数据源，采集器启动时会自动包含安全事件源。
func init() { Register(newSecuritySource()) }

func newSecuritySource() *securitySource {
	return &securitySource{counts: make(map[securityKey]int64)}
}

func (s *securitySource) Name() string { return KindSecurity }

// Start 订阅默认事件总线；重复调用不会重复订阅。
func (s *securitySource) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		return
	}
	s.active = true
	s.cancel = events.Subscribe(s.onEvent)
}

// Stop 退订事件总线；Stop 后再次调用 Start 可恢复订阅。
func (s *securitySource) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.active = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// onEvent 只累加关心的事件计数，handler 可能在任意协程执行。
func (s *securitySource) onEvent(e events.Event) {
	if !securityEventTypes[e.Type] {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return
	}
	if s.counts == nil {
		s.counts = make(map[securityKey]int64)
	}
	s.counts[securityKey{Type: e.Type, Level: e.Level, Source: e.Source}]++
}

// Collect 返回本周期聚合行并清零计数；按类型、级别、来源排序，保证输出稳定。
func (s *securitySource) Collect(ts int64) []Sample {
	s.mu.Lock()
	counts := s.counts
	if len(counts) == 0 {
		s.mu.Unlock()
		return nil
	}
	s.counts = make(map[securityKey]int64, len(counts))
	s.mu.Unlock()

	keys := make([]securityKey, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Level != b.Level {
			return a.Level < b.Level
		}
		return a.Source < b.Source
	})

	out := make([]Sample, 0, len(keys))
	for _, key := range keys {
		row := Row{
			"kind":       "event",
			"type":       key.Type,
			"level":      key.Level,
			"count":      counts[key],
			"_timestamp": ts,
		}
		if key.Source != "" {
			row["source"] = key.Source
		}
		out = append(out, Sample{Kind: KindSecurity, Row: row})
	}
	return out
}
