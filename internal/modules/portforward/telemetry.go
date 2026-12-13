package portforward

import (
	"sort"
	"strings"
	"sync"

	"github.com/wangwanjie/gately/internal/observe"
)

// ruleTelemetrySnapshot 是采集时读到的规则累计值快照。统计字段均为副本，
// 采集结束后不再引用热更新中的规则表；协议与规则名称来自当前生效的 route。
type ruleTelemetrySnapshot struct {
	Key      string
	RuleName string
	Protocol string
	Active   int64
	Total    int64
	BytesIn  int64
	BytesOut int64
}

// ruleTelemetryCounters 保存上一轮采集到的累计值，用于计算本轮增量。
type ruleTelemetryCounters struct {
	Total    int64
	BytesIn  int64
	BytesOut int64
}

// telemetrySource 按规则导出端口转发的连接数与流量增量。
// 首次见到某条规则时只建立基线，避免把启动前或进程历史累计值当作本轮增量。
type telemetrySource struct {
	mu       sync.Mutex
	snapshot func() []ruleTelemetrySnapshot
	prev     map[string]ruleTelemetryCounters
}

// newTelemetrySource 创建端口转发数据源。
func newTelemetrySource(m *Module) *telemetrySource {
	return &telemetrySource{snapshot: m.ruleTelemetrySnapshots, prev: map[string]ruleTelemetryCounters{}}
}

// Name 实现 observe.Source。
func (s *telemetrySource) Name() string { return "portforward-rules" }

// registerTelemetry 在模块 Init 末尾注册端口转发数据源。
func registerTelemetry(m *Module) { observe.Register(newTelemetrySource(m)) }

// ruleTelemetrySnapshots 读取全部运行中规则的累计统计。
// 只在模块锁下收集 runner 指针，随后用原子计数与只读 route 读取字段，不阻塞转发路径。
func (m *Module) ruleTelemetrySnapshots() []ruleTelemetrySnapshot {
	m.mu.Lock()
	keys := make([]string, 0, len(m.runners))
	for k := range m.runners {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	runners := make([]*runner, 0, len(keys))
	for _, k := range keys {
		runners = append(runners, m.runners[k])
	}
	m.mu.Unlock()
	out := make([]ruleTelemetrySnapshot, 0, len(runners))
	for _, runner := range runners {
		route := runner.current()
		if route == nil {
			continue
		}
		stat := runner.stats
		if stat == nil {
			continue
		}
		out = append(out, ruleTelemetrySnapshot{
			Key:      route.rule.Key,
			RuleName: ruleLabel(route.rule),
			Protocol: protocolsLabel(route.rule.Protocols),
			Active:   stat.ActiveConns.Load(),
			Total:    stat.TotalConns.Load(),
			BytesIn:  stat.BytesIn.Load(),
			BytesOut: stat.BytesOut.Load(),
		})
	}
	return out
}

// protocolsLabel 把规则的协议列表归一化为 tcp、udp 或 tcp+udp。
// tcp4/tcp6 与 udp4/udp6 只是 IP 版本，这里按传输协议合并；两个协议都有时输出 tcp+udp。
func protocolsLabel(protocols []string) string {
	var hasTCP, hasUDP bool
	for _, p := range protocols {
		switch {
		case strings.HasPrefix(p, "tcp"):
			hasTCP = true
		case strings.HasPrefix(p, "udp"):
			hasUDP = true
		}
	}
	switch {
	case hasTCP && hasUDP:
		return "tcp+udp"
	case hasTCP:
		return "tcp"
	case hasUDP:
		return "udp"
	default:
		return ""
	}
}

// Collect 实现 observe.Source：返回本轮相对上轮的增量，首轮只记基线。
func (s *telemetrySource) Collect(_ int64) []observe.Sample {
	snaps := s.snapshot()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool, len(snaps))
	out := make([]observe.Sample, 0, len(snaps))
	for _, snap := range snaps {
		seen[snap.Key] = true
		cur := ruleTelemetryCounters{Total: snap.Total, BytesIn: snap.BytesIn, BytesOut: snap.BytesOut}
		prev, ok := s.prev[snap.Key]
		if !ok {
			// 新规则先建立基线，历史累计值不写入
			s.prev[snap.Key] = cur
			continue
		}
		row := observe.Row{
			"kind":         "rule",
			"rule":         snap.RuleName,
			"protocol":     snap.Protocol,
			"active_conns": snap.Active,
			"total_conns":  counterDelta(cur.Total, prev.Total),
			"bytes_in":     counterDelta(cur.BytesIn, prev.BytesIn),
			"bytes_out":    counterDelta(cur.BytesOut, prev.BytesOut),
		}
		s.prev[snap.Key] = cur
		out = append(out, observe.Sample{Kind: observe.KindPortForward, Row: row})
	}
	// 规则删除或停止后清理基线，避免基线无限增长
	for key := range s.prev {
		if !seen[key] {
			delete(s.prev, key)
		}
	}
	return out
}

// counterDelta 计算累计计数差值，统计重置时按 0 处理。
func counterDelta(cur, prev int64) int64 {
	if cur <= prev {
		return 0
	}
	return cur - prev
}
