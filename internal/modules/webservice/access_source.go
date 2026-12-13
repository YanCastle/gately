package webservice

import (
	"sort"
	"sync"

	"github.com/wangwanjie/gately/internal/observe"
)

// siteAccessSnapshot 是采集时从站点处理器读到的累计值。字段都是副本，
// 采集结束后不再引用热更新中的站点表。
type siteAccessSnapshot struct {
	// Key 为“监听 key/站点 key”，作为增量基线的稳定标识
	Key      string
	Listener string
	SiteKey  string
	// SiteName 为面向人的站点名称，空名称时沿用 siteLabel 的回退规则
	SiteName string
	Domains  []string
	// Requests 为到达的请求累计数（含进行中），Bytes 为响应字节累计值
	Requests int64
	Bytes    int64
	// Status 为 1xx~5xx 的响应累计数，只用到 2~5
	Status [6]int64
	// LatCount 与 LatSumMS 为首字节延迟的累计样本数与耗时总和（毫秒）
	LatCount uint64
	LatSumMS float64
}

// siteAccessCounters 保存上一轮采集到的累计值，用于计算本轮增量。
type siteAccessCounters struct {
	Requests int64
	Bytes    int64
	Status   [6]int64
	LatCount uint64
	LatSumMS float64
}

// accessSource 按站点导出访问增量：覆盖全部运行中的站点（含默认站点），
// 不依赖站点是否开启计费日志。首次见到某个站点时只建立基线，避免把历史累计值当作增量。
type accessSource struct {
	mu       sync.Mutex
	snapshot func() []siteAccessSnapshot
	prev     map[string]siteAccessCounters
}

// newAccessSource 创建站点访问数据源。
func newAccessSource(m *Module) *accessSource {
	return &accessSource{snapshot: m.siteAccessSnapshots, prev: map[string]siteAccessCounters{}}
}

// Name 实现 observe.Source。
func (s *accessSource) Name() string { return "web-access" }

// registerAccessTelemetry 在模块 Init 末尾注册访问数据源。
func registerAccessTelemetry(m *Module) { observe.Register(newAccessSource(m)) }

// siteAccessSnapshots 读取全部运行中站点的累计统计。
// 只在模块锁下收集处理器指针，随后用各统计对象自己的锁读取，不阻塞请求路径。
func (m *Module) siteAccessSnapshots() []siteAccessSnapshot {
	type item struct {
		listener string
		h        *siteHandler
	}
	m.mu.Lock()
	var items []item
	for lk, run := range m.runners {
		for _, h := range run.current().all() {
			items = append(items, item{listener: lk, h: h})
		}
	}
	m.mu.Unlock()
	out := make([]siteAccessSnapshot, 0, len(items))
	for _, it := range items {
		siteKey := it.h.site.Key
		if it.h.deflt {
			siteKey = "default"
		}
		cp := siteAccessSnapshot{
			Key:      it.listener + "/" + siteKey,
			Listener: it.listener,
			SiteKey:  siteKey,
			SiteName: siteLabel(it.h.site),
			Domains:  append([]string(nil), it.h.site.Domains...),
		}
		if it.h.stats != nil {
			cp.Requests = it.h.stats.Requests.Load()
		}
		if it.h.metrics != nil {
			cp.Bytes, cp.Status = it.h.metrics.totals()
			n, sum := it.h.metrics.latencyTotals()
			for i := range n {
				cp.LatCount += n[i]
				cp.LatSumMS += sum[i]
			}
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Collect 实现 observe.Source：返回本轮相对上轮的增量，首轮只记基线。
func (s *accessSource) Collect(_ int64) []observe.Sample {
	snaps := s.snapshot()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool, len(snaps))
	out := make([]observe.Sample, 0, len(snaps))
	for _, snap := range snaps {
		seen[snap.Key] = true
		cur := countersOfAccess(snap)
		prev, ok := s.prev[snap.Key]
		if !ok {
			// 新站点先建立基线，历史累计值不写入
			s.prev[snap.Key] = cur
			continue
		}
		row := observe.Row{
			"kind":     "site",
			"listener": snap.Listener,
			"site":     snap.SiteName,
			"site_key": snap.SiteKey,
			"domains":  snap.Domains,
			"requests": accessDelta(cur.Requests, prev.Requests),
			"bytes":    accessDelta(cur.Bytes, prev.Bytes),
			"s2xx":     accessDelta(cur.Status[2], prev.Status[2]),
			"s3xx":     accessDelta(cur.Status[3], prev.Status[3]),
			"s4xx":     accessDelta(cur.Status[4], prev.Status[4]),
			"s5xx":     accessDelta(cur.Status[5], prev.Status[5]),
		}
		latN := accessDeltaU(cur.LatCount, prev.LatCount)
		if latN > 0 {
			row["ttfb_ms_avg"] = accessDeltaF(cur.LatSumMS, prev.LatSumMS) / float64(latN)
		}
		s.prev[snap.Key] = cur
		out = append(out, observe.Sample{Kind: observe.KindAccess, Row: row})
	}
	// 站点被删除或监听停止后清理基线，避免基线无限增长
	for key := range s.prev {
		if !seen[key] {
			delete(s.prev, key)
		}
	}
	return out
}

// countersOfAccess 把快照中与增量有关的累计值抽出来。
func countersOfAccess(s siteAccessSnapshot) siteAccessCounters {
	return siteAccessCounters{Requests: s.Requests, Bytes: s.Bytes, Status: s.Status, LatCount: s.LatCount, LatSumMS: s.LatSumMS}
}

// accessDelta 计算累计计数差值，统计重置或浮点误差导致的回退按 0 处理。
func accessDelta(cur, prev int64) int64 {
	if cur <= prev {
		return 0
	}
	return cur - prev
}

// accessDeltaU 计算无符号计数的差值。
func accessDeltaU(cur, prev uint64) uint64 {
	if cur <= prev {
		return 0
	}
	return cur - prev
}

// accessDeltaF 计算浮点累计值的差值，回退时返回 0。
func accessDeltaF(cur, prev float64) float64 {
	if cur <= prev {
		return 0
	}
	return cur - prev
}
