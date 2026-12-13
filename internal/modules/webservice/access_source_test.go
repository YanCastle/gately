package webservice

import (
	"testing"

	"github.com/wangwanjie/gately/internal/observe"
)

func TestAccessSourceCollectsDeltas(t *testing.T) {
	snaps := []siteAccessSnapshot{{
		Key:      "l1/site-a",
		Listener: "l1",
		SiteKey:  "site-a",
		SiteName: "站点 A",
		Domains:  []string{"a.test", "www.a.test"},
	}}
	snaps[0].Requests, snaps[0].Bytes = 100, 1000
	snaps[0].Status[2], snaps[0].Status[4], snaps[0].Status[5] = 60, 30, 10
	snaps[0].LatCount, snaps[0].LatSumMS = 20, 200
	s := &accessSource{snapshot: func() []siteAccessSnapshot { return clonesAccessSnaps(snaps) }, prev: map[string]siteAccessCounters{}}
	if got := s.Collect(1); len(got) != 0 {
		t.Fatalf("首轮应只建立基线，得到 %d 条", len(got))
	}
	snaps[0].Requests += 5
	snaps[0].Bytes += 500
	snaps[0].Status[2] += 3
	snaps[0].Status[4] += 2
	snaps[0].LatCount += 2
	snaps[0].LatSumMS += 40
	got := s.Collect(2)
	if len(got) != 1 || got[0].Kind != observe.KindAccess {
		t.Fatalf("增量条数或类别错误: %+v", got)
	}
	row := got[0].Row
	if row["kind"] != "site" || row["listener"] != "l1" || row["site"] != "站点 A" || row["site_key"] != "site-a" {
		t.Fatalf("标识字段错误: %+v", row)
	}
	domains, ok := row["domains"].([]string)
	if !ok || len(domains) != 2 || domains[0] != "a.test" {
		t.Fatalf("domains 错误: %#v", row["domains"])
	}
	for key, want := range map[string]int64{"requests": 5, "bytes": 500, "s2xx": 3, "s3xx": 0, "s4xx": 2, "s5xx": 0} {
		if row[key] != want {
			t.Errorf("%s = %v，期望 %d", key, row[key], want)
		}
	}
	if avg, ok := row["ttfb_ms_avg"].(float64); !ok || avg != 20 {
		t.Errorf("ttfb_ms_avg = %#v，期望 20", row["ttfb_ms_avg"])
	}
	// 没有新延迟样本时不写 ttfb_ms_avg，但仍上报一条零增量记录
	got = s.Collect(3)
	if len(got) != 1 || got[0].Row["requests"] != int64(0) {
		t.Fatalf("无新请求时应上报一条零增量，得到 %+v", got)
	}
	if v, ok := got[0].Row["ttfb_ms_avg"]; ok && v.(float64) != 0 {
		t.Fatalf("没有延迟样本时 ttfb_ms_avg 应为 0 或不写，得到 %#v", v)
	}
}

func TestAccessSourceDropsMissingSites(t *testing.T) {
	snaps := []siteAccessSnapshot{{Key: "l1/site-a", Listener: "l1", SiteKey: "site-a", SiteName: "站点 A"}}
	s := &accessSource{snapshot: func() []siteAccessSnapshot { return clonesAccessSnaps(snaps) }, prev: map[string]siteAccessCounters{}}
	s.Collect(1)
	if len(s.prev) != 1 {
		t.Fatalf("首轮应建立基线: %+v", s.prev)
	}
	snaps = nil
	s.Collect(2)
	if len(s.prev) != 0 {
		t.Fatalf("站点消失后应清理基线: %+v", s.prev)
	}
}

func TestAccessDeltaHandlesCounterReset(t *testing.T) {
	if got := accessDelta(10, 20); got != 0 {
		t.Fatalf("累计值回退时应返回 0，得到 %d", got)
	}
	if got := accessDeltaU(10, 20); got != 0 {
		t.Fatalf("无符号累计值回退时应返回 0，得到 %d", got)
	}
	if got := accessDeltaF(10, 20); got != 0 {
		t.Fatalf("浮点累计值回退时应返回 0，得到 %v", got)
	}
}

// clonesAccessSnaps 避免测试在建立基线后修改同一个快照切片时影响先前轮次。
func clonesAccessSnaps(in []siteAccessSnapshot) []siteAccessSnapshot {
	out := make([]siteAccessSnapshot, len(in))
	copy(out, in)
	for i := range out {
		out[i].Domains = append([]string(nil), in[i].Domains...)
	}
	return out
}
