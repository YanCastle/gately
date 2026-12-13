package observe

import (
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/events"
)

// waitSecurityCounts 等待异步投递的安全事件累加到期望值。
func waitSecurityCounts(t *testing.T, s *securitySource, want map[securityKey]int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		ok := true
		for key, n := range want {
			if s.counts[key] < n {
				ok = false
				break
			}
		}
		s.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("等待安全事件计数超时: want=%+v", want)
}

func TestSecuritySourceAggregateAndClear(t *testing.T) {
	s := newSecuritySource()
	s.Start()
	defer s.Stop()

	events.Publish(events.Event{Type: events.WAFBlocked, Level: events.LevelWarn, Source: "waf"})
	events.Publish(events.Event{Type: events.WAFBlocked, Level: events.LevelWarn, Source: "waf"})
	events.Publish(events.Event{Type: events.WAFBlocked, Level: events.LevelWarn, Source: "edge"})
	events.Publish(events.Event{Type: events.AuthFailed, Level: events.LevelWarn}) // 无来源模块，行里不写 source
	events.Publish(events.Event{Type: events.DDNSChanged, Level: events.LevelInfo, Source: "ddns"})

	want := map[securityKey]int64{
		{Type: events.WAFBlocked, Level: events.LevelWarn, Source: "waf"}:  2,
		{Type: events.WAFBlocked, Level: events.LevelWarn, Source: "edge"}: 1,
		{Type: events.AuthFailed, Level: events.LevelWarn}:                 1,
	}
	waitSecurityCounts(t, s, want)

	samples := s.Collect(1000)
	if len(samples) != len(want) {
		t.Fatalf("聚合行数不符: got=%d want=%d samples=%+v", len(samples), len(want), samples)
	}
	got := make(map[securityKey]int64, len(samples))
	for _, sample := range samples {
		if sample.Kind != KindSecurity {
			t.Fatalf("类别错误: got=%q want=%q", sample.Kind, KindSecurity)
		}
		row := sample.Row
		if row["kind"] != "event" {
			t.Fatalf("kind 错误: %v", row["kind"])
		}
		if row["_timestamp"] != int64(1000) {
			t.Fatalf("_timestamp 错误: %v", row["_timestamp"])
		}
		typ, _ := row["type"].(string)
		level, _ := row["level"].(string)
		source, _ := row["source"].(string)
		count, ok := row["count"].(int64)
		if !ok {
			t.Fatalf("count 类型错误: %T", row["count"])
		}
		got[securityKey{Type: typ, Level: level, Source: source}] = count
	}
	for key, n := range want {
		if got[key] != n {
			t.Fatalf("count 不符: key=%+v got=%d want=%d all=%+v", key, got[key], n, got)
		}
	}
	if _, exists := got[securityKey{Type: events.DDNSChanged, Level: events.LevelInfo, Source: "ddns"}]; exists {
		t.Fatal("非安全事件不应进入聚合")
	}
	if more := s.Collect(1001); len(more) != 0 {
		t.Fatalf("Collect 后未清零: %+v", more)
	}
}

func TestSecuritySourceLifecycle(t *testing.T) {
	s := newSecuritySource()
	s.Start()
	s.Start() // 幂等：重复 Start 不应重复订阅

	event := events.Event{Type: events.GuardBanned, Level: events.LevelWarn, Source: "guard"}
	events.Publish(event)
	key := securityKey{Type: event.Type, Level: event.Level, Source: event.Source}
	waitSecurityCounts(t, s, map[securityKey]int64{key: 1})
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	n := s.counts[key]
	s.mu.Unlock()
	if n != 1 {
		t.Fatalf("重复 Start 导致重复计数: got=%d want=1", n)
	}
	if got := s.Collect(2000); len(got) != 1 {
		t.Fatalf("首轮聚合失败: %+v", got)
	}

	s.Stop()
	events.Publish(event)
	time.Sleep(50 * time.Millisecond)
	if got := s.Collect(2001); len(got) != 0 {
		t.Fatalf("Stop 后仍收到事件: %+v", got)
	}

	s.Start() // Stop 后可恢复
	events.Publish(event)
	waitSecurityCounts(t, s, map[securityKey]int64{key: 1})
	if got := s.Collect(2002); len(got) != 1 {
		t.Fatalf("恢复订阅后聚合失败: %+v", got)
	}
	s.Stop()
}
