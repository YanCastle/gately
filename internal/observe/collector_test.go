package observe

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/telemetry"
)

// sinkForTest 返回不指向真实服务的连接参数：测试只验证入队与计数，不启动写入器。
func sinkForTest() telemetry.SinkConfig { return telemetry.SinkConfig{URL: "http://127.0.0.1:1"} }

// fakeSource 每轮返回固定条数的记录，用于验证采集器入队与时间戳。
type fakeSource struct {
	kind  string
	calls atomic.Int64
}

func (f *fakeSource) Name() string { return "fake-" + f.kind }

func (f *fakeSource) Collect(ts int64) []Sample {
	f.calls.Add(1)
	return []Sample{{Kind: f.kind, Row: Row{"kind": "test", "value": 1}}}
}

// 采集器应把各类别的记录交给对应的写入器，并自动补 _timestamp。
func TestCollectorCollectsRegisteredSource(t *testing.T) {
	src := &fakeSource{kind: KindAccess}
	Register(src)
	defer Unregister(src.Name())

	c := New(Config{
		Sink:     sinkForTest(),
		Interval: 20 * time.Millisecond,
		Kinds:    map[string]bool{KindAccess: true},
	})
	if len(c.writers) != 1 {
		t.Fatalf("应只为启用的类别建立写入器，得到 %d", len(c.writers))
	}
	c.collect(time.Now())
	if src.calls.Load() != 1 {
		t.Fatalf("Collect 调用次数 = %d", src.calls.Load())
	}
	st := c.Status()
	if len(st.Kinds) != 1 || st.Kinds[0].Kind != KindAccess || st.Kinds[0].Stream != "gately_web_access" {
		t.Fatalf("状态 = %+v", st.Kinds)
	}
	if st.Sources == nil || st.Sources[0] != src.Name() {
		t.Fatalf("来源 = %+v", st.Sources)
	}
}

// 未启用的类别不建立写入器，也不写入。
func TestCollectorSkipsDisabledKinds(t *testing.T) {
	src := &fakeSource{kind: KindHost}
	Register(src)
	defer Unregister(src.Name())
	c := New(Config{Sink: sinkForTest(), Kinds: map[string]bool{KindAccess: true}})
	c.collect(time.Now())
	if len(c.writers) != 1 {
		t.Fatalf("写入器数量 = %d", len(c.writers))
	}
	if _, ok := c.writers[KindHost]; ok {
		t.Fatal("未启用的类别不应有写入器")
	}
}

// 单个源 panic 不影响其它源与采集循环。
func TestCollectorIsolatesPanic(t *testing.T) {
	bad := panicSource{}
	good := &fakeSource{kind: KindAccess}
	Register(bad)
	Register(good)
	defer Unregister(bad.Name())
	defer Unregister(good.Name())
	c := New(Config{Sink: sinkForTest(), Kinds: map[string]bool{KindAccess: true}})
	c.collect(time.Now())
	if good.calls.Load() != 1 {
		t.Fatalf("正常源应被调用，实际 %d", good.calls.Load())
	}
}

type panicSource struct{}

func (panicSource) Name() string           { return "panic-source" }
func (panicSource) Collect(int64) []Sample { panic("boom") }
