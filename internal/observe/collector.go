package observe

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wangwanjie/gately/internal/telemetry"
)

// Config 是采集器的运行参数。
type Config struct {
	// Sink 为 OpenObserve 连接参数（URL/Org/User/Password/Timeout），流名由分类决定
	Sink telemetry.SinkConfig
	// Interval 为采样与写入间隔
	Interval time.Duration
	// Kinds 为启用的类别
	Kinds map[string]bool
	// Streams 覆盖各类别的流名，缺省用 DefaultStreams
	Streams map[string]string
	// Dir 为统计磁盘容量的目录（一般为配置目录）
	Dir string
	// Logf 与 LogOKf 输出写入失败与恢复日志
	Logf   func(format string, args ...any)
	LogOKf func(format string, args ...any)
}

// KindStatus 是一个类别的写入状态。
type KindStatus struct {
	Kind        string `json:"kind"`
	Stream      string `json:"stream"`
	Sent        int64  `json:"sent"`
	Failed      int64  `json:"failed"`
	Dropped     int64  `json:"dropped"`
	LastError   string `json:"lastError,omitempty"`
	LastErrorAt string `json:"lastErrorAt,omitempty"`
}

// Status 描述采集器的整体状态，供设置页显示。
type Status struct {
	// Running 为采集器是否在运行（未启用或模块未启动时为 false）
	Running bool `json:"running"`
	// Interval 为采样间隔（秒）
	Interval int `json:"interval"`
	// Sources 为已注册的数据源名称
	Sources []string     `json:"sources"`
	Kinds   []KindStatus `json:"kinds"`
	// LastRun 为最近一次采集时间（RFC3339）
	LastRun string `json:"lastRun,omitempty"`
}

// Collector 按间隔采集各数据源并写入 OpenObserve。
type Collector struct {
	cfg     Config
	writers map[string]*telemetry.Writer
	builtin []Source

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	started atomic.Bool
	stopped atomic.Bool

	mu      sync.Mutex
	lastRun time.Time
}

// New 创建采集器，按启用的类别建立各自的写入器。调用 Start 后开始采集。
func New(cfg Config) *Collector {
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	if len(cfg.Streams) == 0 {
		cfg.Streams = DefaultStreams()
	}
	c := &Collector{cfg: cfg, writers: map[string]*telemetry.Writer{}, done: make(chan struct{})}
	for _, kind := range Kinds() {
		if !cfg.Kinds[kind] {
			continue
		}
		stream := cfg.Streams[kind]
		if stream == "" {
			stream = DefaultStreams()[kind]
		}
		sink := cfg.Sink
		sink.Stream = stream
		w := telemetry.NewWriter(sink)
		w.Logf = cfg.Logf
		w.LogOKf = cfg.LogOKf
		c.writers[kind] = w
	}
	if cfg.Kinds[KindHost] {
		c.builtin = append(c.builtin, newHostSource(cfg.Dir))
	}
	if cfg.Kinds[KindRuntime] {
		c.builtin = append(c.builtin, runtimeSource{})
	}
	return c
}

// Start 启动写入器与采集协程。ctx 取消时停止。
func (c *Collector) Start(ctx context.Context) {
	if !c.started.CompareAndSwap(false, true) {
		return
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	for _, w := range c.writers {
		w.Start(c.ctx)
	}
	for _, s := range c.sources() {
		if lc, ok := s.(Lifecycle); ok {
			lc.Start()
		}
	}
	go c.loop()
}

// Stop 停止采集与写入，尽量把已采集的记录发完。
func (c *Collector) Stop() {
	if !c.stopped.CompareAndSwap(false, true) {
		return
	}
	if c.cancel == nil {
		return
	}
	c.cancel()
	<-c.done
	for _, s := range c.sources() {
		if lc, ok := s.(Lifecycle); ok {
			lc.Stop()
		}
	}
	for _, w := range c.writers {
		w.Stop()
	}
	c.cancel = nil
}

// Status 返回各类别的写入状态。
func (c *Collector) Status() Status {
	st := Status{Running: c.started.Load() && !c.stopped.Load(), Interval: int(c.cfg.Interval / time.Second)}
	for _, s := range c.sources() {
		st.Sources = append(st.Sources, s.Name())
	}
	c.mu.Lock()
	if !c.lastRun.IsZero() {
		st.LastRun = c.lastRun.Format(time.RFC3339)
	}
	c.mu.Unlock()
	for _, kind := range Kinds() {
		w := c.writers[kind]
		if w == nil {
			continue
		}
		ws := w.Status()
		st.Kinds = append(st.Kinds, KindStatus{
			Kind: kind, Stream: ws.Stream, Sent: ws.Sent, Failed: ws.Failed, Dropped: ws.Dropped,
			LastError: ws.LastError, LastErrorAt: ws.LastErrorAt,
		})
	}
	sort.Slice(st.Kinds, func(i, j int) bool { return st.Kinds[i].Kind < st.Kinds[j].Kind })
	return st
}

// sources 返回内置源与已注册的模块源。
func (c *Collector) sources() []Source {
	registered := Sources()
	out := make([]Source, 0, len(c.builtin)+len(registered))
	out = append(out, c.builtin...)
	for _, s := range registered {
		// 名字与类别同名的源（如 security）在类别未启用时整源跳过：既不采集也不订阅事件
		if isKind(s.Name()) && !c.cfg.Kinds[s.Name()] {
			continue
		}
		out = append(out, s)
	}
	return out
}

// isKind 判断名称是否为已知类别。
func isKind(name string) bool {
	for _, k := range Kinds() {
		if k == name {
			return true
		}
	}
	return false
}

func (c *Collector) loop() {
	defer close(c.done)
	ticker := time.NewTicker(c.cfg.Interval)
	defer ticker.Stop()
	c.collect(time.Now())
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			c.collect(now)
		}
	}
}

// collect 采集一轮：每个源各自报增量，按类别入队。单个源出错不影响其它源。
func (c *Collector) collect(now time.Time) {
	ts := now.UnixMicro()
	for _, s := range c.sources() {
		for _, sample := range safeCollect(s, ts) {
			w := c.writers[sample.Kind]
			if w == nil || sample.Row == nil {
				continue
			}
			if _, ok := sample.Row["_timestamp"]; !ok {
				sample.Row["_timestamp"] = ts
			}
			w.Enqueue(sample.Row)
		}
	}
	c.mu.Lock()
	c.lastRun = now
	c.mu.Unlock()
}

// safeCollect 调用源的 Collect，源内部 panic 时只丢弃这一轮，不中断采集。
func safeCollect(s Source, ts int64) (samples []Sample) {
	defer func() {
		if recover() != nil {
			samples = nil
		}
	}()
	return s.Collect(ts)
}
