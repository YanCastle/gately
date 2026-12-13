package telemetry

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"
)

// Writer 把任意 JSON 记录批量写入一个 OpenObserve 流。与 Exporter 的区别是记录类型不固定：
// 主机、运行时、端口转发、安全事件各自是不同字段的 map，因此按 any 处理，由调用方按流分别建立 Writer。
type Writer struct {
	cfg    SinkConfig
	client *http.Client
	ch     chan any

	// Logf 输出写入失败日志，LogOKf 输出恢复日志，由调用方注入；为 nil 时不输出
	Logf   func(format string, args ...any)
	LogOKf func(format string, args ...any)

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	started atomic.Bool
	stopped atomic.Bool
	sent    atomic.Int64
	failed  atomic.Int64
	dropped atomic.Int64

	health sinkHealth
}

// NewWriter 创建写入器，调用 Start 后开始发送。
func NewWriter(cfg SinkConfig) *Writer {
	cfg = normalizeSink(cfg)
	return &Writer{
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.Timeout},
		ch:     make(chan any, maxQueue),
		done:   make(chan struct{}),
	}
}

// Stream 返回写入的流名。
func (w *Writer) Stream() string { return w.cfg.Stream }

// Start 启动发送协程。
func (w *Writer) Start(ctx context.Context) {
	if !w.started.CompareAndSwap(false, true) {
		return
	}
	w.ctx, w.cancel = context.WithCancel(ctx)
	go w.run()
}

// Stop 停止发送协程，并尽量把已入队的记录发完。
func (w *Writer) Stop() {
	if !w.stopped.CompareAndSwap(false, true) {
		return
	}
	if w.cancel == nil {
		return
	}
	w.cancel()
	<-w.done
	w.cancel = nil
}

// Enqueue 把一条记录放进队列。队列满时丢弃并返回 false，绝不阻塞调用方。
func (w *Writer) Enqueue(rec any) bool {
	if w.stopped.Load() {
		w.dropped.Add(1)
		return false
	}
	select {
	case w.ch <- rec:
		return true
	default:
		w.dropped.Add(1)
		return false
	}
}

// Stats 返回累计的发送、失败与丢弃条数。
func (w *Writer) Stats() (sent, failed, dropped int64) {
	return w.sent.Load(), w.failed.Load(), w.dropped.Load()
}

// Status 返回写入器状态：目标流、计数与最近一次失败。
func (w *Writer) Status() Status {
	s := Status{Enabled: true, URL: w.cfg.URL, Org: w.cfg.Org, Stream: w.cfg.Stream}
	s.Sent, s.Failed, s.Dropped = w.sent.Load(), w.failed.Load(), w.dropped.Load()
	s.LastError, s.LastErrorAt = w.health.snapshot()
	return s
}

func (w *Writer) run() {
	defer close(w.done)
	ticker := time.NewTicker(w.cfg.Interval)
	defer ticker.Stop()
	batch := make([]any, 0, w.cfg.BatchSize)
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := postWithRetry(ctx, w.client, w.cfg, batch, &w.stopped); err != nil {
			w.failed.Add(int64(len(batch)))
			w.health.failure(err, w.cfg, w.Logf)
		} else {
			w.sent.Add(int64(len(batch)))
			w.health.success(w.cfg, w.LogOKf)
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-w.ctx.Done():
			// 退出前尽量发完已入队的记录：w.ctx 已取消，这里用独立的超时上下文
			drainCtx, cancelDrain := context.WithTimeout(context.Background(), w.cfg.Timeout)
			defer cancelDrain()
			for {
				select {
				case rec := <-w.ch:
					batch = append(batch, rec)
					if len(batch) >= w.cfg.BatchSize {
						flush(drainCtx)
					}
					continue
				default:
				}
				break
			}
			flush(drainCtx)
			return
		case rec := <-w.ch:
			batch = append(batch, rec)
			if len(batch) >= w.cfg.BatchSize {
				flush(w.ctx)
				ticker.Reset(w.cfg.Interval)
			}
		case <-ticker.C:
			flush(w.ctx)
		}
	}
}
