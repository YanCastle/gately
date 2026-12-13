package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// 批量导出的默认参数。OpenObserve 是本地服务，按秒级批量发送即可，不需要本地落盘。
const (
	defaultBatchSize = 500
	defaultInterval  = time.Second
	defaultTimeout   = 5 * time.Second
	// maxQueue 限制待发记录条数：队列满时丢弃新记录，不阻塞请求处理。
	maxQueue = 8192
)

// SinkConfig 是写入 OpenObserve 的连接参数。
type SinkConfig struct {
	// URL 为 OpenObserve 地址，例如 http://127.0.0.1:5080
	URL string
	// Org 为组织名，写入路径 /api/{org}/{stream}/_json
	Org    string
	Stream string
	// User 与 Password 为 Basic 认证凭据；Password 通常填摄入令牌
	User     string
	Password string
	// BatchSize 与 Interval 控制批量大小与最长等待时间，为 0 时用默认值
	BatchSize int
	Interval  time.Duration
	Timeout   time.Duration
}

// Exporter 把计费记录批量写入 OpenObserve。入队不阻塞，队列满或发送失败时只计数。
type Exporter struct {
	cfg    SinkConfig
	client *http.Client
	ch     chan *BillingRecord

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// started 与 stopped 保证 Start/Stop 幂等：Stop 之后 Enqueue 直接丢弃，不再入队
	started atomic.Bool
	stopped atomic.Bool
	dropped atomic.Int64
	sent    atomic.Int64
	failed  atomic.Int64
}

// NewExporter 创建导出器，调用 Start 后开始发送。
func NewExporter(cfg SinkConfig) *Exporter {
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultBatchSize
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	cfg.Org = strings.TrimSpace(cfg.Org)
	cfg.Stream = strings.TrimSpace(cfg.Stream)
	return &Exporter{cfg: cfg, client: &http.Client{Timeout: cfg.Timeout}, ch: make(chan *BillingRecord, maxQueue), done: make(chan struct{})}
}

// Start 启动发送协程。
func (e *Exporter) Start(ctx context.Context) {
	if !e.started.CompareAndSwap(false, true) {
		return
	}
	e.ctx, e.cancel = context.WithCancel(ctx)
	go e.run()
}

// Stop 停止发送协程并尽量发出已入队的记录。
func (e *Exporter) Stop() {
	if !e.stopped.CompareAndSwap(false, true) {
		return
	}
	if e.cancel == nil {
		return
	}
	e.cancel()
	<-e.done
	e.cancel = nil
}

// Enqueue 把一条记录放进队列。队列满时丢弃并返回 false，绝不阻塞调用方。
func (e *Exporter) Enqueue(r *BillingRecord) bool {
	// 已停止的导出器不会再发记录，直接丢弃并计数，避免记录滞留在队列里
	if e.stopped.Load() {
		e.dropped.Add(1)
		return false
	}
	select {
	case e.ch <- r:
		return true
	default:
		e.dropped.Add(1)
		return false
	}
}

// Stats 返回累计的发送、失败与丢弃条数，用于对账。
func (e *Exporter) Stats() (sent, failed, dropped int64) {
	return e.sent.Load(), e.failed.Load(), e.dropped.Load()
}

func (e *Exporter) run() {
	defer close(e.done)
	ticker := time.NewTicker(e.cfg.Interval)
	defer ticker.Stop()
	batch := make([]*BillingRecord, 0, e.cfg.BatchSize)
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := e.sendWithRetry(ctx, batch); err != nil {
			e.failed.Add(int64(len(batch)))
		} else {
			e.sent.Add(int64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-e.ctx.Done():
			// 退出前把已入队的记录尽量发完：e.ctx 已取消，这里用独立的超时上下文发最后几批
			drainCtx, cancelDrain := context.WithTimeout(context.Background(), e.cfg.Timeout)
			defer cancelDrain()
			for {
				select {
				case r := <-e.ch:
					batch = append(batch, r)
					if len(batch) >= e.cfg.BatchSize {
						flush(drainCtx)
					}
					continue
				default:
				}
				break
			}
			flush(drainCtx)
			return
		case r := <-e.ch:
			batch = append(batch, r)
			if len(batch) >= e.cfg.BatchSize {
				flush(e.ctx)
				ticker.Reset(e.cfg.Interval)
			}
		case <-ticker.C:
			flush(e.ctx)
		}
	}
}

// send 把一批记录以 gzip 压缩的 JSON 数组写入 OpenObserve 的 _json 摄入接口。
func (e *Exporter) send(ctx context.Context, batch []*BillingRecord) error {
	body, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	url := e.cfg.URL + "/api/" + e.cfg.Org + "/" + e.cfg.Stream + "/_json"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.SetBasicAuth(e.cfg.User, e.cfg.Password)
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &statusError{code: resp.StatusCode}
	}
	return nil
}

// retryDelays 为重试前的等待时间：OpenObserve 短暂不可用或重新加载时，等一会儿通常就能恢复。
var retryDelays = []time.Duration{200 * time.Millisecond, time.Second, 3 * time.Second}

// errExporterStopped 表示导出器已停止，不再重试。
var errExporterStopped = errors.New("openobserve: exporter stopped")

// sendWithRetry 发送一批记录，网络错误与 5xx 会重试，最终仍失败才计入失败条数。
func (e *Exporter) sendWithRetry(ctx context.Context, batch []*BillingRecord) error {
	var err error
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(retryDelays[attempt-1])
			select {
			case <-ctx.Done():
				timer.Stop()
				return err
			case <-timer.C:
			}
			if e.stopped.Load() {
				return errExporterStopped
			}
		}
		if err = e.send(ctx, batch); err == nil {
			return nil
		}
		// 4xx 是请求本身有问题（组织、流或凭据不对），重试没有意义
		var se *statusError
		if errors.As(err, &se) && se.code < 500 {
			return err
		}
		if attempt >= len(retryDelays) {
			return err
		}
	}
}

// statusError 表示 OpenObserve 返回了非 2xx 状态码。
type statusError struct{ code int }

func (e *statusError) Error() string { return "openobserve: status " + itoa(e.code) }

// itoa 是 strconv.Itoa 的轻量替代，避免为一条错误信息引入依赖。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
