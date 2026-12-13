package telemetry

import (
	"sync"
	"time"
)

// sinkHealth 记录一个写入目标最近一次失败的信息，并按每分钟最多一条输出失败日志：
// OpenObserve 长时间不可用时，每一批都报会刷屏，也会掩盖其它有用的日志。
// Exporter（计费记录）与 Writer（指标记录）共用。
type sinkHealth struct {
	mu        sync.Mutex
	lastErr   string
	lastErrAt time.Time
	logAt     time.Time
}

// failure 记录失败并限频写日志。
func (h *sinkHealth) failure(err error, cfg SinkConfig, logf func(format string, args ...any)) {
	now := time.Now()
	h.mu.Lock()
	h.lastErr = err.Error()
	h.lastErrAt = now
	verbose := h.logAt.IsZero() || now.Sub(h.logAt) >= logErrorInterval
	if verbose {
		h.logAt = now
	}
	h.mu.Unlock()
	if verbose && logf != nil {
		logf("写入 OpenObserve 失败（%s，组织 %s，流 %s）：%v", cfg.URL, cfg.Org, cfg.Stream, err)
	}
}

// success 在失败后第一次发送成功时清空错误并写一条恢复日志。
func (h *sinkHealth) success(cfg SinkConfig, logok func(format string, args ...any)) {
	h.mu.Lock()
	bad := h.lastErr != ""
	h.lastErr = ""
	h.mu.Unlock()
	if bad && logok != nil {
		logok("写入 OpenObserve 已恢复（%s，组织 %s，流 %s）", cfg.URL, cfg.Org, cfg.Stream)
	}
}

// snapshot 返回最近一次失败的说明与时间（RFC3339），没有失败时为空。
func (h *sinkHealth) snapshot() (msg, at string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.lastErrAt.IsZero() {
		at = h.lastErrAt.Format(time.RFC3339)
	}
	return h.lastErr, at
}
