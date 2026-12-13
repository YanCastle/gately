// Package observe 采集运行时的可观测数据（站点访问、端口转发、主机资源、Go 运行时、安全事件），
// 按类别写入 OpenObserve 的不同流。
//
// 模块通过 Register 注册数据源，采集器每 interval 调用一次 Source.Collect，
// 由 Source 自己维护上次计数的基线、返回本轮的增量记录。采集在独立协程中进行，
// 队列满或写入失败只影响指标，不影响转发路径。
package observe

import (
	"sort"
	"sync"
)

// 数据类别，决定写入哪个流，也对应设置里的分类开关。
const (
	KindAccess      = "access"
	KindPortForward = "portForward"
	KindHost        = "host"
	KindRuntime     = "runtime"
	KindSecurity    = "security"
)

// DefaultStreams 是各类别默认写入的 OpenObserve 流名。
func DefaultStreams() map[string]string {
	return map[string]string{
		KindAccess:      "gately_web_access",
		KindPortForward: "gately_port_forward",
		KindHost:        "gately_host",
		KindRuntime:     "gately_runtime",
		KindSecurity:    "gately_security",
	}
}

// Kinds 返回全部类别，按固定顺序，供设置页与状态接口使用。
func Kinds() []string {
	return []string{KindAccess, KindPortForward, KindHost, KindRuntime, KindSecurity}
}

// Row 是一条待写入的记录，键即 OpenObserve 的列名。
type Row map[string]any

// Sample 是一条记录及其所属类别。
type Sample struct {
	Kind string
	Row  Row
}

// Source 是一个可采集的数据源。Collect 返回自上次调用以来的增量记录；
// now 为本次采样时间，实现应把 now 写进记录的 _timestamp（微秒）。
type Source interface {
	// Name 用作日志与状态里的来源名称
	Name() string
	Collect(now int64) []Sample
}

// Lifecycle 由需要在采集器启动/停止时准备资源的源实现（例如订阅事件总线）。
type Lifecycle interface {
	Start()
	Stop()
}

var (
	mu      sync.RWMutex
	sources = map[string]Source{}
)

// Register 注册数据源。同名重复注册时覆盖（模块热更新会再次 Init）。
func Register(s Source) {
	if s == nil {
		return
	}
	mu.Lock()
	sources[s.Name()] = s
	mu.Unlock()
}

// Unregister 注销数据源，模块停止时调用。
func Unregister(name string) {
	mu.Lock()
	delete(sources, name)
	mu.Unlock()
}

// Sources 返回已注册的数据源，按名称排序，保证采集顺序稳定。
func Sources() []Source {
	mu.RLock()
	out := make([]Source, 0, len(sources))
	for _, s := range sources {
		out = append(out, s)
	}
	mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}
