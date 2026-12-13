package webservice

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/observe"
	"github.com/wangwanjie/gately/internal/telemetry"
)

// TelemetrySettings 控制计费日志以外的可观测数据导出：站点访问（含未开启计费日志的域名）、
// 端口转发、主机资源、Go 运行时与安全事件。连接参数沿用 Settings.Billing 里的 OpenObserve 地址与凭据，
// 各类别写入独立的流，便于在 OpenObserve 里分别设置保留期与权限。
type TelemetrySettings struct {
	Enable bool `json:"enable"`
	// Interval 为采样与写入间隔（秒），默认 30，范围 5~3600
	Interval int `json:"interval"`
	// Access 为站点访问汇总（按站点、按间隔的增量：请求数、状态码分类、字节、延迟）
	Access bool `json:"access"`
	// PortForward 为端口转发按规则的连接数与流量增量
	PortForward bool `json:"portForward"`
	// Host 为主机 CPU、内存、磁盘与网卡
	Host bool `json:"host"`
	// Runtime 为 Go 运行时与进程自身指标
	Runtime bool `json:"runtime"`
	// Security 为安全事件（WAF 拦截、封禁、登录失败、端口扫描等）
	Security bool `json:"security"`
}

// normalize 补默认值：间隔默认 30 秒。
func (t *TelemetrySettings) normalize() {
	if t.Interval <= 0 {
		t.Interval = 30
	}
}

// Validate 校验间隔范围，并拒绝「开启但一个类别都没选」的配置。
func (t TelemetrySettings) Validate() error {
	if t.Interval < 5 || t.Interval > 3600 {
		return fmt.Errorf("采样间隔需在 5~3600 秒之间")
	}
	if t.Enable && !t.Access && !t.PortForward && !t.Host && !t.Runtime && !t.Security {
		return fmt.Errorf("至少选择一类监控数据")
	}
	return nil
}

// kinds 返回启用的类别集合。
func (t TelemetrySettings) kinds() map[string]bool {
	return map[string]bool{
		observe.KindAccess:      t.Access,
		observe.KindPortForward: t.PortForward,
		observe.KindHost:        t.Host,
		observe.KindRuntime:     t.Runtime,
		observe.KindSecurity:    t.Security,
	}
}

// telemetryCollector 保存当前生效的采集器，Web 服务只有一份实例。
var telemetryCollector atomic.Pointer[observe.Collector]

// currentTelemetry 返回当前采集器，未启用时为 nil。
func currentTelemetry() *observe.Collector { return telemetryCollector.Load() }

// syncTelemetryLocked 按当前设置重建采集器：先停掉旧的，再按需启动新的。调用方需持有模块锁。
// 连接参数沿用计费日志里的 OpenObserve 地址与凭据：一个实例只配置一份连接。
func (m *Module) syncTelemetryLocked() {
	stopTelemetry()
	t := m.cfg.Settings.Telemetry
	b := m.cfg.Settings.Billing
	if !t.Enable || b.URL == "" || m.ctx == nil {
		return
	}
	c := observe.New(observe.Config{
		Sink: telemetry.SinkConfig{
			URL: b.URL, Org: b.Org, User: b.User, Password: b.Password,
			Timeout: 8 * time.Second,
		},
		Interval: time.Duration(t.Interval) * time.Second,
		Kinds:    t.kinds(),
		Dir:      m.store.Dir(),
		Logf:     func(format string, args ...any) { m.logs.Logger("监控数据").Warnf(format, args...) },
		LogOKf:   func(format string, args ...any) { m.logs.Logger("监控数据").Infof(format, args...) },
	})
	c.Start(m.ctx)
	telemetryCollector.Store(c)
}

// stopTelemetry 停止采集器，进程退出或停用监控数据时调用。
func stopTelemetry() {
	if old := telemetryCollector.Swap(nil); old != nil {
		old.Stop()
	}
}

// telemetryStatus 是监控数据导出的状态：配置了哪些类别、采集到多少条、最近一次错误。
type telemetryStatus struct {
	Enabled  bool `json:"enabled"`
	Interval int  `json:"interval"`
	// ConnectionConfigured 为是否已填写 OpenObserve 地址：为空时不会写入任何数据
	ConnectionConfigured bool `json:"connectionConfigured"`
	// Running 为采集器是否在运行
	Running bool                 `json:"running"`
	Sources []string             `json:"sources,omitempty"`
	Kinds   []observe.KindStatus `json:"kinds,omitempty"`
	LastRun string               `json:"lastRun,omitempty"`
}

// handleTelemetryStatus 返回监控数据导出的状态。
func (m *Module) handleTelemetryStatus(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	t := m.cfg.Settings.Telemetry
	url := m.cfg.Settings.Billing.URL
	m.mu.Unlock()
	t.normalize()
	out := telemetryStatus{Enabled: t.Enable, Interval: t.Interval, ConnectionConfigured: url != ""}
	if c := currentTelemetry(); c != nil {
		st := c.Status()
		out.Running = st.Running
		out.Sources = st.Sources
		out.Kinds = st.Kinds
		out.LastRun = st.LastRun
	} else if t.Enable {
		// 采集器没起来时给出各类别的零值，页面仍能显示分类与流名
		for _, kind := range observe.Kinds() {
			stream := observe.DefaultStreams()[kind]
			out.Kinds = append(out.Kinds, observe.KindStatus{Kind: kind, Stream: stream})
		}
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}
