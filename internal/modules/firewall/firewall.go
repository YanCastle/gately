// Package firewall 提供系统防火墙的管理界面与接口：查看表、链、规则与集合，增删改规则与集合。
//
// 具体读写由 internal/fwmanage 的后端完成：nftables、OpenWrt fw4 与 iptables + ipset。
// 本模块只负责配置、接口与缓存，不直接执行防火墙命令。
package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/demo"
	"github.com/wangwanjie/gately/internal/fwmanage"
	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// ID 是模块标识，同时作为配置文件名与接口前缀。
const ID = "firewall"

// Settings 是模块设置。
type Settings struct {
	// ReadOnly 为 true 时界面只能查看，所有写入请求返回 403。
	ReadOnly bool `json:"readOnly"`
	// AutoPersist 为 true 时每次修改成功后自动把规则保存为开机生效。
	AutoPersist bool `json:"autoPersist"`
	// RefreshSeconds 为页面自动刷新间隔（秒），0 表示不自动刷新。
	RefreshSeconds int `json:"refreshSeconds"`
}

// normalize 补全默认值并限制取值范围。
func (s *Settings) normalize() {
	if s.RefreshSeconds < 0 {
		s.RefreshSeconds = 0
	}
	if s.RefreshSeconds > 3600 {
		s.RefreshSeconds = 3600
	}
}

// Module 是防火墙管理模块。
type Module struct {
	store *config.Store
	logs  *logbuf.Buffer
	mgr   *fwmanage.Manager

	mu     sync.Mutex
	cfg    Settings
	snap   *fwmanage.Snapshot
	snapAt time.Time
}

// New 创建模块。
func New() *Module { return &Module{} }

// ID 实现 module.Module。
func (m *Module) ID() string { return ID }

// Title 实现 module.Module。
func (m *Module) Title() string { return "防火墙" }

// Init 读取配置并准备后端。防火墙没有常驻服务，Start 与 Stop 不做事。
func (m *Module) Init(env module.Env) error {
	m.store = env.Store
	m.logs = env.Logs
	m.mgr = fwmanage.NewManager(fwmanage.DefaultDeps())
	if _, err := m.store.Load(ID, &m.cfg); err != nil {
		return err
	}
	m.cfg.normalize()
	return nil
}

// Start 实现 module.Module：防火墙管理不需要启动任何服务。
func (m *Module) Start(context.Context) error { return nil }

// Stop 实现 module.Module。
func (m *Module) Stop() error { return nil }

// Summary 在总览页展示当前后端与可写状态。
func (m *Module) Summary() []module.SummaryItem {
	if m.mgr == nil {
		return nil
	}
	st := m.mgr.Status(context.Background())
	switch {
	case st.Backend == fwmanage.BackendNone:
		return []module.SummaryItem{{Label: "防火墙", Value: "不可用", Level: "warn"}}
	case !st.Writable:
		return []module.SummaryItem{{Label: "防火墙", Value: st.Backend + "（只读）", Level: "info"}}
	default:
		return []module.SummaryItem{{Label: "防火墙", Value: st.Backend, Level: "ok"}}
	}
}

// settings 返回设置的副本。
func (m *Module) settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// saveSettings 保存设置。
func (m *Module) saveSettings(s Settings) error {
	s.normalize()
	m.mu.Lock()
	m.cfg = s
	m.mu.Unlock()
	return m.store.Save(ID, s)
}

// snapshot 读取快照：maxAge 大于 0 时复用该时间内读取过的结果，避免页面同时请求状态与快照时重复执行命令。
func (m *Module) snapshot(ctx context.Context, maxAge time.Duration) (*fwmanage.Snapshot, error) {
	m.mu.Lock()
	if maxAge > 0 && m.snap != nil && time.Since(m.snapAt) < maxAge {
		s := m.snap
		m.mu.Unlock()
		return s, nil
	}
	m.mu.Unlock()
	snap, err := m.mgr.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.snap, m.snapAt = snap, time.Now()
	m.mu.Unlock()
	return snap, nil
}

// invalidate 丢弃快照缓存，写入后调用。
func (m *Module) invalidate() {
	m.mu.Lock()
	m.snap = nil
	m.mu.Unlock()
}

// guardWrite 检查只读设置与演示模式。
func (m *Module) guardWrite() error {
	if err := demo.Check(); err != nil {
		return err
	}
	if m.settings().ReadOnly {
		return fmt.Errorf("%w: 已开启只读模式", fwmanage.ErrReadOnly)
	}
	return nil
}

// fail 把错误映射为 HTTP 状态码与统一的 {"error": ...} 响应。
func (m *Module) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fwmanage.ErrInvalid):
		httpx.Error(w, http.StatusBadRequest, "%s", errText(err))
		return
	case errors.Is(err, fwmanage.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "%s", errText(err))
		return
	case errors.Is(err, fwmanage.ErrReadOnly), errors.Is(err, demo.ErrUnavailable):
		httpx.Error(w, http.StatusForbidden, "%s", errText(err))
		return
	case errors.Is(err, fwmanage.ErrUnsupported):
		httpx.Error(w, http.StatusBadRequest, "%s", errText(err))
		return
	case fwmanage.IsPermission(err):
		httpx.Error(w, http.StatusForbidden, "%s", fwmanage.PermissionHint)
		return
	}
	httpx.Error(w, http.StatusInternalServerError, "%s", errText(err))
}

// errText 返回错误文本，权限错误统一替换为部署提示。
func errText(err error) string {
	if err == nil {
		return ""
	}
	if fwmanage.IsPermission(err) {
		return fwmanage.PermissionHint
	}
	return strings.TrimSpace(err.Error())
}
