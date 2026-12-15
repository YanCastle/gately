package firewall

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/wangwanjie/gately/internal/demo"
	"github.com/wangwanjie/gately/internal/fwmanage"
	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// statusResponse 是 GET /status 的输出：后端状态加上本模块的设置，界面一次请求即可决定是否显示编辑入口。
type statusResponse struct {
	fwmanage.Status
	// ReadOnly 为 true 表示模块设置为只读，写入接口会返回 403。
	ReadOnly bool `json:"readOnly"`
	// AutoPersist 表示修改后是否自动保存为开机生效。
	AutoPersist bool `json:"autoPersist"`
	// RefreshSeconds 为页面自动刷新间隔。
	RefreshSeconds int `json:"refreshSeconds"`
	// Demo 表示是否处于在线演示模式。
	Demo bool `json:"demo"`
}

// ruleRequest 是新增或修改规则的请求体。
type ruleRequest struct {
	Spec fwmanage.RuleSpec `json:"spec"`
}

// ruleResponse 返回写入后的规则（含句柄与位置）。
type ruleResponse struct {
	Rule *fwmanage.Rule `json:"rule"`
}

// moveRequest 是调整规则位置的请求体。
type moveRequest struct {
	Pos int `json:"pos"`
}

// setRequest 是新增或修改集合的请求体。
type setRequest struct {
	Spec fwmanage.SetSpec `json:"spec"`
}

// membersRequest 是集合成员操作：action 为 add、del 或 flush。
type membersRequest struct {
	Action  string               `json:"action"`
	Members []fwmanage.SetMember `json:"members"`
}

// persistResponse 返回保存结果说明。
type persistResponse struct {
	Message string `json:"message"`
}

// Routes 实现 module.Module。
func (m *Module) Routes(r module.Router) {
	r.HandleFunc("GET /status", m.status)
	r.HandleFunc("GET /snapshot", m.getSnapshot)
	r.HandleFunc("GET /settings", m.getSettings)
	r.HandleFunc("PUT /settings", m.putSettings)
	r.HandleFunc("POST /refresh", m.refresh)
	r.HandleFunc("POST /rules", m.addRule)
	r.HandleFunc("PUT /rules/{id}", m.updateRule)
	r.HandleFunc("DELETE /rules/{id}", m.deleteRule)
	r.HandleFunc("POST /rules/{id}/move", m.moveRule)
	r.HandleFunc("POST /sets", m.createSet)
	r.HandleFunc("PUT /sets/{id}", m.updateSet)
	r.HandleFunc("DELETE /sets/{id}", m.deleteSet)
	r.HandleFunc("POST /sets/{id}/members", m.setMembers)
	r.HandleFunc("POST /persist", m.persist)

	module.DocOf(r, "GET /status", module.Doc{Summary: "防火墙后端状态与规则数量", Resp: &statusResponse{}})
	module.DocOf(r, "GET /snapshot", module.Doc{Summary: "读取防火墙完整快照（表、链、规则、集合）", Resp: &fwmanage.Snapshot{}})
	module.DocOf(r, "GET /settings", module.Doc{Summary: "读取防火墙管理设置", Resp: &Settings{}})
	module.DocOf(r, "PUT /settings", module.Doc{Summary: "保存防火墙管理设置", Req: &Settings{}, Resp: &Settings{}})
	module.DocOf(r, "POST /refresh", module.Doc{Summary: "重新探测防火墙后端并返回状态", Resp: &statusResponse{}})
	module.DocOf(r, "POST /rules", module.Doc{Summary: "新增一条防火墙规则", Req: &ruleRequest{}, Resp: &ruleResponse{}})
	module.DocOf(r, "PUT /rules/{id}", module.Doc{Summary: "修改一条防火墙规则（保持原位置）", Req: &ruleRequest{}, Resp: &ruleResponse{}})
	module.DocOf(r, "DELETE /rules/{id}", module.Doc{Summary: "删除一条防火墙规则"})
	module.DocOf(r, "POST /rules/{id}/move", module.Doc{Summary: "调整规则在链中的位置", Req: &moveRequest{}})
	module.DocOf(r, "POST /sets", module.Doc{Summary: "新建集合（nft 命名集合或 ipset）", Req: &setRequest{}})
	module.DocOf(r, "PUT /sets/{id}", module.Doc{Summary: "修改集合属性或成员", Req: &setRequest{}})
	module.DocOf(r, "DELETE /sets/{id}", module.Doc{Summary: "删除集合"})
	module.DocOf(r, "POST /sets/{id}/members", module.Doc{Summary: "添加、删除或清空集合成员（action 为 add、del、flush）", Req: &membersRequest{}})
	module.DocOf(r, "POST /persist", module.Doc{Summary: "把当前规则保存为开机生效的配置", Resp: &persistResponse{}})
}

// status 返回后端状态；能读快照时附带数量，避免界面为显示计数再请求一次。
func (m *Module) status(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := m.mgr.Status(ctx)
	if st.Available {
		if snap, err := m.snapshot(ctx, 2*time.Second); err == nil {
			st.Tables, st.Chains, st.Rules, st.Sets = len(snap.Tables), len(snap.Chains), len(snap.Rules), len(snap.Sets)
		}
	}
	cfg := m.settings()
	if cfg.ReadOnly {
		st.Writable = false
		st.Reason = "readonly"
	}
	httpx.OK(w, statusResponse{
		Status: st, ReadOnly: cfg.ReadOnly, AutoPersist: cfg.AutoPersist,
		RefreshSeconds: cfg.RefreshSeconds, Demo: demo.Enabled(),
	})
}

// getSnapshot 返回完整快照。
func (m *Module) getSnapshot(w http.ResponseWriter, r *http.Request) {
	snap, err := m.snapshot(r.Context(), 0)
	if err != nil {
		m.fail(w, err)
		return
	}
	httpx.OK(w, snap)
}

// getSettings 返回模块设置。
func (m *Module) getSettings(w http.ResponseWriter, _ *http.Request) {
	httpx.OK(w, m.settings())
}

// putSettings 保存模块设置。
func (m *Module) putSettings(w http.ResponseWriter, r *http.Request) {
	var s Settings
	if err := httpx.ReadJSON(r, &s); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	if err := m.saveSettings(s); err != nil {
		m.fail(w, err)
		return
	}
	httpx.OK(w, m.settings())
}

// refresh 重新探测后端，之后按新状态返回。
func (m *Module) refresh(w http.ResponseWriter, r *http.Request) {
	m.invalidate()
	m.mgr.Refresh(r.Context())
	m.status(w, r)
}

// addRule 新增规则。
func (m *Module) addRule(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	var req ruleRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	rule, err := m.mgr.AddRule(r.Context(), req.Spec)
	if err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "新增规则")
	httpx.OK(w, ruleResponse{Rule: rule})
}

// updateRule 修改规则。
func (m *Module) updateRule(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	var req ruleRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	rule, err := m.mgr.UpdateRule(r.Context(), ruleRef(r.PathValue("id")), req.Spec)
	if err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "修改规则")
	httpx.OK(w, ruleResponse{Rule: rule})
}

// deleteRule 删除规则。
func (m *Module) deleteRule(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	if err := m.mgr.DeleteRule(r.Context(), ruleRef(r.PathValue("id"))); err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "删除规则")
	httpx.OK(w, struct{}{})
}

// moveRule 调整规则位置。
func (m *Module) moveRule(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	var req moveRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	if err := m.mgr.MoveRule(r.Context(), ruleRef(r.PathValue("id")), req.Pos); err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "调整规则位置")
	httpx.OK(w, struct{}{})
}

// createSet 新建集合。
func (m *Module) createSet(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	var req setRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	if err := m.mgr.CreateSet(r.Context(), req.Spec); err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "新建集合")
	httpx.OK(w, struct{}{})
}

// updateSet 修改集合。
func (m *Module) updateSet(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	var req setRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	if err := m.mgr.UpdateSet(r.Context(), setRef(r.PathValue("id")), req.Spec); err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "修改集合")
	httpx.OK(w, struct{}{})
}

// deleteSet 删除集合。
func (m *Module) deleteSet(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	if err := m.mgr.DeleteSet(r.Context(), setRef(r.PathValue("id"))); err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(r.Context(), "删除集合")
	httpx.OK(w, struct{}{})
}

// setMembers 添加、删除或清空集合成员。
func (m *Module) setMembers(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	var req membersRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	ref := setRef(r.PathValue("id"))
	ctx := r.Context()
	var err error
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "add":
		err = m.mgr.AddSetMembers(ctx, ref, req.Members)
	case "del", "delete", "remove":
		values := make([]string, 0, len(req.Members))
		for _, mem := range req.Members {
			if v := strings.TrimSpace(mem.Value); v != "" {
				values = append(values, v)
			}
		}
		err = m.mgr.DelSetMembers(ctx, ref, values)
	case "flush", "clear":
		err = m.mgr.FlushSet(ctx, ref)
	default:
		httpx.Error(w, http.StatusBadRequest, "action 必须为 add、del 或 flush")
		return
	}
	if err != nil {
		m.fail(w, err)
		return
	}
	m.afterWrite(ctx, "修改集合成员")
	httpx.OK(w, struct{}{})
}

// persist 把规则保存为开机生效的配置。
func (m *Module) persist(w http.ResponseWriter, r *http.Request) {
	if err := m.guardWrite(); err != nil {
		m.fail(w, err)
		return
	}
	msg, err := m.mgr.Persist(r.Context())
	if err != nil {
		m.fail(w, err)
		return
	}
	m.logf("%s", msg)
	httpx.OK(w, persistResponse{Message: msg})
}

// afterWrite 写入成功后丢弃快照缓存；开启自动保存时顺带保存配置。
func (m *Module) afterWrite(ctx context.Context, action string) {
	m.invalidate()
	m.logf("%s", action)
	if !m.settings().AutoPersist {
		return
	}
	if msg, err := m.mgr.Persist(ctx); err != nil {
		m.logf("自动保存失败: %v", err)
	} else if msg != "" {
		m.logf("%s", msg)
	}
}

// logf 写入模块日志。
func (m *Module) logf(format string, args ...any) {
	if m.logs == nil {
		return
	}
	m.logs.Add(logbuf.LevelInfo, "firewall", fmt.Sprintf(format, args...))
}

// ruleRef 由界面传回的 ID 生成规则定位信息：形如 family:table:chain:handle 时拆开，
// 其余格式（如 fw4 的配置段）只保留 ID，由后端自行解析。
func ruleRef(id string) fwmanage.RuleRef {
	ref := fwmanage.RuleRef{ID: id}
	parts := strings.Split(id, ":")
	if len(parts) == 4 && fwmanage.ValidFamily(parts[0]) {
		ref.Family, ref.Table, ref.Chain, ref.Handle = parts[0], parts[1], parts[2], parts[3]
	}
	return ref
}

// setRef 由界面传回的集合 ID 生成定位信息，格式为 family:table:name。
func setRef(id string) fwmanage.SetRef {
	ref := fwmanage.SetRef{ID: id}
	parts := strings.Split(id, ":")
	if len(parts) == 3 && fwmanage.ValidFamily(parts[0]) {
		ref.Family, ref.Table, ref.Name = parts[0], parts[1], parts[2]
	} else if len(parts) == 1 {
		ref.Name = parts[0]
	}
	return ref
}
