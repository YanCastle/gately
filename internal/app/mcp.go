package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/wangwanjie/gately/internal/apitoken"
	"github.com/wangwanjie/gately/internal/auth"
	"github.com/wangwanjie/gately/internal/ctl"
	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/logbuf"
)

// mcpPath 是 MCP HTTP 端点的路径。
const mcpPath = "/mcp"

// mcpMaxBody 是 MCP 请求体的最大字节数。
const mcpMaxBody = 4 << 20

// mcpInstructions 是 MCP 服务 initialize 返回的使用说明。
const mcpInstructions = "通过 Gately 管理 API 查看和管理网关。工具按 API 令牌的权限提供，写操作需要对应模块的写权限。"

// mcpIdentity 是一次 MCP 调用的访问身份：来源 IP、用于审计的令牌名与合并后的权限。
type mcpIdentity struct {
	IP     string
	Label  string
	Scopes []string
}

// mcpResponseWriter 在进程内接收管理接口的响应，供 MCP 工具调用使用。
type mcpResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *mcpResponseWriter) Header() http.Header { return w.header }

func (w *mcpResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *mcpResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}

// handleMCP 提供基于管理 API 的 MCP 服务：HTTP 传输，JSON-RPC 2.0，每次请求独立处理（无会话、不使用 SSE）。
// 携带 Bearer 令牌时按令牌鉴权并受其 IP 白名单约束；未携带令牌时，来源 IP 命中任一启用令牌的白名单即可直接访问，
// 权限取命中令牌的并集。
func (a *App) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		httpx.Error(w, http.StatusMethodNotAllowed, "MCP 端点只接受 POST 请求")
		return
	}
	id, status, msg := a.mcpIdentity(r)
	if status != 0 {
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		httpx.Error(w, status, "%s", msg)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBody))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "读取请求体失败或超过大小限制")
		return
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		httpx.Error(w, http.StatusBadRequest, "请求体为空")
		return
	}
	if !json.Valid(data) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": nil,
			"error": map[string]any{"code": -32700, "message": "无法解析 JSON"},
		})
		return
	}
	tools, err := a.mcpTools(id.Scopes)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "读取接口清单失败: %s", err.Error())
		return
	}
	server := ctl.NewMCPServer(tools, a.mcpCaller(id), ctl.MCPOptions{AllowWrite: true, Instructions: mcpInstructions})
	resp, ok := server.Handle(r.Context(), data)
	if !ok {
		// 通知没有响应正文
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}

// mcpIdentity 解析 MCP 调用的访问身份；失败时返回 HTTP 状态码与错误说明。
func (a *App) mcpIdentity(r *http.Request) (mcpIdentity, int, string) {
	ip := httpx.ClientIP(r)
	if raw := bearerToken(r); raw != "" {
		t, err := a.tokens.Authenticate(raw, ip)
		if err == nil {
			return mcpIdentity{IP: ip, Label: t.Name, Scopes: t.Scopes}, 0, ""
		}
		if errors.Is(err, apitoken.ErrIPNotAllowed) {
			a.sysLogs.Add(logbuf.LevelWarn, "token", fmt.Sprintf("令牌（来自 %s）不在 IP 白名单内，拒绝访问 MCP", ip))
			return mcpIdentity{}, http.StatusForbidden, err.Error()
		}
		return mcpIdentity{}, http.StatusUnauthorized, "API 令牌无效、已停用或已过期"
	}
	matched := a.tokens.MatchWhitelist(ip)
	if len(matched) == 0 {
		return mcpIdentity{}, http.StatusUnauthorized, "缺少 API 令牌，且来源 IP 不在任何令牌的 IP 白名单中"
	}
	names := make([]string, 0, len(matched))
	var scopes []string
	for _, t := range matched {
		names = append(names, t.Name)
		for _, s := range t.Scopes {
			if !slicesContains(scopes, s) {
				scopes = append(scopes, s)
			}
		}
	}
	return mcpIdentity{IP: ip, Label: strings.Join(names, ","), Scopes: scopes}, 0, ""
}

func slicesContains(items []string, v string) bool {
	for _, it := range items {
		if it == v {
			return true
		}
	}
	return false
}

// mcpOperations 解析并缓存管理接口文档中的全部接口（仅令牌可访问的接口）。
func (a *App) mcpOperations() ([]ctl.Operation, error) {
	a.mcpOpsMu.Lock()
	defer a.mcpOpsMu.Unlock()
	if a.mcpOpsReady {
		return a.mcpOps, nil
	}
	raw, err := json.Marshal(a.buildDoc().buildOpenAPI())
	if err != nil {
		return nil, err
	}
	ops, err := ctl.ParseOperations(raw)
	if err != nil {
		return nil, err
	}
	a.mcpOps, a.mcpOpsReady = ops, true
	return ops, nil
}

// mcpTools 按令牌权限筛选接口并转换为 MCP 工具清单。
func (a *App) mcpTools(scopes []string) ([]ctl.Tool, error) {
	ops, err := a.mcpOperations()
	if err != nil {
		return nil, err
	}
	allowed := make([]ctl.Operation, 0, len(ops))
	for _, op := range ops {
		need := apitoken.Required(op.Method, op.Path)
		if need == apitoken.Denied || !apitoken.Match(scopes, need) {
			continue
		}
		allowed = append(allowed, op)
	}
	return ctl.BuildTools(allowed, ctl.MCPOptions{AllowWrite: true, Instructions: mcpInstructions}), nil
}

// mcpCaller 返回按身份权限调用管理接口的函数，供 MCP 工具执行使用。
func (a *App) mcpCaller(id mcpIdentity) ctl.MCPCaller {
	return func(ctx context.Context, method, path string, body []byte) ([]byte, error) {
		pathOnly := path
		if i := strings.IndexByte(pathOnly, '?'); i >= 0 {
			pathOnly = pathOnly[:i]
		}
		need := apitoken.Required(method, pathOnly)
		if need == apitoken.Denied {
			return nil, errors.New("该接口不允许使用 API 令牌访问")
		}
		if !apitoken.Match(id.Scopes, need) {
			a.sysLogs.Add(logbuf.LevelWarn, "token", fmt.Sprintf("令牌“%s”（来自 %s）无权访问 %s %s，需要权限 %s", id.Label, id.IP, method, pathOnly, need))
			return nil, fmt.Errorf("令牌缺少权限 %s", need)
		}
		return a.callAPI(ctx, id, method, path, body)
	}
}

// callAPI 在进程内调用受保护的管理接口，执行结果以响应正文返回；非 2xx 响应返回错误。
func (a *App) callAPI(ctx context.Context, id mcpIdentity, method, path string, body []byte) ([]byte, error) {
	if a.apiProtect == nil {
		return nil, errors.New("服务尚未就绪")
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, path, rd)
	if err != nil {
		return nil, err
	}
	req.Host = "gately"
	if ip := net.ParseIP(id.IP); ip != nil {
		req.RemoteAddr = net.JoinHostPort(ip.String(), "0")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	ctx = auth.WithUser(req.Context(), "api-token:"+id.Label)
	scopes := id.Scopes
	ctx = auth.WithScopeCheck(ctx, func(need string) bool { return apitoken.Match(scopes, need) })
	req = req.WithContext(ctx)
	rec := &mcpResponseWriter{header: http.Header{}}
	a.apiProtect.ServeHTTP(rec, req)
	data := rec.body.Bytes()
	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	if status < 200 || status >= 300 {
		msg := strings.TrimSpace(string(data))
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", status)
		}
		return data, errors.New(msg)
	}
	return data, nil
}
