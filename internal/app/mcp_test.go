package app

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type mcpTestResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  struct {
		ProtocolVersion string `json:"protocolVersion"`
		Instructions    string `json:"instructions"`
		Tools           []struct {
			Name string `json:"name"`
		} `json:"tools"`
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// postMCP 向 /mcp 发送一条 JSON-RPC 消息；secret 为空时不带认证头。
func postMCP(t *testing.T, base, secret string, msg any) (int, mcpTestResponse) {
	t.Helper()
	data, _ := json.Marshal(msg)
	req, _ := http.NewRequest(http.MethodPost, base+mcpPath, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out mcpTestResponse
	if len(body) > 0 && strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		_ = json.Unmarshal(body, &out)
	}
	return resp.StatusCode, out
}

func toolNames(r mcpTestResponse) map[string]bool {
	names := map[string]bool{}
	for _, tl := range r.Result.Tools {
		names[tl.Name] = true
	}
	return names
}

func TestMCPWhitelistAndTokenAuth(t *testing.T) {
	_, srv, c := loginApp(t)
	_, wlSecret := createToken(t, srv.URL, c, map[string]any{
		"name": "白名单", "scopes": []string{"portforward:read", "portforward:write"},
		"ipWhitelist": []string{"127.0.0.1"},
	})
	_, plainSecret := createToken(t, srv.URL, c, map[string]any{
		"name": "普通", "scopes": []string{"portforward:read"},
	})
	_, otherSecret := createToken(t, srv.URL, c, map[string]any{
		"name": "别处", "scopes": []string{"portforward:read"}, "ipWhitelist": []string{"10.0.0.0/8"},
	})

	// initialize：白名单 IP 无需令牌即可调用，协议版本按请求协商
	code, resp := postMCP(t, srv.URL, "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26"},
	})
	if code != 200 || resp.Error != nil || resp.Result.ProtocolVersion != "2025-03-26" {
		t.Fatalf("白名单初始化失败 %d %+v", code, resp)
	}

	// 白名单 IP：工具按该令牌权限提供
	code, resp = postMCP(t, srv.URL, "", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if code != 200 {
		t.Fatalf("白名单列出工具失败 %d", code)
	}
	names := toolNames(resp)
	if !names["get_portforward_rules"] || !names["post_portforward_rules"] {
		t.Fatalf("白名单工具缺少端口转发接口: %v", names)
	}
	if names["get_status"] {
		t.Fatalf("未授权的 status 工具不应出现: %v", names)
	}
	// 白名单令牌本身携带 Bearer 时同样可用
	if code, r := postMCP(t, srv.URL, wlSecret, map[string]any{"jsonrpc": "2.0", "id": 5, "method": "ping"}); code != 200 || r.Error != nil {
		t.Fatalf("白名单令牌带 Bearer 调用失败 %d %+v", code, r)
	}

	// 白名单 IP 直接执行写工具
	rule := map[string]any{"name": "mcp-rule", "enable": false, "protocols": []string{"tcp4"}, "listenAddress": "127.0.0.1",
		"listenPorts": "18998", "targetAddresses": []string{"127.0.0.1"}, "targetPorts": "80"}
	code, resp = postMCP(t, srv.URL, "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "post_portforward_rules", "arguments": map[string]any{"body": rule}},
	})
	if code != 200 || resp.Result.IsError {
		t.Fatalf("白名单调用写工具失败 %d %+v", code, resp)
	}
	code, resp = postMCP(t, srv.URL, "", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "get_portforward_rules", "arguments": map[string]any{}},
	})
	if code != 200 || resp.Result.IsError || len(resp.Result.Content) == 0 || !strings.Contains(resp.Result.Content[0].Text, "mcp-rule") {
		t.Fatalf("白名单调用读工具未看到新规则 %d %+v", code, resp)
	}

	// 删除白名单令牌后，不带令牌的调用应返回 401，普通令牌带 Bearer 正常
	for _, tl := range aTokenList(t, srv.URL, c) {
		if tl.Name == "白名单" {
			aDeleteToken(t, srv.URL, c, tl.ID)
		}
	}
	if code, _ := postMCP(t, srv.URL, "", map[string]any{"jsonrpc": "2.0", "id": 6, "method": "ping"}); code != http.StatusUnauthorized {
		t.Fatalf("删除白名单令牌后应 401，实际 %d", code)
	}
	code, resp = postMCP(t, srv.URL, plainSecret, map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
	if code != 200 {
		t.Fatalf("Bearer 令牌调用失败 %d", code)
	}
	names = toolNames(resp)
	if !names["get_portforward_rules"] || names["post_portforward_rules"] {
		t.Fatalf("只读令牌的工具集不正确: %v", names)
	}
	// 只读令牌尝试调用写工具：返回工具错误且提示缺权限
	code, resp = postMCP(t, srv.URL, plainSecret, map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "post_portforward_rules", "arguments": map[string]any{"body": rule}},
	})
	if code != 200 || resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "未知工具") {
		t.Fatalf("只读令牌调用未授权工具应返回未知工具错误 %d %+v", code, resp.Error)
	}

	// 白名单只允许其他网段：Bearer 被 403 拒绝
	if code, _ := postMCP(t, srv.URL, otherSecret, map[string]any{"jsonrpc": "2.0", "id": 10, "method": "ping"}); code != http.StatusForbidden {
		t.Fatalf("来源 IP 不在白名单应 403，实际 %d", code)
	}

	// 通知返回 202 且无正文
	code, _ = postMCP(t, srv.URL, plainSecret, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if code != http.StatusAccepted {
		t.Fatalf("通知应返回 202，实际 %d", code)
	}
	// 非 POST 方法返回 405
	respGet, err := http.Get(srv.URL + mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	respGet.Body.Close()
	if respGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp 应 405，实际 %d", respGet.StatusCode)
	}
}

func TestTokenWhitelistEnforcedOnAPI(t *testing.T) {
	a, srv, c := loginApp(t)
	_, allowed := createToken(t, srv.URL, c, map[string]any{
		"name": "本机", "scopes": []string{"portforward:read"}, "ipWhitelist": []string{"127.0.0.1"},
	})
	_, denied := createToken(t, srv.URL, c, map[string]any{
		"name": "别处", "scopes": []string{"portforward:read"}, "ipWhitelist": []string{"10.0.0.0/8"},
	})
	h := a.Handler()
	call := func(remote, secret string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/portforward/rules", nil)
		req.RemoteAddr = remote
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := call("127.0.0.1:5000", allowed); code != 200 {
		t.Fatalf("白名单内的令牌应可调用接口，得到 %d", code)
	}
	if code := call("127.0.0.1:5000", denied); code != 403 {
		t.Fatalf("来源 IP 不在白名单的令牌应返回 403，得到 %d", code)
	}
}

// 兼容旧测试辅助：读取与删除令牌。
func aTokenList(t *testing.T, base string, c *http.Client) []struct{ ID, Name string } {
	t.Helper()
	code, body := doJSON(t, c, "GET", base+"/api/tokens", nil)
	if code != 200 {
		t.Fatalf("读取令牌列表失败 %d %s", code, body)
	}
	var list []struct{ ID, Name string }
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("解析令牌列表失败: %v", err)
	}
	return list
}

func aDeleteToken(t *testing.T, base string, c *http.Client, id string) {
	t.Helper()
	if code, body := doJSON(t, c, "DELETE", base+"/api/tokens/"+id, nil); code != 200 {
		t.Fatalf("删除令牌失败 %d %s", code, body)
	}
}
