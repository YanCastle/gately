package firewall

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/fwmanage"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// newTestModule 创建使用临时配置目录的模块。
func newTestModule(t *testing.T) *Module {
	t.Helper()
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := New()
	if err := m.Init(module.Env{Store: store, Logs: logbuf.New(100, log.New(io.Discard, "", 0))}); err != nil {
		t.Fatal(err)
	}
	return m
}

// serve 用模块自身的路由处理一次请求。
func serve(t *testing.T, m *Module, method, path, body string) (int, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	m.Routes(muxRouter{mux})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out
}

// muxRouter 把 module.Router 适配为 http.ServeMux。
type muxRouter struct{ mux *http.ServeMux }

func (r muxRouter) HandleFunc(pattern string, h http.HandlerFunc) { r.mux.HandleFunc(pattern, h) }

// 设置可以读写并持久化，非法刷新间隔被限制在范围内。
func TestSettingsRoundTrip(t *testing.T) {
	m := newTestModule(t)
	code, got := serve(t, m, "GET", "/settings", "")
	if code != http.StatusOK {
		t.Fatalf("读取设置失败: %d %v", code, got)
	}
	if got["readOnly"] != false || got["refreshSeconds"] != float64(0) {
		t.Fatalf("默认设置不对: %v", got)
	}
	code, got = serve(t, m, "PUT", "/settings", `{"readOnly":true,"autoPersist":true,"refreshSeconds":99999}`)
	if code != http.StatusOK {
		t.Fatalf("保存设置失败: %d %v", code, got)
	}
	if got["refreshSeconds"] != float64(3600) {
		t.Fatalf("刷新间隔应被限制为 3600: %v", got)
	}
	// 重新加载配置应保留设置
	m2 := New()
	if err := m2.Init(module.Env{Store: m.store, Logs: m.logs}); err != nil {
		t.Fatal(err)
	}
	if s := m2.settings(); !s.ReadOnly || !s.AutoPersist || s.RefreshSeconds != 3600 {
		t.Fatalf("设置未持久化: %+v", s)
	}
}

// 只读模式与演示模式都拒绝写入，返回 403。
func TestWriteRejectedWhenReadOnly(t *testing.T) {
	m := newTestModule(t)
	if err := m.saveSettings(Settings{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	code, got := serve(t, m, "POST", "/rules", `{"spec":{"family":"inet","table":"filter","chain":"input","action":"accept"}}`)
	if code != http.StatusForbidden {
		t.Fatalf("只读模式应拒绝写入: %d %v", code, got)
	}
	if msg, _ := got["error"].(string); !strings.Contains(msg, "只读") {
		t.Fatalf("错误信息应说明只读: %v", got)
	}
}

// 没有可用后端时，读取状态返回 backend=none，写入返回 400。
func TestNoBackend(t *testing.T) {
	m := newTestModule(t)
	// 用不存在的命令模拟没有任何防火墙命令的系统
	m.mgr = fwmanage.NewManager(fwmanage.Deps{Exec: noExec{}, FS: noFS{}})
	code, got := serve(t, m, "GET", "/status", "")
	if code != http.StatusOK {
		t.Fatalf("状态接口应成功: %d %v", code, got)
	}
	if got["backend"] != fwmanage.BackendNone {
		t.Fatalf("没有后端时应返回 none: %v", got)
	}
	code, got = serve(t, m, "POST", "/rules", `{"spec":{"family":"inet","table":"filter","chain":"input"}}`)
	if code != http.StatusBadRequest {
		t.Fatalf("没有后端时写入应返回 400: %d %v", code, got)
	}
}

// 规则与集合的 ID 解析：四段式拆开，其他格式只保留 ID。
func TestRefParsing(t *testing.T) {
	ref := ruleRef("inet:filter:input:12")
	if ref.ID != "inet:filter:input:12" || ref.Family != "inet" || ref.Table != "filter" || ref.Chain != "input" || ref.Handle != "12" {
		t.Fatalf("四段式解析不对: %+v", ref)
	}
	ref = ruleRef("fw4:cfg:rule3")
	if ref.ID != "fw4:cfg:rule3" || ref.Family != "" || ref.Handle != "" {
		t.Fatalf("非四段式只应保留 ID: %+v", ref)
	}
	sref := setRef("ip:filter:blocklist")
	if sref.Family != "ip" || sref.Table != "filter" || sref.Name != "blocklist" {
		t.Fatalf("集合 ID 解析不对: %+v", sref)
	}
	sref = setRef("fw4:cfg:badhosts")
	if sref.ID != "fw4:cfg:badhosts" || sref.Name != "" {
		t.Fatalf("非三段式集合只应保留 ID: %+v", sref)
	}
}

// 成员操作只接受 add、del、flush。
func TestSetMembersActionValidation(t *testing.T) {
	m := newTestModule(t)
	code, got := serve(t, m, "POST", "/sets/ip:filter:block/members", `{"action":"bogus","members":[{"value":"1.2.3.4"}]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("非法 action 应返回 400: %d %v", code, got)
	}
}

// noExec 模拟没有任何防火墙命令。
type noExec struct{}

func (noExec) LookPath(string) string { return "" }

func (noExec) Run(_ context.Context, _ string, name string, args ...string) (string, error) {
	return "", &fwmanage.CommandError{Command: name, Message: "unexpected"}
}

// noFS 模拟没有配置文件。
type noFS struct{}

func (noFS) ReadFile(string) ([]byte, error)  { return nil, os.ErrNotExist }
func (noFS) WriteFile(string, []byte) error   { return os.ErrPermission }
func (noFS) Stat(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
func (noFS) Rename(string, string) error      { return os.ErrPermission }
