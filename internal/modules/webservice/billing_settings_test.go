package webservice

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// newBillingTestModule 创建一个只做设置读写的模块实例（不启动监听）。
func newBillingTestModule(t *testing.T) *Module {
	t.Helper()
	st, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := New(nil, nil)
	if err := m.Init(module.Env{Store: st, Logs: logbuf.New(50, log.New(io.Discard, "", 0))}); err != nil {
		t.Fatal(err)
	}
	// 模拟模块已经启动：热更新时导出器用 m.ctx 作为父上下文
	m.ctx = context.Background()
	t.Cleanup(stopBilling)
	return m
}

func putSettings(t *testing.T, m *Module, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/webservice/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	m.handlePutSettings(w, req)
	return w.Code, w.Body.String()
}

// 计费设置保存后立即生效，停用后清除，省略 billing 字段时保留原值。
func TestBillingSettingsHotReload(t *testing.T) {
	m := newBillingTestModule(t)

	code, body := putSettings(t, m, `{"billing":{"enable":true,"url":"http://127.0.0.1:5080","org":"default","stream":"it","user":"u","password":"secret"}}`)
	if code != http.StatusOK {
		t.Fatalf("保存失败（%d）: %s", code, body)
	}
	if currentBilling() == nil {
		t.Fatal("开启计费后应建立导出器")
	}
	got := m.cfg.Settings.Billing
	if !got.Enable || got.URL != "http://127.0.0.1:5080" || got.Stream != "it" || got.Password != "secret" {
		t.Fatalf("保存的设置不对: %+v", got)
	}
	if !strings.Contains(body, crud.Mask("secret")) {
		t.Errorf("响应里的密码应脱敏: %s", body)
	}

	// 省略 billing 的保存不能把计费设置清空
	code, body = putSettings(t, m, `{"enable":true}`)
	if code != http.StatusOK {
		t.Fatalf("保存失败（%d）: %s", code, body)
	}
	if got := m.cfg.Settings.Billing; !got.Enable || got.URL != "http://127.0.0.1:5080" || got.Password != "secret" {
		t.Fatalf("省略 billing 时应保留原值: %+v", got)
	}
	if currentBilling() == nil {
		t.Error("保留设置后导出器应继续存在")
	}

	// 提交脱敏的密码占位符时沿用原密码
	code, body = putSettings(t, m, `{"billing":{"enable":true,"url":"http://127.0.0.1:5081","stream":"it","password":"`+crud.Mask("secret")+`"}}`)
	if code != http.StatusOK {
		t.Fatalf("保存失败（%d）: %s", code, body)
	}
	if got := m.cfg.Settings.Billing; got.Password != "secret" || got.URL != "http://127.0.0.1:5081" {
		t.Fatalf("脱敏占位符应沿用原密码: %+v", got)
	}

	// 停用后导出器清除
	code, body = putSettings(t, m, `{"billing":{"enable":false}}`)
	if code != http.StatusOK {
		t.Fatalf("保存失败（%d）: %s", code, body)
	}
	if currentBilling() != nil {
		t.Error("停用计费后应清除导出器")
	}
}

// 计费设置的地址与名称在保存时校验。
func TestBillingSettingsValidateOnSave(t *testing.T) {
	m := newBillingTestModule(t)
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"地址不完整", `{"billing":{"enable":true,"url":"not-a-url"}}`, http.StatusBadRequest},
		{"组织名带斜线", `{"billing":{"enable":true,"url":"http://oo","org":"a/b"}}`, http.StatusBadRequest},
		{"流名为父目录", `{"billing":{"enable":true,"url":"http://oo","stream":".."}}`, http.StatusBadRequest},
		{"未开启不校验", `{"billing":{"enable":false,"url":"not-a-url"}}`, http.StatusOK},
	} {
		code, body := putSettings(t, m, tc.body)
		if code != tc.want {
			t.Errorf("%s: 状态码 = %d，期望 %d（%s）", tc.name, code, tc.want, body)
		}
	}
}
