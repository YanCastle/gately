package proxy

import (
	"fmt"

	"github.com/wangwanjie/gately/internal/module"
)

// Summary 实现 module.Summarizer。
func (m *Module) Summary() []module.SummaryItem {
	m.mu.Lock()
	defer m.mu.Unlock()
	enabled, conns, open := 0, int64(0), 0
	for _, r := range m.cfg.Rules {
		if r.Enable {
			enabled++
		}
		if r.Enable && anonymous(r) {
			open++
		}
	}
	for _, r := range m.runners {
		conns += r.stats.ActiveConns.Load()
	}
	level := "ok"
	if len(m.errors) > 0 {
		level = "error"
	}
	items := []module.SummaryItem{
		{Label: "运行中", Value: fmt.Sprintf("%d / %d", len(m.runners), enabled), Level: level},
		{Label: "活动连接", Value: fmt.Sprint(conns)},
	}
	if open > 0 {
		items = append(items, module.SummaryItem{
			Label: "未受保护的代理",
			Value: fmt.Sprintf("%d 条规则没有账号、名单或敲门限制", open),
			Level: "warn",
		})
	}
	return items
}
