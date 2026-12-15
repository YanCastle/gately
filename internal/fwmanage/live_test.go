//go:build linux

package fwmanage

// 本文件是真实环境下的冒烟测试：需要 root 才能读写防火墙，默认跳过。
// 在有 nft / iptables 的机器上执行：GATELY_FW_LIVE=1 go test ./internal/fwmanage/ -run TestLive -v

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestLiveStatus 探测真实环境的后端，打印状态与快照概况。没有权限时只验证探测结果合理。
func TestLiveStatus(t *testing.T) {
	if os.Getenv("GATELY_FW_LIVE") == "" {
		t.Skip("设置 GATELY_FW_LIVE=1 运行真实环境测试")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m := NewManager(DefaultDeps())
	st := m.Status(ctx)
	t.Logf("backend=%s version=%q available=%v writable=%v reason=%q error=%q", st.Backend, st.Version, st.Available, st.Writable, st.Reason, st.Error)
	for _, b := range st.Backends {
		t.Logf("detected: %s version=%q available=%v writable=%v err=%q", b.Kind, b.Version, b.Available, b.Writable, b.Error)
	}
	if st.Backend == BackendNone {
		return
	}
	snap, err := m.Snapshot(ctx)
	if err != nil {
		if IsPermission(err) || IsReadOnly(err) {
			t.Logf("没有权限读取规则（预期）：%v", err)
			return
		}
		t.Fatalf("读取快照失败: %v", err)
	}
	t.Logf("快照: %d 表 %d 链 %d 规则 %d 集合（后端 %s %s）", len(snap.Tables), len(snap.Chains), len(snap.Rules), len(snap.Sets), snap.Backend, snap.Version)
	for i, r := range snap.Rules {
		if i >= 5 {
			break
		}
		t.Logf("规则 %s: %s", r.ID, r.Raw)
	}
	for i, s := range snap.Sets {
		if i >= 5 {
			break
		}
		t.Logf("集合 %s: type=%s members=%d", s.ID, s.Type, len(s.Members))
	}
}
