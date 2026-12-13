package portforward

import (
	"sort"
	"sync"
	"time"
)

// ConnInfo 描述一条活动连接（TCP 连接或 UDP 会话），用于管理界面的活动连接列表。
type ConnInfo struct {
	ID       uint64    `json:"id"`
	RuleKey  string    `json:"ruleKey"`
	RuleName string    `json:"ruleName"`
	Protocol string    `json:"protocol"` // 监听协议，如 tcp、tcp4、udp
	Listen   string    `json:"listen"`   // 监听地址，addr:port
	Client   string    `json:"client"`   // 访客地址
	Target   string    `json:"target"`   // 实际连接的目标地址
	Since    time.Time `json:"since"`    // 连接建立时间
}

// connTracker 登记全模块的活动连接，供列表与断开使用。
type connTracker struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]*trackedConn
}

// trackedConn 是一条被登记的连接。done 保证 closeFn 只调用一次。
type trackedConn struct {
	info    ConnInfo
	closeFn func()
	done    bool
}

func newConnTracker() *connTracker {
	return &connTracker{m: map[uint64]*trackedConn{}}
}

// add 登记一条连接，分配自增 ID（从 1 开始）并返回。
func (t *connTracker) add(info ConnInfo, closeFn func()) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.next == 0 {
		t.next = 1
	}
	id := t.next
	t.next++
	info.ID = id
	t.m[id] = &trackedConn{info: info, closeFn: closeFn}
	return id
}

// remove 删除指定连接，不调用 closeFn。
func (t *connTracker) remove(id uint64) {
	t.mu.Lock()
	delete(t.m, id)
	t.mu.Unlock()
}

// list 按 ID 升序列出全部活动连接，空列表返回非 nil 空切片以便 JSON 序列化为 []。
func (t *connTracker) list() []ConnInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ConnInfo, 0, len(t.m))
	for _, tc := range t.m {
		out = append(out, tc.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// closeConn 断开指定连接：加锁标记 done 并从 map 删除，解锁后再调用 closeFn，避免死锁。
// 重复或不存在时返回 false。
func (t *connTracker) closeConn(id uint64) bool {
	t.mu.Lock()
	tc := t.m[id]
	if tc == nil || tc.done {
		t.mu.Unlock()
		return false
	}
	tc.done = true
	delete(t.m, id)
	t.mu.Unlock()
	if tc.closeFn != nil {
		tc.closeFn()
	}
	return true
}
