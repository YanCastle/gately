package portforward

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/l4proxy"
	"github.com/wangwanjie/gately/internal/logbuf"
)

// tcpSilent 是只接受连接、从不发送数据的 TCP 目标（客户端先发言的协议，如 HTTP、TLS）。
func tcpSilent(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// tcpBanner 是连接后先发送问候语的 TCP 目标（服务端先发言的协议，如 SSH、FTP）。
func tcpBanner(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("SSH-2.0-test\r\n"))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// 连接后双方都不发数据的空连接按首个数据超时断开并释放名额；服务端先发言的连接不受影响。
func TestTCPFirstDataTimeout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target int
		closed bool
	}{
		{"双方都不发数据", tcpSilent(t), true},
		{"服务端先发言", tcpBanner(t), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listenPort := freePort(t, "tcp")
			rule := Rule{
				Protocols: []string{"tcp4"}, ListenAddress: "127.0.0.1", ListenPorts: strconv.Itoa(listenPort),
				TargetAddresses: []string{"127.0.0.1"}, TargetPorts: strconv.Itoa(tc.target),
			}
			r := testRunner(rule)
			r.current().settings.FirstDataTimeout = 1
			if err := r.start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer r.stop()
			c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			start := time.Now()
			_ = c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			if tc.closed {
				if err == nil {
					t.Fatalf("空连接不应收到数据: %q", buf[:n])
				}
				var ne net.Error
				if d := time.Since(start); (errors.As(err, &ne) && ne.Timeout()) || d < 800*time.Millisecond {
					t.Fatalf("空连接应在约 1 秒后被断开: %v（%v）", err, d)
				}
				deadline := time.Now().Add(2 * time.Second)
				for r.stats.ActiveConns.Load() != 0 && time.Now().Before(deadline) {
					time.Sleep(20 * time.Millisecond)
				}
				if r.stats.ActiveConns.Load() != 0 {
					t.Fatal("断开后应释放连接名额")
				}
				return
			}
			if err != nil || string(buf[:n]) != "SSH-2.0-test\r\n" {
				t.Fatalf("应收到服务端的问候语: %q %v", buf[:n], err)
			}
			// 之后双方长时间不发数据也不断开
			time.Sleep(1500 * time.Millisecond)
			if _, err := c.Write([]byte("SSH-2.0-client\r\n")); err != nil {
				t.Fatal(err)
			}
			if r.stats.ActiveConns.Load() != 1 {
				t.Fatal("已有数据往来的连接不应因首个数据超时断开")
			}
		})
	}
}

// 单来源上限：未设置时取最大连接数的一半，规则设置优先于全局默认值；首个数据超时 0 表示默认 60 秒。
func TestEffectiveConnLimits(t *testing.T) {
	s := defaultSettings()
	if s.FirstDataTimeout != 60 {
		t.Fatalf("首个数据超时默认应为 60 秒: %d", s.FirstDataTimeout)
	}
	cases := []struct {
		rule Rule
		def  int
		want l4proxy.Limits
	}{
		{Rule{}, 0, l4proxy.Limits{Max: 256, PerSource: 128}},
		{Rule{MaxConnections: 10}, 0, l4proxy.Limits{Max: 10, PerSource: 5}},
		{Rule{MaxConnections: 1}, 0, l4proxy.Limits{Max: 1, PerSource: 1}},
		{Rule{}, 32, l4proxy.Limits{Max: 256, PerSource: 32}},
		{Rule{MaxConnsPerSource: 8}, 32, l4proxy.Limits{Max: 256, PerSource: 8}},
		{Rule{MaxConnections: 4, MaxConnsPerSource: 100}, 0, l4proxy.Limits{Max: 4, PerSource: 4}},
	}
	for _, c := range cases {
		st := s
		st.DefaultMaxConnsPerSource = c.def
		if got, _ := effectiveLimits(c.rule, st); !got.Equal(c.want) {
			t.Fatalf("%+v / 默认 %d: %+v，应为 %+v", c.rule, c.def, got, c.want)
		}
	}
	z := Settings{FirstDataTimeout: 0, DefaultMaxConnsPerSource: -3}
	z.normalize()
	if z.FirstDataTimeout != 60 || z.DefaultMaxConnsPerSource != 0 {
		t.Fatalf("规范化结果不对: %+v", z)
	}
	big := Settings{FirstDataTimeout: 99999}
	big.normalize()
	if big.FirstDataTimeout != 3600 {
		t.Fatalf("首个数据超时上限应为 3600 秒: %d", big.FirstDataTimeout)
	}
	bad := Rule{Protocols: []string{"tcp"}, ListenPorts: "1", TargetPorts: "1", TargetAddresses: []string{"127.0.0.1"}, MaxConnsPerSource: -1}
	if err := bad.Validate(); err == nil {
		t.Fatal("单来源上限为负数应校验失败")
	}
}

// 不受单来源限制的来源：保存时去空白去重并校验格式，生效到端口上限，列表变化时重新监听。
func TestPerSourceExemptSettings(t *testing.T) {
	s := defaultSettings()
	s.PerSourceExempt = []string{" 198.51.100.7 ", "", "2001:db8:9::/48", "198.51.100.7"}
	s.normalize()
	if !slices.Equal(s.PerSourceExempt, []string{"198.51.100.7", "2001:db8:9::/48"}) {
		t.Fatalf("规范化结果不对: %q", s.PerSourceExempt)
	}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	got, _ := effectiveLimits(Rule{}, s)
	want := l4proxy.Limits{Max: 256, PerSource: 128, Exempt: []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32"), netip.MustParsePrefix("2001:db8:9::/48")}}
	if !got.Equal(want) {
		t.Fatalf("豁免列表应生效到端口上限: %+v", got)
	}
	r := &runner{rule: Rule{}, settings: defaultSettings()}
	if r.canUpdate(Rule{}, s) {
		t.Fatal("豁免列表变化时应重新监听")
	}
	bad := defaultSettings()
	bad.PerSourceExempt = []string{"relay.example.com"}
	if err := bad.validate(); err == nil {
		t.Fatal("非 IP/CIDR 应校验失败")
	}
	// 配置文件中手工写错时整体忽略，不影响规则启动
	ign, _ := effectiveLimits(Rule{}, bad)
	if len(ign.Exempt) != 0 {
		t.Fatalf("格式错误的豁免列表应忽略: %+v", ign.Exempt)
	}
}

// TestConnTracker 验证活动连接登记表的 ID 分配、排序、断开与删除行为。
func TestConnTracker(t *testing.T) {
	tr := newConnTracker()
	if got := tr.list(); got == nil || len(got) != 0 {
		t.Fatalf("空列表应为非 nil 空切片: %#v", got)
	}
	// 序列化空列表应为 [] 而不是 null
	raw, _ := json.Marshal(tr.list())
	if string(raw) != "[]" {
		t.Fatalf("空列表 JSON = %s，期望 []", raw)
	}
	var calls atomic.Int32
	id1 := tr.add(ConnInfo{RuleKey: "r1", Since: time.Now()}, nil)
	id2 := tr.add(ConnInfo{RuleKey: "r2", Since: time.Now()}, func() { calls.Add(1) })
	if id1 != 1 || id2 != 2 {
		t.Fatalf("ID 应从 1 自增: id1=%d id2=%d", id1, id2)
	}
	list := tr.list()
	if len(list) != 2 || list[0].ID != 1 || list[1].ID != 2 || list[0].RuleKey != "r1" {
		t.Fatalf("列表应按 ID 升序: %+v", list)
	}
	// closeConn 只调用一次 closeFn，重复关闭返回 false
	if !tr.closeConn(id2) || calls.Load() != 1 {
		t.Fatalf("closeConn 应成功且调用一次 closeFn, calls=%d", calls.Load())
	}
	if tr.closeConn(id2) || calls.Load() != 1 {
		t.Fatalf("重复 closeConn 应返回 false 且不重复调用 closeFn")
	}
	if list := tr.list(); len(list) != 1 || list[0].ID != id1 {
		t.Fatalf("断开后列表应只剩一条: %+v", list)
	}
	// remove 不调用 closeFn
	tr.remove(id1)
	if list := tr.list(); len(list) != 0 || calls.Load() != 1 {
		t.Fatalf("remove 后列表应为空且不调用 closeFn: %+v", list)
	}
	if tr.closeConn(999) {
		t.Fatal("关闭不存在的连接应返回 false")
	}
}

// TestConnTrackerConcurrent 并发 add/close/remove 不应触发数据竞争或死锁。
func TestConnTrackerConcurrent(t *testing.T) {
	tr := newConnTracker()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				id := tr.add(ConnInfo{}, func() {})
				_ = tr.list()
				if j%2 == 0 {
					tr.closeConn(id)
				} else {
					tr.remove(id)
				}
			}
		}()
	}
	wg.Wait()
	if got := len(tr.list()); got != 0 {
		t.Fatalf("并发操作结束后列表应为空, 实际 %d", got)
	}
}

// TestTCPConnectionTrackingAndClose 验证 TCP 连接登记与通过接口断开的行为。
func TestTCPConnectionTrackingAndClose(t *testing.T) {
	targetPort := tcpSilent(t)
	listenPort := freePort(t, "tcp")
	rule := Rule{
		Key: "r-tcp", Name: "TCP 规则", Protocols: []string{"tcp4"}, ListenAddress: "127.0.0.1",
		ListenPorts: strconv.Itoa(listenPort), TargetAddresses: []string{"127.0.0.1"}, TargetPorts: strconv.Itoa(targetPort),
	}
	r := testRunner(rule)
	if err := r.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer r.stop()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// 等待连接登记完成
	var list []ConnInfo
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		list = r.conns.list()
		if len(list) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(list) != 1 {
		t.Fatalf("应登记 1 条 TCP 连接, 实际 %d", len(list))
	}
	info := list[0]
	if info.Client == "" || info.Target == "" {
		t.Fatalf("client/target 不应为空: %+v", info)
	}
	if info.Protocol != "tcp4" || info.Listen != addr || info.RuleKey != rule.Key || info.RuleName != rule.Name {
		t.Fatalf("连接信息不正确: %+v", info)
	}

	// 通过模块 handler 断开连接
	m := New()
	m.conns = r.conns
	req := httptest.NewRequest(http.MethodDelete, "/api/portforward/connections/"+strconv.FormatUint(info.ID, 10), nil)
	req.SetPathValue("id", strconv.FormatUint(info.ID, 10))
	rec := httptest.NewRecorder()
	m.handleCloseConnection(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("断开应返回 200, 实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp["closed"] {
		t.Fatalf("响应体应为 closed=true: %s", rec.Body.String())
	}

	// 客户端读应得到 EOF/错误
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("断开后客户端读应失败")
	}
	deadline = time.Now().Add(3 * time.Second)
	for len(r.conns.list()) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := r.conns.list(); len(got) != 0 {
		t.Fatalf("断开后列表应变空, 实际 %+v", got)
	}
}

// TestConnectionHandlers 验证列表与断开接口的错误状态码。
func TestConnectionHandlers(t *testing.T) {
	m := New()
	// 空列表应返回 []
	rec := httptest.NewRecorder()
	m.handleListConnections(rec, httptest.NewRequest(http.MethodGet, "/api/portforward/connections", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "[]\n" {
		t.Fatalf("空列表响应 = %q", rec.Body.String())
	}
	// 非法编号返回 400
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/api/portforward/connections/abc", nil)
	req.SetPathValue("id", "abc")
	m.handleCloseConnection(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法编号应返回 400, 实际 %d", rec.Code)
	}
	// 不存在的编号返回 404
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/portforward/connections/999", nil)
	req.SetPathValue("id", "999")
	m.handleCloseConnection(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的编号应返回 404, 实际 %d", rec.Code)
	}
}

// TestSettingsLogConnectionsPersistence 验证 PUT /settings 接受 logConnections 并能读回与持久化。
func TestSettingsLogConnectionsPersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := config.Open(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	m := New()
	m.store = store
	m.logs = logbuf.New(100, log.New(io.Discard, "", 0))
	m.cfg = fileConfig{Settings: defaultSettings()}

	s := defaultSettings()
	s.LogConnections = true
	body, _ := json.Marshal(s)
	req := httptest.NewRequest(http.MethodPut, "/api/portforward/settings", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	m.handlePutSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT 应返回 200, 实际 %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	m.handleGetSettings(rec, httptest.NewRequest(http.MethodGet, "/api/portforward/settings", nil))
	var got Settings
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.LogConnections {
		t.Fatalf("GET 应返回 logConnections=true: %s", rec.Body.String())
	}

	// 断开连接不应写配置文件：记录文件内容前后一致
	before, err := os.ReadFile(filepath.Join(store.Dir(), ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	m.conns.add(ConnInfo{}, func() {})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/portforward/connections/1", nil)
	req.SetPathValue("id", "1")
	m.handleCloseConnection(rec, req)
	after, _ := os.ReadFile(filepath.Join(store.Dir(), ID+".json"))
	if !bytes.Equal(before, after) {
		t.Fatal("断开连接不应修改配置文件")
	}

	// 文件里确实写入了 logConnections
	want := string([]byte{34}) + "logConnections" + string([]byte{34}) + ": true"
	if !strings.Contains(string(before), want) {
		t.Fatalf("配置文件应含 logConnections: %s", before)
	}
}

// TestConnfLogLevel 验证连接日志开关：开启时走 info，关闭时走 debug。
func TestConnfLogLevel(t *testing.T) {
	for _, tc := range []struct {
		name      string
		logConns  bool
		wantLevel string
	}{
		{"开关关闭", false, logbuf.LevelDebug},
		{"开关开启", true, logbuf.LevelInfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := logbuf.New(10, log.New(io.Discard, "", 0))
			rt := newRoute(Rule{}, Settings{LogConnections: tc.logConns}, buf.Logger("test"))
			rt.connf("%s -> %s 已连接", "client", "target")
			entries := buf.Query(0, 0, 0, nil)
			if len(entries) != 1 {
				t.Fatalf("应记录 1 条日志, 实际 %d", len(entries))
			}
			if entries[0].Level != tc.wantLevel {
				t.Fatalf("日志级别 = %s, 期望 %s", entries[0].Level, tc.wantLevel)
			}
		})
	}
}
