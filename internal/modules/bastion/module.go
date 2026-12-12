package bastion

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/crud"
	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/logbuf"
	"github.com/wangwanjie/gately/internal/module"
)

// ID 是模块标识。
const ID = "bastion"

type fileConfig struct {
	Settings Settings `json:"settings"`
	Hosts    []Host   `json:"hosts"`
	Users    []User   `json:"users"`
}

// Module 是 SSH 堡垒机模块。
type Module struct {
	mu    sync.Mutex
	store *config.Store
	logs  *logbuf.Buffer
	cfg   fileConfig

	parentCtx context.Context
	ctx       context.Context
	cancel    context.CancelFunc
	listener  net.Listener
	server    *ssh.ServerConfig
	sem       chan struct{}
	hostKey   ssh.Signer

	active  map[string]*activeSession
	conns   map[net.Conn]struct{}
	records *sessionStore
	wg      sync.WaitGroup
}

// New 创建模块实例。
func New() *Module {
	return &Module{active: map[string]*activeSession{}, conns: map[net.Conn]struct{}{}}
}

func (m *Module) ID() string { return ID }

func (m *Module) Title() string { return "SSH 堡垒机" }

func (m *Module) Init(env module.Env) error {
	m.store = env.Store
	m.logs = env.Logs
	m.cfg = fileConfig{Settings: defaultSettings()}
	if _, err := m.store.Load(ID, &m.cfg); err != nil {
		return err
	}
	m.cfg.Settings.normalize()
	for i := range m.cfg.Hosts {
		if m.cfg.Hosts[i].Port <= 0 {
			m.cfg.Hosts[i].Port = 22
		}
		if m.cfg.Hosts[i].AuthType == "" {
			m.cfg.Hosts[i].AuthType = "password"
		}
	}
	signer, err := loadOrCreateServerKey(m.store.Dir())
	if err != nil {
		return err
	}
	m.hostKey = signer
	m.records = newSessionStore(m.store, m.cfg.Settings.RecordLimit)
	if err := m.records.load(); err != nil {
		return err
	}
	return nil
}

func (m *Module) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.parentCtx = ctx
	if !m.cfg.Settings.Enable {
		m.logs.Logger("").Infof("模块已禁用")
		return nil
	}
	return m.startLocked()
}

func (m *Module) startLocked() error {
	if m.parentCtx == nil || m.cfg.Settings.ListenPort <= 0 {
		return nil
	}
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  6,
		ServerVersion: "SSH-2.0-Gately-Bastion",
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			return m.authenticatePassword(meta, password)
		},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return m.authenticatePublicKey(meta, key)
		},
		KeyboardInteractiveCallback: func(meta ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(answers) == 0 {
				return nil, errors.New("密码认证失败")
			}
			return m.authenticatePassword(meta, []byte(answers[0]))
		},
	}
	cfg.AddHostKey(m.hostKey)
	addr := net.JoinHostPort(m.cfg.Settings.ListenAddress, strconv.Itoa(m.cfg.Settings.ListenPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("SSH 监听 %s 失败: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(m.parentCtx)
	m.listener = ln
	m.server = cfg
	m.ctx = ctx
	m.cancel = cancel
	sem := make(chan struct{}, m.cfg.Settings.MaxSessions)
	m.sem = sem
	m.logs.Logger("").Infof("SSH 服务已启动，监听 %s", addr)
	m.wg.Add(1)
	go m.acceptLoop(ctx, ln, cfg, sem)
	return nil
}

func (m *Module) acceptLoop(ctx context.Context, ln net.Listener, cfg *ssh.ServerConfig, sem chan struct{}) {
	defer m.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			m.logs.Logger("").Warnf("接受 SSH 连接失败: %v", err)
			continue
		}
		select {
		case sem <- struct{}{}:
			if ctx.Err() != nil {
				_ = conn.Close()
				<-sem
				continue
			}
			m.mu.Lock()
			if ctx.Err() != nil || m.ctx == nil {
				m.mu.Unlock()
				_ = conn.Close()
				<-sem
				continue
			}
			m.conns[conn] = struct{}{}
			m.mu.Unlock()
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				defer func() { <-sem }()
				defer func() {
					m.mu.Lock()
					delete(m.conns, conn)
					m.mu.Unlock()
				}()
				m.handleConn(ctx, conn, cfg)
			}()
		default:
			_ = conn.Close()
			m.logs.Logger("").Warnf("并发会话已满，拒绝来自 %s 的连接", conn.RemoteAddr())
		}
	}
}

func (m *Module) Stop() error {
	m.mu.Lock()
	m.stopLocked()
	m.mu.Unlock()
	m.wg.Wait()
	return nil
}

func (m *Module) stopLocked() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.listener != nil {
		_ = m.listener.Close()
		m.listener = nil
	}
	for id, s := range m.active {
		s.close()
		delete(m.active, id)
	}
	for conn := range m.conns {
		_ = conn.Close()
		delete(m.conns, conn)
	}
	m.ctx = nil
	m.server = nil
	m.sem = nil
}

// restartLocked 重启 SSH 监听；已有会话会被断开。
func (m *Module) restartLocked() error {
	m.stopLocked()
	if !m.cfg.Settings.Enable || m.parentCtx == nil {
		return nil
	}
	return m.startLocked()
}

func (m *Module) saveLocked() error {
	return m.store.Save(ID, m.cfg)
}

func (m *Module) Routes(r module.Router) {
	hosts := &crud.Collection[Host]{
		Mu:       &m.mu,
		Items:    &m.cfg.Hosts,
		Save:     m.saveLocked,
		Key:      func(h *Host) *string { return &h.Key },
		Enabled:  func(h *Host) *bool { return &h.Enable },
		Group:    func(h *Host) *string { return &h.Group },
		Validate: func(h *Host) error { return h.Validate() },
		Check:    m.checkHost,
		Merge:    keepHostSecrets,
		Copy:     keepHostSecrets,
		View:     func(h *Host) any { return viewHost(h) },
		BeforeRemove: func(h *Host) error {
			for _, u := range m.cfg.Users {
				if slicesContains(u.HostKeys, h.Key) {
					return fmt.Errorf("账号 %s 仍绑定该主机，请先解除绑定", u.Account)
				}
			}
			return nil
		},
		Changed: func(key string) {
			m.closeDisabledHostLocked(key)
		},
		Removed: func(key string) {
			m.closeSessionsLocked(func(s *activeSession) bool { return s.hostKey == key })
		},
	}
	hosts.Register(r, "/hosts")

	users := &crud.Collection[User]{
		Mu:       &m.mu,
		Items:    &m.cfg.Users,
		Save:     m.saveLocked,
		Key:      func(u *User) *string { return &u.Key },
		Enabled:  func(u *User) *bool { return &u.Enable },
		Group:    func(u *User) *string { return &u.Group },
		Validate: func(u *User) error { return u.Validate() },
		Check:    m.checkUser,
		Merge:    keepUserSecrets,
		Copy:     keepUserSecrets,
		View:     func(u *User) any { return viewUser(u) },
		Changed: func(key string) {
			m.closeSessionsLocked(func(s *activeSession) bool { return s.userKey == key })
		},
		Removed: func(key string) {
			m.closeSessionsLocked(func(s *activeSession) bool { return s.userKey == key })
		},
	}
	users.Register(r, "/users")

	r.HandleFunc("GET /settings", m.handleGetSettings)
	r.HandleFunc("PUT /settings", m.handlePutSettings)
	r.HandleFunc("GET /sessions", m.handleSessions)
	r.HandleFunc("GET /sessions/{id}", m.handleSessionDetail)
	r.HandleFunc("DELETE /sessions", m.handleClearSessions)
	r.HandleFunc("POST /sessions/{id}/kill", m.handleKillSession)
	module.DocOf(r, "GET /settings", module.Doc{Summary: "读取堡垒机设置", Resp: &SettingsView{}})
	module.DocOf(r, "PUT /settings", module.Doc{Summary: "保存堡垒机设置", Req: &Settings{}, Resp: &SettingsView{}})
	module.DocOf(r, "GET /sessions", module.Doc{Summary: "查询 SSH 访问记录"})
	module.DocOf(r, "GET /sessions/{id}", module.Doc{Summary: "读取访问详情与命令"})
	module.DocOf(r, "DELETE /sessions", module.Doc{Summary: "清空访问记录"})
	module.DocOf(r, "POST /sessions/{id}/kill", module.Doc{Summary: "断开在线会话"})
}

func (m *Module) checkHost(h *Host) error {
	for i := range m.cfg.Hosts {
		if m.cfg.Hosts[i].Key != h.Key && strings.EqualFold(m.cfg.Hosts[i].Name, h.Name) {
			return fmt.Errorf("主机名称 %q 已存在", h.Name)
		}
	}
	return nil
}

func (m *Module) checkUser(u *User) error {
	for i := range m.cfg.Users {
		if m.cfg.Users[i].Key != u.Key && m.cfg.Users[i].Account == u.Account {
			return fmt.Errorf("登录账号 %q 已存在", u.Account)
		}
	}
	for _, key := range u.HostKeys {
		found := false
		for i := range m.cfg.Hosts {
			if m.cfg.Hosts[i].Key == key {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("引用的主机 %q 不存在", key)
		}
	}
	return nil
}

func (m *Module) settingsViewLocked() SettingsView {
	return SettingsView{Settings: m.cfg.Settings, HostKeyFingerprint: ssh.FingerprintSHA256(m.hostKey.PublicKey())}
}

func (m *Module) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	v := m.settingsViewLocked()
	m.mu.Unlock()
	httpx.OK(w, v)
}

func (m *Module) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var req SettingsView
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	req.Settings.normalize()
	if err := req.Settings.validate(); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	m.mu.Lock()
	old := m.cfg.Settings
	needRestart := old.Enable != req.Enable || old.ListenAddress != req.ListenAddress ||
		old.ListenPort != req.ListenPort || old.MaxSessions != req.MaxSessions
	m.cfg.Settings = req.Settings
	m.records.setLimit(req.RecordLimit)
	if err := m.saveLocked(); err != nil {
		m.cfg.Settings = old
		m.records.setLimit(old.RecordLimit)
		m.mu.Unlock()
		httpx.Error(w, http.StatusInternalServerError, "%v", err)
		return
	}
	if needRestart {
		if err := m.restartLocked(); err != nil {
			m.cfg.Settings = old
			m.records.setLimit(old.RecordLimit)
			_ = m.saveLocked()
			_ = m.restartLocked()
			m.mu.Unlock()
			httpx.Error(w, http.StatusBadRequest, "%v", err)
			return
		}
	}
	v := m.settingsViewLocked()
	m.mu.Unlock()
	httpx.OK(w, v)
}

func (m *Module) handleSessions(w http.ResponseWriter, r *http.Request) {
	q := sessionQuery{
		User:   r.URL.Query().Get("user"),
		Host:   r.URL.Query().Get("host"),
		IP:     r.URL.Query().Get("ip"),
		Status: r.URL.Query().Get("status"),
	}
	q.Limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	q.Offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, online := m.records.list(q)
	httpx.OK(w, map[string]any{"items": items, "total": total, "online": online})
}

func (m *Module) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	rec, ok := m.records.get(r.PathValue("id"))
	if !ok {
		httpx.Error(w, http.StatusNotFound, "访问记录不存在")
		return
	}
	httpx.OK(w, map[string]any{"session": rec.view(), "commands": rec.Commands})
}

func (m *Module) handleClearSessions(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	online := len(m.active)
	m.mu.Unlock()
	if online > 0 {
		httpx.Error(w, http.StatusConflict, "仍有 %d 个在线会话，请先断开", online)
		return
	}
	if err := m.records.clear(); err != nil {
		httpx.Error(w, http.StatusInternalServerError, "%v", err)
		return
	}
	httpx.OK(w, map[string]bool{"ok": true})
}

func (m *Module) handleKillSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	m.mu.Lock()
	s := m.active[id]
	m.mu.Unlock()
	if s == nil {
		httpx.Error(w, http.StatusNotFound, "会话不在线")
		return
	}
	s.close()
	httpx.OK(w, map[string]bool{"ok": true})
}

// Summary 实现 module.Summarizer。
func (m *Module) Summary() []module.SummaryItem {
	m.mu.Lock()
	users := len(m.cfg.Users)
	hosts := len(m.cfg.Hosts)
	online := len(m.active)
	enabled := m.cfg.Settings.Enable
	m.mu.Unlock()
	level := "ok"
	if !enabled {
		level = "info"
	}
	return []module.SummaryItem{
		{Label: "堡垒机账号", Value: strconv.Itoa(users)},
		{Label: "后端主机", Value: strconv.Itoa(hosts)},
		{Label: "在线 SSH 会话", Value: strconv.Itoa(online), Level: level},
	}
}

// activeSession 记录一个在线 SSH 连接，供管理界面查看与踢出。
type activeSession struct {
	id      string
	userKey string
	hostKey string
	conn    io.Closer
	closed  sync.Once
}

// closeSessionsLocked 关闭满足条件的在线会话；调用方需持有 m.mu。
func (m *Module) closeSessionsLocked(match func(*activeSession) bool) {
	for _, s := range m.active {
		if match(s) {
			s.close()
		}
	}
}

func (m *Module) closeDisabledHostLocked(key string) {
	for i := range m.cfg.Hosts {
		if m.cfg.Hosts[i].Key == key && !m.cfg.Hosts[i].Enable {
			m.closeSessionsLocked(func(s *activeSession) bool { return s.hostKey == key })
			return
		}
	}
}

func (s *activeSession) close() {
	s.closed.Do(func() {
		_ = s.conn.Close()
	})
}
