package bastion

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/wangwanjie/gately/internal/config"
)

const sessionRecordName = "bastion_sessions"

// 会话状态
const (
	StatusOnline = "online"
	StatusClosed = "closed"
	StatusFailed = "failed"
)

// Session 是一次 SSH 访问记录。Commands 只保存 exec 命令，交互 shell 的按键不逐条记录。
type Session struct {
	ID        string     `json:"id"`
	UserKey   string     `json:"userKey"`
	UserName  string     `json:"userName"`
	Account   string     `json:"account"`
	HostKey   string     `json:"hostKey"`
	HostName  string     `json:"hostName"`
	ClientIP  string     `json:"clientIP"`
	StartedAt time.Time  `json:"startedAt"`
	EndedAt   *time.Time `json:"endedAt,omitempty"`
	Status    string     `json:"status"`
	Commands  []string   `json:"commands,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// SessionView 是列表输出，命令数代替命令内容。
type SessionView struct {
	ID           string     `json:"id"`
	UserKey      string     `json:"userKey"`
	UserName     string     `json:"userName"`
	Account      string     `json:"account"`
	HostKey      string     `json:"hostKey"`
	HostName     string     `json:"hostName"`
	ClientIP     string     `json:"clientIP"`
	StartedAt    time.Time  `json:"startedAt"`
	EndedAt      *time.Time `json:"endedAt,omitempty"`
	Status       string     `json:"status"`
	CommandCount int        `json:"commandCount"`
	Error        string     `json:"error,omitempty"`
}

func (s Session) view() SessionView {
	return SessionView{
		ID: s.ID, UserKey: s.UserKey, UserName: s.UserName, Account: s.Account,
		HostKey: s.HostKey, HostName: s.HostName, ClientIP: s.ClientIP,
		StartedAt: s.StartedAt, EndedAt: s.EndedAt, Status: s.Status,
		CommandCount: len(s.Commands), Error: s.Error,
	}
}

type sessionStore struct {
	mu    sync.Mutex
	store *config.Store
	items []Session
	limit int
}

func newSessionStore(store *config.Store, limit int) *sessionStore {
	return &sessionStore{store: store, limit: limit}
}

func (s *sessionStore) load() error {
	var items []Session
	if _, err := s.store.Load(sessionRecordName, &items); err != nil {
		return err
	}
	now := time.Now()
	changed := false
	for i := range items {
		if items[i].Status == StatusOnline {
			items[i].Status = StatusClosed
			items[i].EndedAt = &now
			items[i].Error = "服务重启，会话已断开"
			changed = true
		}
	}
	s.mu.Lock()
	s.items = items
	s.mu.Unlock()
	if changed {
		return s.save()
	}
	return nil
}

func (s *sessionStore) setLimit(limit int) {
	s.mu.Lock()
	s.limit = limit
	s.trimLocked()
	s.mu.Unlock()
}

func (s *sessionStore) save() error {
	s.mu.Lock()
	items := append([]Session(nil), s.items...)
	s.mu.Unlock()
	return s.store.Save(sessionRecordName, items)
}

func (s *sessionStore) saveLocked() {
	s.trimLocked()
	items := append([]Session(nil), s.items...)
	_ = s.store.Save(sessionRecordName, items)
}

func (s *sessionStore) trimLocked() {
	if s.limit <= 0 || len(s.items) <= s.limit {
		return
	}
	s.items = append([]Session(nil), s.items[len(s.items)-s.limit:]...)
}

func newSessionID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *sessionStore) start(user *User, host *Host, clientIP string) string {
	rec := Session{
		ID: newSessionID(), UserKey: user.Key, UserName: user.Name, Account: user.Account,
		HostKey: host.Key, HostName: host.Name, ClientIP: clientIP,
		StartedAt: time.Now(), Status: StatusOnline,
	}
	s.mu.Lock()
	s.items = append(s.items, rec)
	s.saveLocked()
	s.mu.Unlock()
	return rec.ID
}

func (s *sessionStore) addCommand(id, command string) {
	command = strings.TrimSpace(command)
	if command == "" {
		return
	}
	s.mu.Lock()
	for i := len(s.items) - 1; i >= 0; i-- {
		if s.items[i].ID == id {
			if len(s.items[i].Commands) < 500 {
				s.items[i].Commands = append(s.items[i].Commands, command)
				s.saveLocked()
			}
			break
		}
	}
	s.mu.Unlock()
}

func (s *sessionStore) finish(id, status, reason string) {
	now := time.Now()
	s.mu.Lock()
	for i := len(s.items) - 1; i >= 0; i-- {
		if s.items[i].ID == id {
			if s.items[i].Status == StatusOnline {
				s.items[i].Status = status
				s.items[i].EndedAt = &now
				s.items[i].Error = reason
				s.saveLocked()
			}
			break
		}
	}
	s.mu.Unlock()
}

func (s *sessionStore) fail(account, hostName, clientIP, reason string) {
	rec := Session{
		ID: newSessionID(), Account: account, HostName: hostName, ClientIP: clientIP,
		StartedAt: time.Now(), Status: StatusFailed, Error: reason,
	}
	rec.EndedAt = &rec.StartedAt
	s.mu.Lock()
	s.items = append(s.items, rec)
	s.saveLocked()
	s.mu.Unlock()
}

type sessionQuery struct {
	User   string
	Host   string
	IP     string
	Status string
	Limit  int
	Offset int
}

func (s *sessionStore) list(q sessionQuery) ([]SessionView, int, int) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var matched []SessionView
	online := 0
	for i := len(s.items) - 1; i >= 0; i-- {
		rec := s.items[i]
		if rec.Status == StatusOnline {
			online++
		}
		if q.Status != "" && rec.Status != q.Status {
			continue
		}
		if q.User != "" && rec.UserKey != q.User && !containsFold(rec.Account, q.User) && !containsFold(rec.UserName, q.User) {
			continue
		}
		if q.Host != "" && rec.HostKey != q.Host && !containsFold(rec.HostName, q.Host) {
			continue
		}
		if q.IP != "" && !strings.Contains(rec.ClientIP, q.IP) {
			continue
		}
		matched = append(matched, rec.view())
	}
	total := len(matched)
	if q.Offset >= len(matched) {
		return []SessionView{}, total, online
	}
	matched = matched[q.Offset:]
	if len(matched) > q.Limit {
		matched = matched[:q.Limit]
	}
	if matched == nil {
		matched = []SessionView{}
	}
	return matched, total, online
}

func (s *sessionStore) get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.items) - 1; i >= 0; i-- {
		if s.items[i].ID == id {
			cp := s.items[i]
			cp.Commands = append([]string{}, cp.Commands...)
			return cp, true
		}
	}
	return Session{}, false
}

func (s *sessionStore) clear() error {
	s.mu.Lock()
	s.items = nil
	s.mu.Unlock()
	return s.store.Save(sessionRecordName, []Session{})
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}
