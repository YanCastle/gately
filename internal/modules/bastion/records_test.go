package bastion

import (
	"testing"

	"github.com/wangwanjie/gately/internal/config"
)

func TestSessionStoreLimitAndPersistence(t *testing.T) {
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newSessionStore(store, 2)
	if err := s.load(); err != nil {
		t.Fatal(err)
	}
	user := &User{Key: "u1", Name: "Alice", Account: "alice"}
	host := &Host{Key: "h1", Name: "web"}
	for i := 0; i < 3; i++ {
		id := s.start(user, host, "127.0.0.1")
		s.addCommand(id, "echo "+string(rune('1'+i)))
		s.finish(id, StatusClosed, "")
	}
	items, total, _ := s.list(sessionQuery{})
	if total != 2 || len(items) != 2 {
		t.Fatalf("记录上限未生效: total=%d items=%d", total, len(items))
	}
	if items[0].CommandCount != 1 {
		t.Fatalf("命令未记录: %+v", items[0])
	}
	s2 := newSessionStore(store, 2)
	if err := s2.load(); err != nil {
		t.Fatal(err)
	}
	items, total, _ = s2.list(sessionQuery{})
	if total != 2 || len(items) != 2 {
		t.Fatalf("记录未持久化: total=%d items=%d", total, len(items))
	}
	if err := s2.clear(); err != nil {
		t.Fatal(err)
	}
	s3 := newSessionStore(store, 2)
	if err := s3.load(); err != nil {
		t.Fatal(err)
	}
	if _, total, _ = s3.list(sessionQuery{}); total != 0 {
		t.Fatalf("清空后仍有记录: %d", total)
	}
}
