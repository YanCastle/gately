package portforward

import (
	"testing"

	"github.com/wangwanjie/gately/internal/observe"
)

func TestTelemetrySourceCollectsDeltas(t *testing.T) {
	snaps := []ruleTelemetrySnapshot{{
		Key:      "r1",
		RuleName: "转发 A",
		Protocol: "tcp+udp",
		Active:   2,
		Total:    100,
		BytesIn:  1000,
		BytesOut: 2000,
	}}
	s := &telemetrySource{snapshot: func() []ruleTelemetrySnapshot { return append([]ruleTelemetrySnapshot(nil), snaps...) }, prev: map[string]ruleTelemetryCounters{}}
	if got := s.Collect(1); len(got) != 0 {
		t.Fatalf("首轮应只建立基线，得到 %d 条", len(got))
	}
	snaps[0].Active = 3
	snaps[0].Total += 5
	snaps[0].BytesIn += 300
	snaps[0].BytesOut += 700
	got := s.Collect(2)
	if len(got) != 1 || got[0].Kind != observe.KindPortForward {
		t.Fatalf("增量条数或类别错误: %+v", got)
	}
	row := got[0].Row
	for key, want := range map[string]any{
		"kind":         "rule",
		"rule":         "转发 A",
		"protocol":     "tcp+udp",
		"active_conns": int64(3),
		"total_conns":  int64(5),
		"bytes_in":     int64(300),
		"bytes_out":    int64(700),
	} {
		if row[key] != want {
			t.Errorf("%s = %#v，期望 %#v", key, row[key], want)
		}
	}
	if got := s.Collect(3); len(got) != 1 || got[0].Row["total_conns"] != int64(0) {
		t.Fatalf("无新连接时应上报一条零增量，得到 %+v", got)
	}
}

func TestTelemetrySourceDropsMissingRules(t *testing.T) {
	snaps := []ruleTelemetrySnapshot{{Key: "r1", RuleName: "转发 A", Protocol: "tcp"}}
	s := &telemetrySource{snapshot: func() []ruleTelemetrySnapshot { return append([]ruleTelemetrySnapshot(nil), snaps...) }, prev: map[string]ruleTelemetryCounters{}}
	s.Collect(1)
	if len(s.prev) != 1 {
		t.Fatalf("首轮应建立基线: %+v", s.prev)
	}
	snaps = nil
	s.Collect(2)
	if len(s.prev) != 0 {
		t.Fatalf("规则消失后应清理基线: %+v", s.prev)
	}
}

func TestProtocolsLabel(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{[]string{"tcp4", "tcp6"}, "tcp"},
		{[]string{"udp"}, "udp"},
		{[]string{"tcp", "udp4"}, "tcp+udp"},
		{nil, ""},
	} {
		if got := protocolsLabel(tc.in); got != tc.want {
			t.Errorf("protocolsLabel(%v) = %q，期望 %q", tc.in, got, tc.want)
		}
	}
}

func TestCounterDeltaHandlesReset(t *testing.T) {
	if got := counterDelta(10, 20); got != 0 {
		t.Fatalf("累计值回退时应返回 0，得到 %d", got)
	}
}
