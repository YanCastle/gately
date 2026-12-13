package telemetry

import "testing"

// 响应字节：本层压缩取压缩前长度，未压缩取线缆字节，拿不到压缩前长度时按线缆字节×3 估算。
func TestSetBytesOut(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wire, raw  int64
		compressed bool
		encoding   string
		wantBill   int64
		wantSource string
	}{
		{"本层压缩", 1000, 3000, true, "gzip", 3000, BytesSourceRaw},
		{"未压缩且无编码", 1000, 0, false, "", 1000, BytesSourceWire},
		{"上游已压缩", 1000, 0, false, "gzip", 3000, BytesSourceEstimated},
		{"预压缩 br 文件", 500, 0, false, "br", 1500, BytesSourceEstimated},
	} {
		var r BillingRecord
		r.SetBytesOut(tc.wire, tc.raw, tc.compressed, tc.encoding)
		if r.BytesOutBillable != tc.wantBill || r.BytesOutSource != tc.wantSource {
			t.Errorf("%s: billable=%d source=%s, 期望 %d/%s", tc.name, r.BytesOutBillable, r.BytesOutSource, tc.wantBill, tc.wantSource)
		}
	}
}

// 请求体字节：优先实际读取量，其次 Content-Length，都没有则不计。
func TestSetBytesIn(t *testing.T) {
	var r BillingRecord
	r.SetBytesIn(120, 500)
	if r.BytesIn != 120 || r.BytesInSource != BytesInSourceCounted {
		t.Errorf("读到请求体时应按实际读取量: %+v", r)
	}
	r = BillingRecord{}
	r.SetBytesIn(0, 500)
	if r.BytesIn != 500 || r.BytesInSource != BytesInSourceDeclared {
		t.Errorf("未读取请求体时应按声明长度: %+v", r)
	}
	r = BillingRecord{}
	r.SetBytesIn(0, -1)
	if r.BytesIn != 0 || r.BytesInSource != BytesInSourceNone {
		t.Errorf("都拿不到时不应计请求体: %+v", r)
	}
}

// 访客传入的跟踪号只接受安全字符，其余由调用方重新生成。
func TestCleanRequestID(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"abc-123_4.5", "abc-123_4.5"},
		{" abc ", "abc"},
		{"", ""},
		{"a b", ""},
		{"a/b", ""},
		{"x\ny", ""},
	} {
		if got := CleanRequestID(tc.in); got != tc.want {
			t.Errorf("CleanRequestID(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}
	if id := NewRequestID(); len(id) != 24 {
		t.Errorf("NewRequestID 长度 = %d, 期望 24", len(id))
	}
}
