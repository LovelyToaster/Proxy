package packetbuf

import (
	"bytes"
	"sync/atomic"
	"testing"
)

func TestSizeClassesAndBoundaries(t *testing.T) {
	cases := []struct {
		req  int
		want int
	}{
		{0, 64},
		{1, 64},
		{64, 64},
		{65, 128},
		{128, 128},
		{129, 256},
		{1200, 1280},
		{1280, 1280},
		{1281, 1536},
		{1536, 1536},
		{2048, 2048},
		{4096, 4096},
		{8192, 8192},
		{16384, 16384},
		{32768, 32768},
		{65507, 65536},
		{65535, 65536},
		{65536, 65536},
		{65537, 65537},
		{65555, 65555}, // IPv6 40B + UDP 8B + 65507B payload
	}
	for _, tc := range cases {
		if got := ClassSize(tc.req); got != tc.want {
			t.Fatalf("ClassSize(%d) = %d, want %d", tc.req, got, tc.want)
		}
		buf := Get(tc.req)
		if !buf.Valid() {
			t.Fatalf("Get(%d) invalid", tc.req)
		}
		if buf.Len() != tc.req || len(buf.Bytes()) != tc.req {
			t.Fatalf("Get(%d) len=%d bytes=%d", tc.req, buf.Len(), len(buf.Bytes()))
		}
		if buf.ClassSize() != tc.want {
			t.Fatalf("Get(%d) ClassSize=%d, want %d", tc.req, buf.ClassSize(), tc.want)
		}
		buf.Release()
		if buf.Valid() || buf.ClassSize() != 0 || buf.Bytes() != nil {
			t.Fatalf("Get(%d) not cleared after Release", tc.req)
		}
		// Double release must be a safe no-op.
		buf.Release()
	}
}

func TestHeadroomNeverCrossesClass(t *testing.T) {
	// 64B payload in 64B class: 0 slack -> 0 headroom, stays in 64B class.
	b64 := GetWithHeadroom(64, 22)
	if b64.ClassSize() != 64 || b64.Headroom() != 0 || b64.Len() != 64 {
		t.Fatalf("64B: class=%d headroom=%d len=%d", b64.ClassSize(), b64.Headroom(), b64.Len())
	}
	if _, ok := b64.Prepend(make([]byte, 10)); ok {
		t.Fatal("64B unexpectedly had headroom")
	}
	b64.Release()

	// 50B payload in 64B class: 14B slack -> 14B headroom (fits 10B IPv4, not 22B IPv6).
	b50 := CopyWithHeadroom(bytes.Repeat([]byte("x"), 50), 22)
	if b50.ClassSize() != 64 || b50.Headroom() != 14 || b50.Len() != 50 {
		t.Fatalf("50B: class=%d headroom=%d len=%d", b50.ClassSize(), b50.Headroom(), b50.Len())
	}
	if _, ok := b50.Prepend(make([]byte, 22)); ok {
		t.Fatal("50B unexpectedly fit 22B header")
	}
	hdr10 := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0x01, 0xbb}
	wire, ok := b50.Prepend(hdr10)
	if !ok || len(wire) != 60 || !bytes.Equal(wire[:10], hdr10) || !bytes.Equal(wire[10:], bytes.Repeat([]byte("x"), 50)) {
		t.Fatalf("50B prepend failed: ok=%v len=%d", ok, len(wire))
	}
	if b50.ClassSize() != 64 {
		t.Fatalf("ClassSize changed after Prepend: %d", b50.ClassSize())
	}
	b50.Release()

	// 1200B payload in 1280B class: 80B slack -> 22B headroom (fits IPv6 SOCKS5 header).
	payload := bytes.Repeat([]byte("q"), 1200)
	b1200 := CopyWithHeadroom(payload, 22)
	if b1200.ClassSize() != 1280 || b1200.Headroom() != 22 {
		t.Fatalf("1200B: class=%d headroom=%d", b1200.ClassSize(), b1200.Headroom())
	}
	hdr22 := make([]byte, 22)
	hdr22[3] = 4
	wire22, ok := b1200.Prepend(hdr22)
	if !ok || len(wire22) != 1222 || !bytes.Equal(wire22[:22], hdr22) || !bytes.Equal(wire22[22:], payload) {
		t.Fatalf("1200B prepend failed: ok=%v len=%d", ok, len(wire22))
	}
	b1200.Release()
}

func TestHooksAndZeroAllocHotPath(t *testing.T) {
	var gets, puts atomic.Int64
	restore := SetTestHooks(
		func(int) { gets.Add(1) },
		func(raw []byte) {
			puts.Add(1)
			for i := range raw {
				raw[i] = 0xCC
			}
		},
	)
	for range 16 {
		b := CopyWithHeadroom([]byte("hello"), 22)
		b.Release()
	}
	restore()
	if gets.Load() != 16 || puts.Load() != 16 {
		t.Fatalf("gets=%d puts=%d", gets.Load(), puts.Load())
	}

	// Warm up 1280B pool and verify zero per-packet heap allocations.
	warm := Get(1200)
	warm.Release()
	allocs := testing.AllocsPerRun(1000, func() {
		b := GetWithHeadroom(1200, 22)
		b.Release()
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op, got %.2f", allocs)
	}
}
