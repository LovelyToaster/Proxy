package packetbuf

import (
	"sync"
	"sync/atomic"
)

// MaxClassSize is the largest pooled datagram buffer size class.
const MaxClassSize = 65536

// SOCKS5Headroom is the maximum SOCKS5 UDP request header size (IPv6: 3 + 1 + 16 + 2 = 22 bytes; IPv4 is 10 bytes).
// Callers may request this in-class headroom via CopyWithHeadroom without ever crossing into a larger size class.
const SOCKS5Headroom = 22

type sizeClass struct {
	size int
	pool sync.Pool
}

// Keep common small and QUIC datagrams close to their payload size.
var classes = func() [13]*sizeClass {
	sizes := [13]int{64, 128, 256, 512, 1024, 1280, 1536, 2048, 4096, 8192, 16384, 32768, MaxClassSize}
	var out [13]*sizeClass
	for i, size := range sizes {
		c := &sizeClass{size: size}
		c.pool.New = func() any {
			b := make([]byte, size)
			return &b
		}
		out[i] = c
	}
	return out
}()

type testHooks struct {
	onGet func(size int)
	onPut func(backing []byte)
}

var (
	hooksActive atomic.Bool
	hooksMu     sync.Mutex
	activeHooks atomic.Pointer[testHooks]
)

// SetTestHooks installs optional test-only instrumentation callbacks for Get and Release.
// It returns a restore function that clears the hooks.
func SetTestHooks(onGet func(size int), onPut func(backing []byte)) func() {
	hooksMu.Lock()
	prev := activeHooks.Load()
	if onGet == nil && onPut == nil {
		activeHooks.Store(nil)
		hooksActive.Store(false)
	} else {
		activeHooks.Store(&testHooks{onGet: onGet, onPut: onPut})
		hooksActive.Store(true)
	}
	hooksMu.Unlock()
	return func() {
		hooksMu.Lock()
		activeHooks.Store(prev)
		hooksActive.Store(prev != nil)
		hooksMu.Unlock()
	}
}

func classFor(n int) *sizeClass {
	switch {
	case n <= 1280:
		switch {
		case n <= 64:
			return classes[0]
		case n <= 128:
			return classes[1]
		case n <= 256:
			return classes[2]
		case n <= 512:
			return classes[3]
		case n <= 1024:
			return classes[4]
		default:
			return classes[5]
		}
	case n <= 4096:
		switch {
		case n <= 1536:
			return classes[6]
		case n <= 2048:
			return classes[7]
		default:
			return classes[8]
		}
	case n <= MaxClassSize:
		switch {
		case n <= 8192:
			return classes[9]
		case n <= 16384:
			return classes[10]
		case n <= 32768:
			return classes[11]
		default:
			return classes[12]
		}
	default:
		return nil
	}
}

// ClassSize returns the pooled buffer size class that will back a request of n bytes.
// Requests above MaxClassSize (for example IPv6 UDP replies up to 65555 bytes) are backed
// by an unpooled slice of exact size n.
func ClassSize(n int) int {
	if n < 0 {
		panic("packetbuf: negative buffer size")
	}
	if c := classFor(n); c != nil {
		return c.size
	}
	return n
}

// Buffer holds a single-owner packet buffer backed by a size-classed pool (or heap if > MaxClassSize).
// Always account queue budgets using ClassSize(), never Len().
type Buffer struct {
	backing *[]byte
	class   *sizeClass
	length  uint32
	start   uint16
}

// Get borrows a buffer of at least n bytes with valid length n and zero headroom.
func Get(n int) Buffer {
	if n < 0 {
		panic("packetbuf: negative buffer size")
	}
	var buf Buffer
	if c := classFor(n); c != nil {
		ptr := c.pool.Get().(*[]byte)
		buf = Buffer{backing: ptr, class: c, length: uint32(n)}
	} else {
		raw := make([]byte, n)
		buf = Buffer{backing: &raw, length: uint32(n)}
	}
	if hooksActive.Load() {
		if h := activeHooks.Load(); h != nil && h.onGet != nil {
			h.onGet(buf.ClassSize())
		}
	}
	return buf
}

// GetWithHeadroom borrows a buffer sized strictly for payloadLen (never crossing to a larger size class)
// and reserves up to desiredHeadroom bytes from the remaining slack inside that size class.
func GetWithHeadroom(payloadLen, desiredHeadroom int) Buffer {
	buf := Get(payloadLen)
	if desiredHeadroom > 0 {
		slack := len(*buf.backing) - payloadLen
		if slack > 0 {
			if desiredHeadroom > slack {
				buf.start = uint16(slack)
			} else {
				buf.start = uint16(desiredHeadroom)
			}
		}
	}
	return buf
}

// Copy borrows a buffer for payload and copies payload into it.
func Copy(payload []byte) Buffer {
	buf := Get(len(payload))
	copy((*buf.backing)[:len(payload)], payload)
	return buf
}

// CopyWithHeadroom borrows a buffer for payload with in-class headroom and copies payload into it.
func CopyWithHeadroom(payload []byte, desiredHeadroom int) Buffer {
	buf := GetWithHeadroom(len(payload), desiredHeadroom)
	start := int(buf.start)
	copy((*buf.backing)[start:start+len(payload)], payload)
	return buf
}

// Valid reports whether the buffer currently owns backing storage.
func (b Buffer) Valid() bool {
	return b.backing != nil
}

// Bytes returns the active payload slice.
func (b Buffer) Bytes() []byte {
	if b.backing == nil {
		return nil
	}
	start := int(b.start)
	return (*b.backing)[start : start+int(b.length)]
}

// Len returns the active payload length in bytes.
func (b Buffer) Len() int {
	return int(b.length)
}

// Headroom returns the number of free bytes immediately preceding Bytes() inside the backing buffer.
func (b Buffer) Headroom() int {
	return int(b.start)
}

// ClassSize returns the full underlying buffer capacity used for budget accounting and pool return.
func (b Buffer) ClassSize() int {
	if b.class != nil {
		return b.class.size
	}
	if b.backing != nil {
		return cap(*b.backing)
	}
	return 0
}

// Resize updates the active payload length within the available tail capacity.
func (b *Buffer) Resize(n int) {
	if b.backing == nil || n < 0 || int(b.start)+n > len(*b.backing) {
		panic("packetbuf: resize out of bounds")
	}
	b.length = uint32(n)
}

// Prepend copies header into the headroom immediately before the active payload and returns
// the combined slice without modifying the underlying pool ownership or ClassSize.
func (b Buffer) Prepend(header []byte) ([]byte, bool) {
	if b.backing == nil || len(header) > int(b.start) {
		return nil, false
	}
	start := int(b.start)
	begin := start - len(header)
	raw := *b.backing
	copy(raw[begin:start], header)
	return raw[begin : start+int(b.length)], true
}

// Release returns the backing storage to its size class pool and clears b.
// Calling Release on a zero or already-released Buffer is a safe no-op.
func (b *Buffer) Release() {
	if b.backing == nil {
		return
	}
	if hooksActive.Load() {
		if h := activeHooks.Load(); h != nil && h.onPut != nil {
			h.onPut(*b.backing)
		}
	}
	if b.class != nil {
		b.class.pool.Put(b.backing)
	}
	*b = Buffer{}
}
