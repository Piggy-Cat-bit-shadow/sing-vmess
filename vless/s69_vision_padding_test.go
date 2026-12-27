package vless

import (
	"bytes"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// s69PoisonAllocator makes pooled buffer contents deterministic: every slice
// starts as 0xA5 instead of relying on sync.Pool reuse. Put only counts the
// release so the test can assert the output/source buffers were returned once.
type s69PoisonAllocator struct {
	gets atomic.Int64
	puts atomic.Int64
}

func (a *s69PoisonAllocator) Get(size int) []byte {
	a.gets.Add(1)
	data := make([]byte, size)
	for index := range data {
		data[index] = 0xa5
	}
	return data
}

func (a *s69PoisonAllocator) Put([]byte) error {
	a.puts.Add(1)
	return nil
}

// TestS69VisionPaddingZeroFills uses the TLS-sized branch (`isTLS` and fewer
// than 900 content bytes), where paddingLen is always positive, so every
// iteration asserts a non-empty declared padding region. A nil source covers
// the 0..255 non-TLS-sized branch, and a non-nil source covers content copy plus
// source release. The old Extend(paddingLen) leaves the poisoned 0xA5 bytes.
func TestS69VisionPaddingZeroFills(t *testing.T) {
	previousAllocator := buf.DefaultAllocator
	allocator := new(s69PoisonAllocator)
	buf.DefaultAllocator = allocator
	t.Cleanup(func() {
		buf.DefaultAllocator = previousAllocator
	})

	const command = byte(0x57)
	payloads := [][]byte{
		nil,
		[]byte("s69-vision-payload"),
	}
	const iterations = 8
	const nonTLSIterations = 32
	for caseIndex, payload := range payloads {
		for iteration := 0; iteration < iterations; iteration++ {
			conn := &VisionConn{
				logger: logger.NOP(),
				isTLS:  true,
			}
			var source *buf.Buffer
			if payload != nil {
				source = buf.NewSize(len(payload))
				if _, err := source.Write(payload); err != nil {
					t.Fatalf("source write: %v", err)
				}
			}
			output := conn.padding(source, command, true)
			if output == nil {
				t.Fatalf("case %d iteration %d: padding returned nil", caseIndex, iteration)
			}
			data := append([]byte(nil), output.Bytes()...)
			output.Release()
			s69CheckVisionPaddedBlock(t, data, command, payload, true)
		}
	}
	// Also exercise the plain (non-TLS-sized) branch: paddingLen is random in
	// 0..255, so keep drawing until at least one non-empty padding is observed.
	observedNonEmpty := false
	for iteration := 0; iteration < nonTLSIterations; iteration++ {
		conn := &VisionConn{logger: logger.NOP()}
		output := conn.padding(nil, command, false)
		if output == nil {
			t.Fatalf("non-TLS iteration %d: padding returned nil", iteration)
		}
		data := append([]byte(nil), output.Bytes()...)
		output.Release()
		if s69CheckVisionPaddedBlock(t, data, command, nil, false) > 0 {
			observedNonEmpty = true
		}
	}
	if !observedNonEmpty {
		t.Fatal("non-TLS branch never drew a non-empty padding length")
	}
	if allocator.gets.Load() == 0 {
		t.Fatal("poison allocator was never used")
	}
	wantPuts := int64(iterations + iterations*2 + nonTLSIterations)
	if got := allocator.puts.Load(); got != wantPuts {
		t.Fatalf("buffer releases = %d, want %d", got, wantPuts)
	}
}

func s69CheckVisionPaddedBlock(t *testing.T, data []byte, command byte, payload []byte, requireNonEmpty bool) int {
	t.Helper()
	if len(data) < 5 {
		t.Fatalf("padded block too short: %d", len(data))
	}
	if data[0] != command {
		t.Fatalf("command = 0x%02x, want 0x%02x", data[0], command)
	}
	contentLen := int(data[1])<<8 | int(data[2])
	paddingLen := int(data[3])<<8 | int(data[4])
	if contentLen != len(payload) {
		t.Fatalf("declared content length = %d, want %d", contentLen, len(payload))
	}
	if requireNonEmpty && paddingLen <= 0 {
		t.Fatalf("declared padding length = %d, want positive", paddingLen)
	}
	if len(data) != 5+contentLen+paddingLen {
		t.Fatalf("block length = %d, want 5+%d+%d", len(data), contentLen, paddingLen)
	}
	if !bytes.Equal(data[5:5+contentLen], payload) {
		t.Fatalf("content = %q, want %q", data[5:5+contentLen], payload)
	}
	for index, b := range data[5+contentLen:] {
		if b != 0 {
			t.Fatalf("padding byte %d = 0x%02x, want 0x00", index, b)
		}
	}
	return paddingLen
}
