package vless

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
)

// Build the initial Vision block with the given first logical read size and verify that
// the UUID/block header never leaks as application data. A TCP stream can split the
// 21-byte initial header at any byte, not only after the first 16-byte UUID.
func TestRound26VisionInitialHeaderSplitAtEveryByte(t *testing.T) {
	uuid := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	block := make([]byte, 0, 25)
	block = append(block, uuid[:]...)
	block = append(block, commandPaddingEnd, 0, 4, 0, 0)
	block = append(block, "DATA"...)

	for _, maxRead := range []int{1, 2, 5, 16, 20, 21, 22, 24} {
		source := &round26VisionSplitConn{Reader: bytes.NewReader(block), maxRead: maxRead}
		conn := newRound26VisionConn(source, uuid)
		got := make([]byte, 4)
		_, err := io.ReadFull(conn, got)
		if err != nil {
			t.Fatalf("maxRead=%d: %v", maxRead, err)
		}
		if string(got) != "DATA" {
			t.Fatalf("maxRead=%d: first payload = %q, want DATA", maxRead, got)
		}
	}
}

func TestRound26VisionNonMatchingUUIDIsPassedThroughWhenFragmented(t *testing.T) {
	uuid := [16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	plain := []byte("not-a-vision-client-plain-payload")
	if len(plain) < 21 {
		t.Fatal("fixture too short")
	}
	source := &round26VisionSplitConn{Reader: bytes.NewReader(plain), maxRead: 3}
	conn := newRound26VisionConn(source, uuid)
	got := make([]byte, len(plain))
	n, err := io.ReadFull(conn, got)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(plain) || !bytes.Equal(got, plain) {
		t.Fatalf("non-UUID payload = %q, want %q", got[:n], plain)
	}
}

func newRound26VisionConn(source net.Conn, uuid [16]byte) *VisionConn {
	return &VisionConn{
		Conn:                   source,
		reader:                 bufio.NewChunkReader(source, xrayChunkSize),
		logger:                 logger.NOP(),
		userUUID:               uuid,
		remainingServerHello:   -1,
		remainingContent:       -1,
		remainingPadding:       -1,
		withinPaddingBuffers:   true,
		isPadding:              true,
		writeUUID:              true,
		numberOfPacketToFilter: 0,
	}
}

type round26VisionSplitConn struct {
	*bytes.Reader
	maxRead int
}

func (c *round26VisionSplitConn) Read(p []byte) (int, error) {
	if len(p) > c.maxRead {
		p = p[:c.maxRead]
	}
	return c.Reader.Read(p)
}
func (c *round26VisionSplitConn) Write(p []byte) (int, error)      { return io.Discard.Write(p) }
func (c *round26VisionSplitConn) Close() error                     { return nil }
func (c *round26VisionSplitConn) LocalAddr() net.Addr              { return round26VisionSplitAddr("local") }
func (c *round26VisionSplitConn) RemoteAddr() net.Addr             { return round26VisionSplitAddr("remote") }
func (c *round26VisionSplitConn) SetDeadline(time.Time) error      { return nil }
func (c *round26VisionSplitConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26VisionSplitConn) SetWriteDeadline(time.Time) error { return nil }

type round26VisionSplitAddr string

func (a round26VisionSplitAddr) Network() string { return "tcp" }
func (a round26VisionSplitAddr) String() string  { return string(a) }
