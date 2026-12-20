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

// The first Vision block is [16-byte UUID][command][content length][padding
// length][content]. TCP can deliver the first 16 bytes separately from the
// five-byte block header. A single read must not turn that prefix into raw
// application data.
func TestRound26VisionFragmentedInitialBlock(t *testing.T) {
	uuid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	block := make([]byte, 0, 25)
	block = append(block, uuid[:]...)
	block = append(block, commandPaddingEnd, 0, 4, 0, 0)
	block = append(block, "DATA"...)

	fragmented := &round26VisionConn{Reader: bytes.NewReader(block), maxRead: 16}
	conn := &VisionConn{
		Conn:                   fragmented,
		reader:                 bufio.NewChunkReader(fragmented, xrayChunkSize),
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

	got := make([]byte, 16)
	n, err := conn.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:n]) != "DATA" {
		t.Fatalf("first logical Vision payload = %q, want %q (the split UUID/header was leaked as data)", got[:n], "DATA")
	}
}

type round26VisionConn struct {
	*bytes.Reader
	maxRead int
}

func (c *round26VisionConn) Read(p []byte) (int, error) {
	if len(p) > c.maxRead {
		p = p[:c.maxRead]
	}
	return c.Reader.Read(p)
}

func (c *round26VisionConn) Write(p []byte) (int, error)      { return io.Discard.Write(p) }
func (c *round26VisionConn) Close() error                     { return nil }
func (c *round26VisionConn) LocalAddr() net.Addr              { return round26VisionAddr("local") }
func (c *round26VisionConn) RemoteAddr() net.Addr             { return round26VisionAddr("remote") }
func (c *round26VisionConn) SetDeadline(time.Time) error      { return nil }
func (c *round26VisionConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26VisionConn) SetWriteDeadline(time.Time) error { return nil }

type round26VisionAddr string

func (a round26VisionAddr) Network() string { return "tcp" }
func (a round26VisionAddr) String() string  { return string(a) }
