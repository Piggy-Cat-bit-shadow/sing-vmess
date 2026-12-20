package vless

import (
	"bytes"
	"errors"
	"fmt"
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

	for maxRead := 1; maxRead <= 21; maxRead++ {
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

// A short (<21 bytes) first payload that does not carry a Vision UUID is ordinary
// non-Vision data. It must be returned even when it is fragmented and then ends in
// EOF; caching it while looking for a header must not turn EOF into silent data loss.
func TestRound26VisionShortNonVisionPayloadFlushedOnEOF(t *testing.T) {
	uuid := [16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	for _, length := range []int{1, 5, 10, 20} {
		payload := bytes.Repeat([]byte("x"), length)
		for _, mode := range []struct {
			name        string
			maxRead     int
			readBufSize int
		}{
			{"fragmented", 1, 0},
			{"fragmented-small-read-buffer", 1, 3},
			{"single-read", length, 0},
		} {
			t.Run(fmt.Sprintf("%d-%s", length, mode.name), func(t *testing.T) {
				source := &round26VisionSplitConn{Reader: bytes.NewReader(payload), maxRead: mode.maxRead}
				conn := newRound26VisionConn(source, uuid)
				got, err := round26ReadAll(conn, mode.readBufSize)
				if !errors.Is(err, io.EOF) {
					t.Fatalf("length=%d %s: err=%v, want io.EOF", length, mode.name, err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("length=%d %s: payload=%q, want %q", length, mode.name, got, payload)
				}
			})
		}
	}
}

func TestRound26VisionShortNonVisionPayloadBeforeReadError(t *testing.T) {
	uuid := [16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	payload := []byte("short-payload")
	readErr := errors.New("round26 read failure")
	conn := newRound26VisionConn(&round26VisionErrorConn{remaining: payload, err: readErr}, uuid)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("payload read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload=%q, want %q", got, payload)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, readErr) {
		t.Fatalf("next Read: n=%d err=%v, want original read error", n, err)
	}
}

// With a read buffer larger than xrayChunkSize the Vision Read loop uses Conn.Read
// directly. If the second Conn.Read returns both data and EOF while an initialHeader
// prefix is cached, the bytes returned with that EOF must be queued after the cached
// prefix before the error is surfaced.
func TestRound26VisionShortPayloadBigReadEOFDoesNotDropTail(t *testing.T) {
	uuid := [16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	cases := []struct {
		first  string
		second string
	}{
		{"ab", "cdefghij"},
		{"a", "bcde"},
		{"0123456789", "abcdefghij"},
		{"0123456789", "abcdefghijk"},
	}
	for _, testCase := range cases {
		payload := append([]byte(testCase.first), []byte(testCase.second)...)
		t.Run(fmt.Sprintf("%d-bytes", len(payload)), func(t *testing.T) {
			source := &round26VisionTwoReadEOFConn{
				first:  []byte(testCase.first),
				second: []byte(testCase.second),
			}
			conn := newRound26VisionConn(source, uuid)
			got, err := round26ReadAll(conn, 9000) // > xrayChunkSize (8192): direct Conn.Read path
			if !errors.Is(err, io.EOF) {
				t.Fatalf("err=%v, want io.EOF", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload=%q, want %q", got, payload)
			}
		})
	}
}

func round26ReadAll(reader io.Reader, readBufSize int) ([]byte, error) {
	if readBufSize == 0 {
		readBufSize = 4096
	}
	var result []byte
	buffer := make([]byte, readBufSize)
	for {
		n, err := reader.Read(buffer)
		result = append(result, buffer[:n]...)
		if err != nil {
			return result, err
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

type round26VisionErrorConn struct {
	remaining []byte
	err       error
}

type round26VisionTwoReadEOFConn struct {
	first  []byte
	second []byte
	stage  int
}

func (c *round26VisionTwoReadEOFConn) Read(p []byte) (int, error) {
	switch c.stage {
	case 0:
		c.stage++
		return copy(p, c.first), nil
	case 1:
		c.stage++
		return copy(p, c.second), io.EOF
	default:
		return 0, io.EOF
	}
}
func (c *round26VisionTwoReadEOFConn) Write(p []byte) (int, error)      { return io.Discard.Write(p) }
func (c *round26VisionTwoReadEOFConn) Close() error                     { return nil }
func (c *round26VisionTwoReadEOFConn) LocalAddr() net.Addr              { return round26VisionSplitAddr("local") }
func (c *round26VisionTwoReadEOFConn) RemoteAddr() net.Addr             { return round26VisionSplitAddr("remote") }
func (c *round26VisionTwoReadEOFConn) SetDeadline(time.Time) error      { return nil }
func (c *round26VisionTwoReadEOFConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26VisionTwoReadEOFConn) SetWriteDeadline(time.Time) error { return nil }

func (c *round26VisionErrorConn) Read(p []byte) (int, error) {
	if len(c.remaining) > 0 {
		n := copy(p, c.remaining)
		c.remaining = c.remaining[n:]
		return n, nil
	}
	return 0, c.err
}
func (c *round26VisionErrorConn) Write(p []byte) (int, error)      { return io.Discard.Write(p) }
func (c *round26VisionErrorConn) Close() error                     { return nil }
func (c *round26VisionErrorConn) LocalAddr() net.Addr              { return round26VisionSplitAddr("local") }
func (c *round26VisionErrorConn) RemoteAddr() net.Addr             { return round26VisionSplitAddr("remote") }
func (c *round26VisionErrorConn) SetDeadline(time.Time) error      { return nil }
func (c *round26VisionErrorConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26VisionErrorConn) SetWriteDeadline(time.Time) error { return nil }

func (a round26VisionSplitAddr) Network() string { return "tcp" }
func (a round26VisionSplitAddr) String() string  { return string(a) }
