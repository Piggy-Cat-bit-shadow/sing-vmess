package vmess_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

// M07 wire frames seen by MuxConnWrapper.Read: a six-byte frame header
// (length uint16, session uint16, status byte, option byte). A StatusKeep
// frame with OptionData carries another uint16 payload length and the data.
func m07DataFrame(payload string) []byte {
	frame := make([]byte, 0, 8+len(payload))
	frame = append(frame, 0, 4, 0, 0, 2, 1)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(payload)))
	frame = append(frame, length[:]...)
	frame = append(frame, payload...)
	return frame
}

func m07EndFrame() []byte {
	return []byte{0, 4, 0, 0, 3, 0}
}

type m07Conn struct {
	reader     *bytes.Reader
	closeCalls atomic.Int32
	closed     atomic.Bool
}

func newM07Conn(wire []byte) *m07Conn {
	return &m07Conn{reader: bytes.NewReader(wire)}
}

func (c *m07Conn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.reader.Read(p)
}

func (c *m07Conn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (c *m07Conn) Close() error {
	c.closeCalls.Add(1)
	c.closed.Store(true)
	return nil
}

func (c *m07Conn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *m07Conn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *m07Conn) SetDeadline(time.Time) error      { return nil }
func (c *m07Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *m07Conn) SetWriteDeadline(time.Time) error { return nil }

// TestM07MuxConnWrapperEndFrameClosesOwnedConnExactlyOnce is the original M-07
// counterexample: on StatusEnd the old candidate returned io.EOF without
// closing its exclusively owned transport conn. It also pins repeated EOF and
// a caller Close after EOF to one physical Close.
func TestM07MuxConnWrapperEndFrameClosesOwnedConnExactlyOnce(t *testing.T) {
	conn := newM07Conn(append(m07DataFrame("hello"), m07EndFrame()...))
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))

	data := make([]byte, 8)
	n, err := wrapper.Read(data)
	if err != nil {
		t.Fatalf("first Read: n=%d err=%v", n, err)
	}
	if got := string(data[:n]); got != "hello" {
		t.Fatalf("positive control: data=%q, want hello", got)
	}
	if got := conn.closeCalls.Load(); got != 0 {
		t.Fatalf("close before StatusEnd: %d", got)
	}

	for i := 0; i < 3; i++ {
		n, err = wrapper.Read(data)
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("EOF Read #%d: n=%d err=%v", i+1, n, err)
		}
		if got := conn.closeCalls.Load(); got != 1 {
			t.Fatalf("after EOF Read #%d: Close calls=%d, want exactly 1", i+1, got)
		}
	}
	if err = wrapper.Close(); err != nil {
		t.Fatalf("explicit Close after EOF: %v", err)
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("explicit Close after EOF: Close calls=%d, want exactly 1", got)
	}
}

// TestM07MuxConnWrapperCloseAfterDataThenExplicitClose covers the normal path:
// a caller can still Close explicitly after reading data without waiting for a
// StatusEnd frame, and the physical Close is still exactly once.
func TestM07MuxConnWrapperCloseAfterDataThenExplicitClose(t *testing.T) {
	conn := newM07Conn(m07DataFrame("abc"))
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	data := make([]byte, 8)
	n, err := wrapper.Read(data)
	if err != nil || string(data[:n]) != "abc" {
		t.Fatalf("Read: n=%d data=%q err=%v", n, data[:n], err)
	}
	if err = wrapper.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err = wrapper.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("Close calls=%d, want exactly 1", got)
	}
}

type m07SharedUnderlay struct {
	underlayCloseCalls atomic.Int32
	streamCloseCalls   atomic.Int32
}

func (u *m07SharedUnderlay) closeUnderlay() { u.underlayCloseCalls.Add(1) }

// A sibling wrapper over another stream of the same logical underlay must keep
// working when one wrapper sees StatusEnd. Each MuxConnWrapper owns only the
// per-dial net.Conn it was handed; it must not reach through to the shared
// client/session and tear down other streams. This mirrors
// v2ray-plugin -> v2rayquic.DialContext, which returns a fresh StreamWrapper
// per DialContext over one shared QUIC connection.
func TestM07MuxConnWrapperEndFrameLeavesSiblingStreamAlive(t *testing.T) {
	shared := &m07SharedUnderlay{}
	firstConn := newM07Conn(m07EndFrame())
	secondConn := newM07Conn(append(m07DataFrame("sibling"), m07EndFrame()...))
	wrap := func(c *m07Conn) *vmess.MuxConnWrapper {
		return vmess.NewMuxConnWrapper(&m07StreamConn{m07Conn: c, shared: shared}, M.ParseSocksaddr("example.com:443"))
	}
	first := wrap(firstConn)
	second := wrap(secondConn)

	buf := make([]byte, 8)
	if n, err := first.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("first EOF: n=%d err=%v", n, err)
	}
	if got := shared.streamCloseCalls.Load(); got != 1 {
		t.Fatalf("stream Close calls=%d, want 1", got)
	}
	if got := shared.underlayCloseCalls.Load(); got != 0 {
		t.Fatalf("shared underlay was closed %d times; sibling must survive", got)
	}
	n, err := second.Read(buf)
	if err != nil || string(buf[:n]) != "sibling" {
		t.Fatalf("sibling positive control: n=%d data=%q err=%v", n, buf[:n], err)
	}
	if secondConn.closed.Load() {
		t.Fatal("closing the first stream marked the sibling conn closed")
	}
	if n, err = second.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("sibling EOF: n=%d err=%v", n, err)
	}
	if got := shared.streamCloseCalls.Load(); got != 2 {
		t.Fatalf("stream Close calls=%d, want 2", got)
	}
	if got := shared.underlayCloseCalls.Load(); got != 0 {
		t.Fatalf("shared underlay was closed %d times; only streams may close", got)
	}
}

type m07StreamConn struct {
	*m07Conn
	shared *m07SharedUnderlay
}

func (c *m07StreamConn) Close() error {
	c.shared.streamCloseCalls.Add(1)
	return c.m07Conn.Close()
}
