package vmess_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func m07bEndErrorFrame() []byte {
	return []byte{0, 4, 0, 0, vmess.StatusEnd, vmess.OptionError}
}

func m07bKeepErrorFrame() []byte {
	return []byte{0, 4, 0, 0, vmess.StatusKeep, vmess.OptionError}
}

func m07bUnexpectedStatusFrame() []byte {
	return []byte{0, 4, 0, 0, vmess.StatusNew, 0}
}

func m07bAssertLatched(t *testing.T, wrapper *vmess.MuxConnWrapper, conn *m07Conn, wantConcrete error, check func(error) bool) {
	t.Helper()
	for index := 0; index < 3; index++ {
		n, err := wrapper.Read(make([]byte, 16))
		if n != 0 {
			t.Fatalf("terminal Read #%d returned n=%d, want 0", index+1, n)
		}
		if !check(err) {
			t.Fatalf("terminal Read #%d returned %v", index+1, err)
		}
		if wantConcrete != nil && !errors.Is(err, wantConcrete) {
			t.Fatalf("terminal Read #%d err=%v, want errors.Is(%v)", index+1, err, wantConcrete)
		}
		if got := conn.closeCalls.Load(); got != 1 {
			t.Fatalf("after terminal Read #%d: Close calls=%d, want exactly 1", index+1, got)
		}
	}
	if err := wrapper.Close(); err != nil {
		t.Fatalf("explicit Close after terminal read: %v", err)
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("explicit Close after terminal read: Close calls=%d, want exactly 1", got)
	}
}

func TestM07bUnderlyingEOFClosesOnceAndLatchesEOF(t *testing.T) {
	conn := newM07Conn(nil)
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	m07bAssertLatched(t, wrapper, conn, io.EOF, func(err error) bool { return errors.Is(err, io.EOF) })
}

func TestM07bTruncatedHeaderUnexpectedEOFClosesOnceAndLatches(t *testing.T) {
	conn := newM07Conn([]byte{0, 4, 0})
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	m07bAssertLatched(t, wrapper, conn, io.ErrUnexpectedEOF, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) })
}

func TestM07bTruncatedPayloadLengthUnexpectedEOFClosesOnceAndLatches(t *testing.T) {
	// Keep/Data header followed by only one byte of the two-byte payload length.
	conn := newM07Conn([]byte{0, 4, 0, 0, vmess.StatusKeep, vmess.OptionData, 0})
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	m07bAssertLatched(t, wrapper, conn, io.ErrUnexpectedEOF, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) })
}

func TestM07bTruncatedDataPayloadClosesOnceAndLatchesEOF(t *testing.T) {
	frame := m07DataFrame("hello")
	conn := newM07Conn(frame[:8+2]) // header says 5 bytes of payload, only "he" arrive
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	data := make([]byte, 16)
	n, err := wrapper.Read(data)
	if err != nil || string(data[:n]) != "he" {
		t.Fatalf("first Read: n=%d data=%q err=%v, want the two bytes available", n, data[:n], err)
	}
	m07bAssertLatched(t, wrapper, conn, io.EOF, func(err error) bool { return errors.Is(err, io.EOF) })
}

func TestM07bKeepOptionErrorClosesOnceAndLatchesRemoteClosed(t *testing.T) {
	conn := newM07Conn(m07bKeepErrorFrame())
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	m07bAssertLatched(t, wrapper, conn, nil, func(err error) bool {
		return errors.Is(err, net.ErrClosed) && strings.Contains(err.Error(), "remote closed")
	})
}

func TestM07bStatusEndWithOptionErrorIsNotPlainEOF(t *testing.T) {
	conn := newM07Conn(m07bEndErrorFrame())
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	n, err := wrapper.Read(make([]byte, 16))
	if n != 0 {
		t.Fatalf("StatusEnd+OptionError n=%d", n)
	}
	if !errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "EOF") {
		t.Fatalf("StatusEnd+OptionError returned %v, want remote closed error (not plain EOF)", err)
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("StatusEnd+OptionError Close calls=%d, want 1", got)
	}
	// The first error is latched; a later caller cannot observe a healthy EOF.
	for index := 0; index < 2; index++ {
		if _, retryErr := wrapper.Read(make([]byte, 16)); !errors.Is(retryErr, net.ErrClosed) {
			t.Fatalf("repeat StatusEnd+OptionError read #%d err=%v, want latched remote closed", index+1, retryErr)
		}
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("repeat StatusEnd+OptionError Close calls=%d, want 1", got)
	}
}

func TestM07bUnexpectedProtocolStatusClosesOnceAndLatchesError(t *testing.T) {
	conn := newM07Conn(m07bUnexpectedStatusFrame())
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	m07bAssertLatched(t, wrapper, conn, nil, func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "unexpected frame new") && !errors.Is(err, io.EOF)
	})
}

type m07bTimeoutError struct{}

func (m07bTimeoutError) Error() string   { return "m07b injected read timeout" }
func (m07bTimeoutError) Timeout() bool   { return true }
func (m07bTimeoutError) Temporary() bool { return true }

type m07bTimeoutOnceConn struct {
	reader     *bytes.Reader
	seenFirst  atomic.Bool
	closeCalls atomic.Int32
}

func (c *m07bTimeoutOnceConn) Read(p []byte) (int, error) {
	if !c.seenFirst.Swap(true) {
		return 0, m07bTimeoutError{}
	}
	if c.closeCalls.Load() != 0 {
		return 0, net.ErrClosed
	}
	return c.reader.Read(p)
}
func (c *m07bTimeoutOnceConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *m07bTimeoutOnceConn) Close() error                     { c.closeCalls.Add(1); return nil }
func (c *m07bTimeoutOnceConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *m07bTimeoutOnceConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *m07bTimeoutOnceConn) SetDeadline(time.Time) error      { return nil }
func (c *m07bTimeoutOnceConn) SetReadDeadline(time.Time) error  { return nil }
func (c *m07bTimeoutOnceConn) SetWriteDeadline(time.Time) error { return nil }

func TestM07bReadTimeoutRemainsRetryableAndDoesNotClose(t *testing.T) {
	conn := &m07bTimeoutOnceConn{reader: bytes.NewReader(append(m07DataFrame("ok"), m07EndFrame()...))}
	wrapper := vmess.NewMuxConnWrapper(conn, M.ParseSocksaddr("example.com:443"))
	data := make([]byte, 16)
	var timeoutErr m07bTimeoutError
	n, err := wrapper.Read(data)
	if n != 0 || !errors.As(err, &timeoutErr) {
		t.Fatalf("first Read: n=%d err=%v, want injected timeout", n, err)
	}
	if got := conn.closeCalls.Load(); got != 0 {
		t.Fatalf("timeout closed the connection: Close calls=%d", got)
	}
	n, err = wrapper.Read(data)
	if err != nil || string(data[:n]) != "ok" {
		t.Fatalf("retry after timeout: n=%d data=%q err=%v, want ok", n, data[:n], err)
	}
	if got := conn.closeCalls.Load(); got != 0 {
		t.Fatalf("successful retry closed the connection: Close calls=%d", got)
	}
	for index := 0; index < 2; index++ {
		if n, err = wrapper.Read(data); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("EOF Read #%d: n=%d err=%v", index+1, n, err)
		}
		if got := conn.closeCalls.Load(); got != 1 {
			t.Fatalf("after EOF Read #%d: Close calls=%d, want 1", index+1, got)
		}
	}
}
