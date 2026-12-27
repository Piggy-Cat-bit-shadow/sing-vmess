package vmess

import (
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type s69CountingConn struct {
	writeCalls atomic.Int32
	written    atomic.Int64
}

func (c *s69CountingConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *s69CountingConn) Write(p []byte) (int, error) {
	c.writeCalls.Add(1)
	c.written.Add(int64(len(p)))
	return len(p), nil
}

func (c *s69CountingConn) Close() error                     { return nil }
func (c *s69CountingConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *s69CountingConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *s69CountingConn) SetDeadline(time.Time) error      { return nil }
func (c *s69CountingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *s69CountingConn) SetWriteDeadline(time.Time) error { return nil }

func newS69AEADClientConn(destination M.Socksaddr, upstream net.Conn) *rawClientConn {
	client := &Client{
		key:      [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		security: SecurityTypeAes128Gcm,
		alterId:  0,
		time:     func() time.Time { return time.Unix(1790000000, 0) },
	}
	return &rawClientConn{
		Client:      client,
		Conn:        upstream,
		command:     CommandTCP,
		security:    SecurityTypeAes128Gcm,
		option:      0,
		destination: destination,
	}
}

// TestS69AEADHandshakeErrorWritesNothing is the negative no-write control for
// the AEAD branch: a 256-byte FQDN is not a valid sing Socksaddr on this pin
// (net.isDomainName caps the total length at 254), so
// AddressSerializer.WriteAddrPort returns "unsupported address" after the port
// was written. That is the same encodeHeader error path the guard covers; the
// triage's "fqdn too long" wording is not reachable through a valid FQDN here.
// Before the guard, writeHandshake ignored encodeHeader's error, sealed the
// partially written header and sent requestBuffer to the connection. It must
// now return the error without writing or installing an encrypted writer.
func TestS69AEADHandshakeErrorWritesNothing(t *testing.T) {
	upstream := &s69CountingConn{}
	client := newS69AEADClientConn(M.Socksaddr{Fqdn: strings.Repeat("a", 256), Port: 443}, upstream)
	err := client.writeHandshake(nil)
	if err == nil {
		t.Fatal("writeHandshake returned nil after header encoding failure")
	}
	if !strings.Contains(err.Error(), "unsupported address") && !strings.Contains(err.Error(), "fqdn too long") {
		t.Fatalf("writeHandshake error = %v, want a destination encoding error", err)
	}
	if calls := upstream.writeCalls.Load(); calls != 0 {
		t.Fatalf("underlying Write calls = %d, want 0", calls)
	}
	if written := upstream.written.Load(); written != 0 {
		t.Fatalf("underlying bytes written = %d, want 0", written)
	}
	if client.writer != nil {
		t.Fatal("encrypted writer was installed after header encoding failed")
	}
}

// TestS69AEADHandshakeValidDestinationStillWrites is the positive control for
// the same setup: a valid IPv4 destination succeeds through the AEAD branch.
func TestS69AEADHandshakeValidDestinationStillWrites(t *testing.T) {
	upstream := &s69CountingConn{}
	client := newS69AEADClientConn(M.ParseSocksaddr("192.0.2.1:443"), upstream)
	if err := client.writeHandshake(nil); err != nil {
		t.Fatalf("writeHandshake: %v", err)
	}
	if calls := upstream.writeCalls.Load(); calls != 1 {
		t.Fatalf("underlying Write calls = %d, want 1", calls)
	}
	if written := upstream.written.Load(); written <= 0 {
		t.Fatalf("underlying bytes written = %d, want positive", written)
	}
	if client.writer == nil {
		t.Fatal("encrypted writer was not installed after a successful handshake")
	}
}
