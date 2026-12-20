package vmess_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	round26VMessUser = "11111111-1111-4111-8111-111111111111"
)

func TestRound26VMessAEADFragmentedHeader(t *testing.T) {
	client, err := vmess.NewClient(round26VMessUser, "aes-128-gcm", 0)
	if err != nil {
		t.Fatal(err)
	}
	capture := &round26CaptureConn{}
	if _, err = client.DialConn(capture, M.ParseSocksaddr("example.com:443")); err != nil {
		t.Fatal(err)
	}

	handler := new(round26VMessHandler)
	service := vmess.NewService[int](handler)
	if err = service.UpdateUsers([]int{1}, []string{round26VMessUser}, []int{0}); err != nil {
		t.Fatal(err)
	}
	err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(capture.Bytes()), maxRead: 1}, M.ParseSocksaddr("192.0.2.1:10000"), nil)
	if err != nil {
		t.Fatalf("valid VMess AEAD request split across TCP reads was rejected: %v", err)
	}
	if !handler.called {
		t.Fatal("valid VMess AEAD request did not reach the handler")
	}
}

func TestRound26VMessLegacyFragmentedHeader(t *testing.T) {
	client, err := vmess.NewClient(round26VMessUser, "aes-128-cfb", 1)
	if err != nil {
		t.Fatal(err)
	}
	capture := &round26CaptureConn{}
	if _, err = client.DialConn(capture, M.ParseSocksaddr("example.com:443")); err != nil {
		t.Fatal(err)
	}

	handler := new(round26VMessHandler)
	service := vmess.NewService[int](handler)
	if err = service.UpdateUsers([]int{1}, []string{round26VMessUser}, []int{1}); err != nil {
		t.Fatal(err)
	}
	err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(capture.Bytes()), maxRead: 1}, M.ParseSocksaddr("192.0.2.1:10000"), nil)
	if err != nil {
		t.Fatalf("valid legacy VMess request split across TCP reads was rejected: %v", err)
	}
	if !handler.called {
		t.Fatal("valid legacy VMess request did not reach the handler")
	}
}

type round26VMessHandler struct {
	called bool
}

func (h *round26VMessHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
	h.called = true
}

func (h *round26VMessHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
	h.called = true
}

type round26CaptureConn struct {
	bytes.Buffer
}

func (c *round26CaptureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *round26CaptureConn) Close() error                     { return nil }
func (c *round26CaptureConn) LocalAddr() net.Addr              { return round26Addr("local") }
func (c *round26CaptureConn) RemoteAddr() net.Addr             { return round26Addr("remote") }
func (c *round26CaptureConn) SetDeadline(time.Time) error      { return nil }
func (c *round26CaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26CaptureConn) SetWriteDeadline(time.Time) error { return nil }

type round26FragmentedConn struct {
	*bytes.Reader
	maxRead int
}

func (c *round26FragmentedConn) Read(p []byte) (int, error) {
	if len(p) > c.maxRead {
		p = p[:c.maxRead]
	}
	return c.Reader.Read(p)
}

func (c *round26FragmentedConn) Write(p []byte) (int, error)      { return io.Discard.Write(p) }
func (c *round26FragmentedConn) Close() error                     { return nil }
func (c *round26FragmentedConn) LocalAddr() net.Addr              { return round26Addr("local") }
func (c *round26FragmentedConn) RemoteAddr() net.Addr             { return round26Addr("remote") }
func (c *round26FragmentedConn) SetDeadline(time.Time) error      { return nil }
func (c *round26FragmentedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26FragmentedConn) SetWriteDeadline(time.Time) error { return nil }

type round26Addr string

func (a round26Addr) Network() string { return "tcp" }
func (a round26Addr) String() string  { return string(a) }
