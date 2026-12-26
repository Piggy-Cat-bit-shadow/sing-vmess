package vmess_test

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func TestM07bR3TimeoutAtFrameOffset(t *testing.T) {
	for _, tc := range []struct {
		name  string
		split int
	}{
		{"header", 3}, {"length", 7}, {"payload", 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, peer := net.Pipe()
			defer peer.Close()
			mux := vmess.NewMuxConnWrapper(raw, M.ParseSocksaddr("example.com:443"))
			defer mux.Close()
			frame := append(m07DataFrame("hello"), m07EndFrame()...)
			send := make(chan struct{})
			go func() {
				defer peer.Close()
				_, _ = peer.Write(frame[:tc.split])
				<-send
				_, _ = peer.Write(frame[tc.split:])
			}()
			defer func() {
				select {
				case <-send:
				default:
					close(send)
				}
			}()
			buf := make([]byte, 32)
			_ = raw.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if tc.split == 9 {
				n, err := mux.Read(buf)
				if err != nil || string(buf[:n]) != "h" {
					t.Fatalf("prefix %q %v", buf[:n], err)
				}
			}
			n, err := mux.Read(buf)
			if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timeout n=%d error=%v", n, err)
			}
			_ = raw.SetReadDeadline(time.Now().Add(time.Second))
			close(send)
			data, err := io.ReadAll(mux)
			want := "hello"
			if tc.split == 9 {
				want = "ello"
			}
			if err != nil || string(data) != want {
				t.Fatalf("retry after timeout got %q err=%v want %q then EOF", data, err, want)
			}
		})
	}
}
