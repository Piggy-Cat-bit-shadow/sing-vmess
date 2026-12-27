package vmess

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// s69MuxCaptureWriter records each frame emitted by the server. WriteBuffer
// releases the caller buffer exactly like a real ExtendedWriter.
type s69MuxCaptureWriter struct {
	access sync.Mutex
	frames [][]byte
}

func (w *s69MuxCaptureWriter) Write(p []byte) (int, error) {
	w.access.Lock()
	w.frames = append(w.frames, append([]byte(nil), p...))
	w.access.Unlock()
	return len(p), nil
}

func (w *s69MuxCaptureWriter) WriteBuffer(buffer *buf.Buffer) error {
	w.access.Lock()
	w.frames = append(w.frames, append([]byte(nil), buffer.Bytes()...))
	w.access.Unlock()
	buffer.Release()
	return nil
}

func (w *s69MuxCaptureWriter) frameCount() int {
	w.access.Lock()
	defer w.access.Unlock()
	return len(w.frames)
}

func (w *s69MuxCaptureWriter) snapshot() [][]byte {
	w.access.Lock()
	defer w.access.Unlock()
	frames := make([][]byte, len(w.frames))
	for index := range w.frames {
		frames[index] = append([]byte(nil), w.frames[index]...)
	}
	return frames
}

type s69MuxScriptedConn struct {
	*bytes.Reader
}

func (c *s69MuxScriptedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *s69MuxScriptedConn) Close() error                     { return nil }
func (c *s69MuxScriptedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *s69MuxScriptedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *s69MuxScriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *s69MuxScriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *s69MuxScriptedConn) SetWriteDeadline(time.Time) error { return nil }

type s69MuxHandler struct {
	conns   chan net.Conn
	packets chan N.PacketConn
}

func (h *s69MuxHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.conns <- conn
}

func (h *s69MuxHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.packets <- conn
}

func newS69MuxSession(frames []byte) (*serverSession, *s69MuxCaptureWriter, *s69MuxHandler) {
	handler := &s69MuxHandler{
		conns:   make(chan net.Conn, 8),
		packets: make(chan N.PacketConn, 8),
	}
	writer := &s69MuxCaptureWriter{}
	session := &serverSession{
		ctx:     context.Background(),
		source:  M.ParseSocksaddr("192.0.2.10:12345"),
		conn:    &s69MuxScriptedConn{Reader: bytes.NewReader(frames)},
		writer:  writer,
		handler: handler,
		streams: make(map[uint16]*serverStream),
	}
	return session, writer, handler
}

func s69MuxFrame(sessionID uint16, status, option byte, extra []byte) []byte {
	frame := make([]byte, 6+len(extra))
	binary.BigEndian.PutUint16(frame[0:2], uint16(4+len(extra)))
	binary.BigEndian.PutUint16(frame[2:4], sessionID)
	frame[4] = status
	frame[5] = option
	copy(frame[6:], extra)
	return frame
}

func s69MuxNewStreamFrame(sessionID uint16, network byte, destination M.Socksaddr) []byte {
	var extra bytes.Buffer
	extra.WriteByte(network)
	if err := AddressSerializer.WriteAddrPort(&extra, destination); err != nil {
		panic(err)
	}
	return s69MuxFrame(sessionID, StatusNew, 0, extra.Bytes())
}

func s69MuxEndFrame(sessionID uint16, optionError bool) []byte {
	var option byte
	if optionError {
		option = OptionError
	}
	return s69MuxFrame(sessionID, StatusEnd, option, nil)
}

func s69MuxKeepDataFrame(sessionID uint16, payload []byte) []byte {
	frame := s69MuxFrame(sessionID, StatusKeep, OptionData, nil)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
	frame = append(frame, payload...)
	return frame
}

func s69MuxTestBuffer(payload []byte, headroom int) *buf.Buffer {
	buffer := buf.NewSize(headroom + len(payload))
	buffer.Resize(headroom, 0)
	if _, err := buffer.Write(payload); err != nil {
		panic(err)
	}
	return buffer
}

// TestS69MuxEndDeliversClosedOrRemoteError drives an existing TCP or UDP mux
// stream through StatusEnd. The old code closed the pipe with err == nil for a
// plain End (readers saw io.EOF) and with a misspelled remote error. The
// backport closes with net.ErrClosed or "remote closed with error". Neither
// case sends a reply to the peer.
func TestS69MuxEndDeliversClosedOrRemoteError(t *testing.T) {
	const id uint16 = 7
	destination := M.ParseSocksaddr("192.0.2.20:8080")
	for _, network := range []struct {
		name    string
		network byte
	}{
		{name: "tcp", network: NetworkTCP},
		{name: "udp", network: NetworkUDP},
	} {
		for _, optionError := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/optionError=%v", network.name, optionError), func(t *testing.T) {
				frames := append(s69MuxNewStreamFrame(id, network.network, destination), s69MuxEndFrame(id, optionError)...)
				session, writer, handler := newS69MuxSession(frames)
				if err := session.recv(); err != nil {
					t.Fatalf("recv new: %v", err)
				}
				var readEnded func() error
				if network.network == NetworkTCP {
					conn := <-handler.conns
					if err := session.recv(); err != nil {
						t.Fatalf("recv end: %v", err)
					}
					readEnded = func() error {
						_, err := conn.Read(make([]byte, 8))
						return err
					}
				} else {
					conn := <-handler.packets
					if err := session.recv(); err != nil {
						t.Fatalf("recv end: %v", err)
					}
					readEnded = func() error {
						buffer := buf.NewSize(64)
						defer buffer.Release()
						_, err := conn.ReadPacket(buffer)
						return err
					}
				}
				readErr := readEnded()
				if readErr == nil {
					t.Fatal("reading an ended stream returned nil error")
				}
				if optionError {
					if !strings.Contains(readErr.Error(), "remote closed with error") {
						t.Fatalf("ended stream error = %v, want remote closed with error", readErr)
					}
				} else if !errors.Is(readErr, net.ErrClosed) {
					t.Fatalf("ended stream error = %v, want net.ErrClosed", readErr)
				}
				if count := writer.frameCount(); count != 0 {
					t.Fatalf("StatusEnd emitted %d reply frame(s), want 0", count)
				}
				session.streamAccess.RLock()
				_, stillRegistered := session.streams[id]
				session.streamAccess.RUnlock()
				if stillRegistered {
					t.Fatal("ended stream is still registered")
				}
			})
		}
	}
}

// TestS69MuxUnknownKeepDoesNotSendCloseReply is the redundant-close-reply
// control. The old StatusKeep path answered an unknown session with an async
// syncClose(id, true) End frame; the backport just loads nil and sends nothing.
func TestS69MuxUnknownKeepDoesNotSendCloseReply(t *testing.T) {
	const id uint16 = 0x41
	session, writer, _ := newS69MuxSession(s69MuxFrame(id, StatusKeep, 0, nil))
	if err := session.recv(); err != nil {
		t.Fatalf("recv unknown keep: %v", err)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		if count := writer.frameCount(); count != 0 {
			t.Fatalf("unknown StatusKeep emitted %d close reply frame(s), want 0", count)
		}
		if time.Now().After(deadline) {
			break
		}
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
}

// TestS69MuxDuplicateAndUnknownEndSendNoReply checks that an End for an
// already-ended or never-known session does not produce an extra End reply.
// This is a regression guard shared by the old and new state machines.
func TestS69MuxDuplicateAndUnknownEndSendNoReply(t *testing.T) {
	const (
		id        uint16 = 0x51
		unknownID uint16 = 0x52
	)
	destination := M.ParseSocksaddr("192.0.2.21:8080")
	for _, network := range []struct {
		name    string
		network byte
	}{
		{name: "tcp", network: NetworkTCP},
		{name: "udp", network: NetworkUDP},
	} {
		t.Run(network.name, func(t *testing.T) {
			var frames []byte
			frames = append(frames, s69MuxNewStreamFrame(id, network.network, destination)...)
			frames = append(frames, s69MuxEndFrame(id, false)...)
			frames = append(frames, s69MuxEndFrame(id, false)...)
			frames = append(frames, s69MuxEndFrame(unknownID, false)...)
			frames = append(frames, s69MuxEndFrame(unknownID, true)...)
			session, writer, handler := newS69MuxSession(frames)
			if err := session.recv(); err != nil {
				t.Fatalf("recv new: %v", err)
			}
			var readEnded func()
			if network.network == NetworkTCP {
				conn := <-handler.conns
				readEnded = func() { _, _ = conn.Read(make([]byte, 1)) }
			} else {
				conn := <-handler.packets
				readEnded = func() {
					buffer := buf.NewSize(8)
					_, _ = conn.ReadPacket(buffer)
					buffer.Release()
				}
			}
			if err := session.recv(); err != nil {
				t.Fatalf("recv first end: %v", err)
			}
			readEnded()
			if count := writer.frameCount(); count != 0 {
				t.Fatalf("first StatusEnd emitted %d reply frame(s), want 0", count)
			}
			for _, label := range []string{"duplicate End", "unknown End", "unknown End with error option"} {
				before := writer.frameCount()
				if err := session.recv(); err != nil {
					t.Fatalf("%s: recv: %v", label, err)
				}
				if got := writer.frameCount(); got != before {
					t.Fatalf("%s emitted %d new reply frame(s)", label, got-before)
				}
			}
		})
	}
}

// TestS69MuxStaleHandleCloseDoesNotAffectReusedSessionID reuses the same uint16
// session ID for a replacement stream and calls Close on the old handle. Old
// code looked streams up by ID, removed/closed the replacement and sent an End
// reply. The backport compares stream pointers, so the replacement stays
// registered and still receives its StatusKeep data.
func TestS69MuxStaleHandleCloseDoesNotAffectReusedSessionID(t *testing.T) {
	const id uint16 = 0x61
	destination := M.ParseSocksaddr("192.0.2.20:8080")
	payload := []byte("s69-reused-session-payload")
	for _, network := range []struct {
		name    string
		network byte
	}{
		{name: "tcp", network: NetworkTCP},
		{name: "udp", network: NetworkUDP},
	} {
		t.Run(network.name, func(t *testing.T) {
			var frames []byte
			frames = append(frames, s69MuxNewStreamFrame(id, network.network, destination)...)
			frames = append(frames, s69MuxEndFrame(id, false)...)
			frames = append(frames, s69MuxNewStreamFrame(id, network.network, destination)...)
			frames = append(frames, s69MuxKeepDataFrame(id, payload)...)
			session, writer, handler := newS69MuxSession(frames)

			if err := session.recv(); err != nil {
				t.Fatalf("recv old new: %v", err)
			}
			var oldRaw, replacementRaw any
			if network.network == NetworkTCP {
				oldRaw = <-handler.conns
			} else {
				oldRaw = <-handler.packets
			}
			if err := session.recv(); err != nil {
				t.Fatalf("recv old end: %v", err)
			}
			if err := session.recv(); err != nil {
				t.Fatalf("recv replacement new: %v", err)
			}
			if network.network == NetworkTCP {
				replacementRaw = <-handler.conns
			} else {
				replacementRaw = <-handler.packets
			}
			session.streamAccess.RLock()
			replacement := session.streams[id]
			session.streamAccess.RUnlock()
			if replacement == nil {
				t.Fatal("replacement stream not registered")
			}

			var closeOld func() error
			var readReplacement func() ([]byte, error)
			if network.network == NetworkTCP {
				oldConn := oldRaw.(net.Conn)
				replacementConn := replacementRaw.(net.Conn)
				closeOld = oldConn.Close
				readReplacement = func() ([]byte, error) {
					got := make([]byte, len(payload))
					_, err := io.ReadFull(replacementConn, got)
					return got, err
				}
			} else {
				oldConn := oldRaw.(N.PacketConn)
				replacementConn := replacementRaw.(N.PacketConn)
				closeOld = oldConn.Close
				readReplacement = func() ([]byte, error) {
					buffer := buf.NewSize(256)
					defer buffer.Release()
					_, err := replacementConn.ReadPacket(buffer)
					return append([]byte(nil), buffer.Bytes()...), err
				}
			}
			if err := closeOld(); err != nil {
				t.Fatalf("stale handle Close: %v", err)
			}
			if count := writer.frameCount(); count != 0 {
				t.Fatalf("stale handle Close emitted %d End reply frame(s), want 0", count)
			}
			session.streamAccess.RLock()
			current := session.streams[id]
			session.streamAccess.RUnlock()
			if current != replacement {
				t.Fatal("stale handle Close removed or replaced the reused stream registration")
			}

			type readResult struct {
				data []byte
				err  error
			}
			result := make(chan readResult, 1)
			go func() {
				data, err := readReplacement()
				result <- readResult{data: data, err: err}
			}()
			if err := session.recv(); err != nil {
				t.Fatalf("recv keep data for replacement: %v", err)
			}
			select {
			case got := <-result:
				if got.err != nil {
					t.Fatalf("replacement stream read: %v", got.err)
				}
				if !bytes.Equal(got.data, payload) {
					t.Fatalf("replacement stream data = %q, want %q", got.data, payload)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out reading replacement stream")
			}
		})
	}
}

// TestS69MuxRetiredHandlesRejectWritesAndReleaseBuffer writes through a TCP
// WriteBuffer handle and a UDP WritePacket handle after their StatusEnd. The
// backport must return net.ErrClosed, emit no frame and release the pooled
// buffer; the old code unconditionally framed and wrote it.
func TestS69MuxRetiredHandlesRejectWritesAndReleaseBuffer(t *testing.T) {
	const id uint16 = 0x71
	destination := M.ParseSocksaddr("192.0.2.22:8080")
	payload := []byte("s69-retired-write-payload")
	for _, network := range []struct {
		name    string
		network byte
	}{
		{name: "tcp", network: NetworkTCP},
		{name: "udp", network: NetworkUDP},
	} {
		t.Run(network.name, func(t *testing.T) {
			frames := append(s69MuxNewStreamFrame(id, network.network, destination), s69MuxEndFrame(id, false)...)
			session, writer, handler := newS69MuxSession(frames)
			if err := session.recv(); err != nil {
				t.Fatalf("recv new: %v", err)
			}
			var writeBuffer func(*buf.Buffer) error
			var headroom int
			if network.network == NetworkTCP {
				conn := <-handler.conns
				if err := session.recv(); err != nil {
					t.Fatalf("recv end: %v", err)
				}
				muxConn := conn.(*serverMuxConn)
				headroom = 8
				writeBuffer = muxConn.WriteBuffer
			} else {
				conn := <-handler.packets
				if err := session.recv(); err != nil {
					t.Fatalf("recv end: %v", err)
				}
				muxConn := conn.(*serverMuxPacketConn)
				packetDestination := M.ParseSocksaddr("198.51.100.7:53")
				headroom = 9 + AddressSerializer.AddrPortLen(packetDestination)
				writeBuffer = func(buffer *buf.Buffer) error {
					return muxConn.WritePacket(buffer, packetDestination)
				}
			}
			buffer := s69MuxTestBuffer(payload, headroom)
			err := writeBuffer(buffer)
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("retired write error = %v, want net.ErrClosed", err)
			}
			if count := writer.frameCount(); count != 0 {
				t.Fatalf("retired write emitted %d frame(s), want 0", count)
			}
			if buffer.Len() != 0 {
				t.Fatalf("retired write did not release the buffer: Len() = %d", buffer.Len())
			}
		})
	}
}

// TestS69MuxActiveHandlesStillEmitDataFrames is the positive control for the
// two WriteBuffer implementations: active TCP and UDP streams keep emitting
// the same StatusKeep/OptionData frames and release their buffers.
func TestS69MuxActiveHandlesStillEmitDataFrames(t *testing.T) {
	const (
		tcpID uint16 = 0x81
		udpID uint16 = 0x82
	)
	destination := M.ParseSocksaddr("192.0.2.23:8080")
	frames := append(s69MuxNewStreamFrame(tcpID, NetworkTCP, destination), s69MuxNewStreamFrame(udpID, NetworkUDP, destination)...)
	session, writer, handler := newS69MuxSession(frames)
	if err := session.recv(); err != nil {
		t.Fatalf("recv tcp new: %v", err)
	}
	tcpConn := (<-handler.conns).(*serverMuxConn)
	if err := session.recv(); err != nil {
		t.Fatalf("recv udp new: %v", err)
	}
	udpConn := (<-handler.packets).(*serverMuxPacketConn)

	tcpPayload := []byte("s69-active-tcp")
	tcpBuffer := s69MuxTestBuffer(tcpPayload, 8)
	if err := tcpConn.WriteBuffer(tcpBuffer); err != nil {
		t.Fatalf("active tcp WriteBuffer: %v", err)
	}
	if tcpBuffer.Len() != 0 {
		t.Fatalf("active tcp write did not release the buffer: Len() = %d", tcpBuffer.Len())
	}
	emitted := writer.snapshot()
	if len(emitted) != 1 {
		t.Fatalf("emitted frames after tcp write = %d, want 1", len(emitted))
	}
	tcpFrame := emitted[0]
	if len(tcpFrame) != 8+len(tcpPayload) {
		t.Fatalf("tcp frame length = %d, want %d", len(tcpFrame), 8+len(tcpPayload))
	}
	if got := binary.BigEndian.Uint16(tcpFrame[0:2]); got != 4 {
		t.Fatalf("tcp frame length field = %d, want 4", got)
	}
	if got := binary.BigEndian.Uint16(tcpFrame[2:4]); got != tcpID {
		t.Fatalf("tcp frame session ID = %d, want %d", got, tcpID)
	}
	if tcpFrame[4] != StatusKeep || tcpFrame[5] != OptionData {
		t.Fatalf("tcp frame status/option = %d/%d, want %d/%d", tcpFrame[4], tcpFrame[5], StatusKeep, OptionData)
	}
	if got := binary.BigEndian.Uint16(tcpFrame[6:8]); got != uint16(len(tcpPayload)) {
		t.Fatalf("tcp frame data length = %d, want %d", got, len(tcpPayload))
	}
	if !bytes.Equal(tcpFrame[8:], tcpPayload) {
		t.Fatalf("tcp frame payload = %q, want %q", tcpFrame[8:], tcpPayload)
	}

	udpDestination := M.ParseSocksaddr("203.0.113.9:53")
	udpPayload := []byte("s69-active-udp")
	udpHeadroom := 9 + AddressSerializer.AddrPortLen(udpDestination)
	udpBuffer := s69MuxTestBuffer(udpPayload, udpHeadroom)
	if err := udpConn.WritePacket(udpBuffer, udpDestination); err != nil {
		t.Fatalf("active udp WritePacket: %v", err)
	}
	if udpBuffer.Len() != 0 {
		t.Fatalf("active udp write did not release the buffer: Len() = %d", udpBuffer.Len())
	}
	emitted = writer.snapshot()
	if len(emitted) != 2 {
		t.Fatalf("emitted frames after udp write = %d, want 2", len(emitted))
	}
	udpFrame := emitted[1]
	headerLen := len(udpFrame) - len(udpPayload)
	if headerLen != udpHeadroom {
		t.Fatalf("udp frame header length = %d, want %d", headerLen, udpHeadroom)
	}
	if got := binary.BigEndian.Uint16(udpFrame[0:2]); got != uint16(5+AddressSerializer.AddrPortLen(udpDestination)) {
		t.Fatalf("udp frame length field = %d, want %d", got, 5+AddressSerializer.AddrPortLen(udpDestination))
	}
	if got := binary.BigEndian.Uint16(udpFrame[2:4]); got != udpID {
		t.Fatalf("udp frame session ID = %d, want %d", got, udpID)
	}
	if udpFrame[4] != StatusKeep || udpFrame[5] != OptionData || udpFrame[6] != NetworkUDP {
		t.Fatalf("udp frame status/option/network = %d/%d/%d, want %d/%d/%d",
			udpFrame[4], udpFrame[5], udpFrame[6], StatusKeep, OptionData, NetworkUDP)
	}
	if got := binary.BigEndian.Uint16(udpFrame[headerLen-2 : headerLen]); got != uint16(len(udpPayload)) {
		t.Fatalf("udp frame data length = %d, want %d", got, len(udpPayload))
	}
	if !bytes.Equal(udpFrame[headerLen:], udpPayload) {
		t.Fatalf("udp frame payload = %q, want %q", udpFrame[headerLen:], udpPayload)
	}
}

// TestS69MuxConcurrentWriteAndClose exercises atomic closed checks together
// with Close/localClose and the write path. Under -race it checks the stream
// pointer, atomic flag and shared sessions maps for data races; after both
// Close calls return, every later TCP and UDP write must be rejected with
// net.ErrClosed and release its buffer.
func TestS69MuxConcurrentWriteAndClose(t *testing.T) {
	const (
		tcpID uint16 = 0x91
		udpID uint16 = 0x92
	)
	destination := M.ParseSocksaddr("192.0.2.24:8080")
	frames := append(s69MuxNewStreamFrame(tcpID, NetworkTCP, destination), s69MuxNewStreamFrame(udpID, NetworkUDP, destination)...)
	session, _, handler := newS69MuxSession(frames)
	if err := session.recv(); err != nil {
		t.Fatalf("recv tcp new: %v", err)
	}
	tcpConn := (<-handler.conns).(*serverMuxConn)
	if err := session.recv(); err != nil {
		t.Fatalf("recv udp new: %v", err)
	}
	udpConn := (<-handler.packets).(*serverMuxPacketConn)
	udpDestination := M.ParseSocksaddr("198.51.100.7:53")
	udpHeadroom := 9 + AddressSerializer.AddrPortLen(udpDestination)

	start := make(chan struct{})
	errorCh := make(chan error, 32)
	var wait sync.WaitGroup
	const (
		writerGoroutines = 4
		iterations       = 150
	)
	for index := 0; index < writerGoroutines; index++ {
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			for iteration := 0; iteration < iterations; iteration++ {
				buffer := s69MuxTestBuffer([]byte("s69-concurrent-tcp"), 8)
				err := tcpConn.WriteBuffer(buffer)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						errorCh <- fmt.Errorf("tcp write: %w", err)
						return
					}
					if buffer.Len() != 0 {
						errorCh <- errors.New("tcp closed write did not release its buffer")
						return
					}
				}
			}
		}()
		go func() {
			defer wait.Done()
			<-start
			for iteration := 0; iteration < iterations; iteration++ {
				buffer := s69MuxTestBuffer([]byte("s69-concurrent-udp"), udpHeadroom)
				err := udpConn.WritePacket(buffer, udpDestination)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						errorCh <- fmt.Errorf("udp write: %w", err)
						return
					}
					if buffer.Len() != 0 {
						errorCh <- errors.New("udp closed write did not release its buffer")
						return
					}
				}
			}
		}()
	}
	wait.Add(1)
	go func() {
		defer wait.Done()
		<-start
		runtime.Gosched()
		if err := tcpConn.Close(); err != nil {
			errorCh <- fmt.Errorf("tcp close: %w", err)
		}
		if err := udpConn.Close(); err != nil {
			errorCh <- fmt.Errorf("udp close: %w", err)
		}
	}()
	close(start)
	wait.Wait()
	close(errorCh)
	for err := range errorCh {
		t.Error(err)
	}

	tcpBuffer := s69MuxTestBuffer([]byte("s69-after-close"), 8)
	if err := tcpConn.WriteBuffer(tcpBuffer); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("TCP write after Close error = %v, want net.ErrClosed", err)
	}
	if tcpBuffer.Len() != 0 {
		t.Fatalf("TCP write after Close did not release the buffer: Len() = %d", tcpBuffer.Len())
	}
	udpBuffer := s69MuxTestBuffer([]byte("s69-after-close"), udpHeadroom)
	if err := udpConn.WritePacket(udpBuffer, udpDestination); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("UDP write after Close error = %v, want net.ErrClosed", err)
	}
	if udpBuffer.Len() != 0 {
		t.Fatalf("UDP write after Close did not release the buffer: Len() = %d", udpBuffer.Len())
	}
}
