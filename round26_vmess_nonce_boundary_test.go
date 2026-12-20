package vmess

// The VMess AEAD chunk nonce is 16 bits. Counts 0..65535 are the 65536 legal AEAD
// operations; the 65537th operation would reuse nonce 0 and must not run. These tests
// pin the exact boundary for both AEAD constructions (classic chunk_aead and
// authenticated-length chunk_length_aead), both cipher suites, and both the direct
// and the chunk-writer/reader paths the protocol actually wires.

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
)

type round26AEADFactory struct {
	name string
	key  []byte
	iv   []byte
	newW func(io.Writer, []byte, []byte) io.Writer
	newR func(io.Reader, []byte, []byte) io.Reader
}

func round26AEADFactories() []round26AEADFactory {
	return []round26AEADFactory{
		{
			name: "aes-128-gcm",
			key:  make([]byte, 16),
			iv:   make([]byte, 12),
			newW: func(w io.Writer, key, iv []byte) io.Writer { return NewAes128GcmWriter(w, key, iv) },
			newR: func(r io.Reader, key, iv []byte) io.Reader { return NewAes128GcmReader(r, key, iv) },
		},
		{
			name: "chacha20-poly1305",
			key:  make([]byte, 32),
			iv:   make([]byte, 12),
			newW: func(w io.Writer, key, iv []byte) io.Writer { return NewChacha20Poly1305Writer(w, key, iv) },
			newR: func(r io.Reader, key, iv []byte) io.Reader { return NewChacha20Poly1305Reader(r, key, iv) },
		},
	}
}

func round26WriteChunks(t *testing.T, writer io.Writer, count int) {
	t.Helper()
	for index := 0; index < count; index++ {
		written, err := writer.Write([]byte{0x41})
		if err != nil {
			t.Fatalf("write %d: %v", index, err)
		}
		if written != 1 {
			t.Fatalf("write %d returned %d bytes", index, written)
		}
	}
}

func TestRound26AEADWriterExact65536Boundary(t *testing.T) {
	for _, factory := range round26AEADFactories() {
		for _, chunked := range []bool{false, true} {
			name := factory.name
			if chunked {
				name += "/chunked-small-writes"
			}
			t.Run(name, func(t *testing.T) {
				var wire bytes.Buffer
				writer := factory.newW(&wire, factory.key, factory.iv)
				if chunked {
					// This mirrors protocol.go: bufio.NewChunkWriter(NewAes...Writer, WriteChunkSize).
					// A one-byte Write is one actual AEAD operation, not zero bytes of budget.
					writer = bufio.NewChunkWriter(writer, WriteChunkSize)
				}
				round26WriteChunks(t, writer, 1<<16)
				allowedWireLength := wire.Len()
				if allowedWireLength != (1<<16)*(1+CipherOverhead) {
					t.Fatalf("65536 one-byte writes emitted %d bytes, want %d", allowedWireLength, (1<<16)*17)
				}
				written, err := writer.Write([]byte{0x42})
				if written != 0 || !errors.Is(err, ErrAEADNonceExhausted) {
					t.Fatalf("chunk 65537: written=%d err=%v, want 0 ErrAEADNonceExhausted", written, err)
				}
				if wire.Len() != allowedWireLength {
					t.Fatalf("rejected chunk emitted ciphertext: %d -> %d", allowedWireLength, wire.Len())
				}
				written, err = writer.Write([]byte{0x43})
				if written != 0 || !errors.Is(err, ErrAEADNonceExhausted) || wire.Len() != allowedWireLength {
					t.Fatalf("a later write after exhaustion was not rejected cleanly: written=%d err=%v len=%d", written, err, wire.Len())
				}
				// A new connection has fresh keys and its own zero-based counter; the exhausted
				// instance above is neither reset nor reusable by this.
				var fresh bytes.Buffer
				round26WriteChunks(t, factory.newW(&fresh, factory.key, factory.iv), 1)
				if fresh.Len() == 0 {
					t.Fatal("fresh writer emitted no bytes")
				}
			})
		}
	}
}

func TestRound26AEADWriterMultiChunkWriteAcrossBoundary(t *testing.T) {
	for _, factory := range round26AEADFactories() {
		t.Run(factory.name, func(t *testing.T) {
			var wire bytes.Buffer
			writer := bufio.NewChunkWriter(factory.newW(&wire, factory.key, factory.iv), 4)
			for index := 0; index < (1<<16)-1; index++ {
				written, err := writer.Write([]byte("AAAA"))
				if err != nil || written != 4 {
					t.Fatalf("chunk %d: written=%d err=%v", index, written, err)
				}
			}
			before := wire.Len()
			// Ten bytes split by maxChunkSize=4 would be three chunks. Only the first
			// fits in the final nonce slot; the caller must be told exactly 4 bytes were
			// consumed and that the stream ended instead of silently losing the rest.
			written, err := writer.Write([]byte("0123456789"))
			if written != 4 || !errors.Is(err, ErrAEADNonceExhausted) {
				t.Fatalf("across boundary: written=%d err=%v, want 4 ErrAEADNonceExhausted", written, err)
			}
			if wire.Len()-before != 4+CipherOverhead {
				t.Fatalf("across boundary emitted %d bytes, want one %d-byte chunk", wire.Len()-before, 4+CipherOverhead)
			}
			extra, err := writer.Write([]byte("ZZZZ"))
			if extra != 0 || !errors.Is(err, ErrAEADNonceExhausted) || wire.Len()-before != 4+CipherOverhead {
				t.Fatalf("write after boundary: written=%d err=%v delta=%d", extra, err, wire.Len()-before)
			}
		})
	}
}

func TestRound26AEADReaderAllows65536AndPreservesEOF(t *testing.T) {
	for _, factory := range round26AEADFactories() {
		t.Run(factory.name, func(t *testing.T) {
			var wire bytes.Buffer
			round26WriteChunks(t, factory.newW(&wire, factory.key, factory.iv), 1<<16)
			encoded := append([]byte(nil), wire.Bytes()...)

			reader := factory.newR(bytes.NewReader(encoded), factory.key, factory.iv)
			buffer := make([]byte, 17)
			for index := 0; index < 1<<16; index++ {
				n, err := reader.Read(buffer)
				if err != nil || n != 1 || buffer[0] != 0x41 {
					t.Fatalf("read %d: n=%d err=%v first=%x", index, n, err, buffer[0])
				}
			}
			// No 65537th record was sent: a clean EOF must stay EOF, not become a
			// nonce error merely because the previous allowed record exhausted the space.
			n, err := reader.Read(buffer)
			if n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("clean EOF after 65536 records: n=%d err=%v, want 0 io.EOF", n, err)
			}

			// A wrapped 65537th record carrying nonce 0 must not be opened (there is no
			// plaintext return) and must not be disguised as EOF.
			var extra bytes.Buffer
			round26WriteChunks(t, factory.newW(&extra, factory.key, factory.iv), 1)
			wrapped := append(encoded, extra.Bytes()...)
			reader = factory.newR(bytes.NewReader(wrapped), factory.key, factory.iv)
			for index := 0; index < 1<<16; index++ {
				if _, err := reader.Read(buffer); err != nil {
					t.Fatalf("read %d: %v", index, err)
				}
			}
			n, err = reader.Read(buffer)
			if n != 0 || !errors.Is(err, ErrAEADNonceExhausted) {
				t.Fatalf("wrapped record after 65536: n=%d err=%v, want 0 ErrAEADNonceExhausted", n, err)
			}
		})
	}
}

func TestRound26AEADChunkStreamReaderAllows65536AndPreservesEOF(t *testing.T) {
	for _, factory := range round26AEADFactories() {
		t.Run(factory.name, func(t *testing.T) {
			var wire bytes.Buffer
			round26WriteChunks(t, factory.newW(&wire, factory.key, factory.iv), 1<<16)
			encoded := append([]byte(nil), wire.Bytes()...)

			// bufio.ChunkReader is the actual wrapper used by protocol.go; it calls
			// ExtendedConn.ReadBuffer, so this also covers the ReadBuffer exhaustion path.
			// The AEADReader sits over a stream reader that hands it exactly one record, as
			// the production StreamChunkReader does (a bare bytes.Reader would fill the whole
			// 15000-byte cache in one ReadBuffer call, which is not a valid record boundary).
			oneRecord := func(wire []byte) io.Reader {
				return &round26OneRecordReader{reader: bytes.NewReader(wire), recordSize: 1 + CipherOverhead}
			}
			chunkReader := bufio.NewChunkReader(factory.newR(oneRecord(encoded), factory.key, factory.iv), 15000)
			for index := 0; index < 1<<16; index++ {
				chunk, err := chunkReader.ReadChunk()
				if err != nil {
					t.Fatalf("chunk %d: %v", index, err)
				}
				value, err := chunk.ReadByte()
				if err != nil || value != 0x41 {
					t.Fatalf("chunk %d: value=%x err=%v", index, value, err)
				}
			}
			if _, err := chunkReader.ReadChunk(); !errors.Is(err, io.EOF) {
				t.Fatalf("clean EOF through ChunkReader after 65536 records: %v", err)
			}

			var extra bytes.Buffer
			round26WriteChunks(t, factory.newW(&extra, factory.key, factory.iv), 1)
			wrapped := append(encoded, extra.Bytes()...)
			chunkReader = bufio.NewChunkReader(factory.newR(oneRecord(wrapped), factory.key, factory.iv), 15000)
			for index := 0; index < 1<<16; index++ {
				chunk, err := chunkReader.ReadChunk()
				if err != nil {
					t.Fatalf("wrapped chunk %d: %v", index, err)
				}
				if _, err = chunk.ReadByte(); err != nil {
					t.Fatalf("wrapped chunk %d byte: %v", index, err)
				}
			}
			if _, err := chunkReader.ReadChunk(); !errors.Is(err, ErrAEADNonceExhausted) {
				t.Fatalf("wrapped record through ChunkReader after 65536: %v", err)
			}
		})
	}
}

// round26OneRecordReader implements network.ExtendedReader and returns exactly one
// AEAD record per ReadBuffer call, which is what the production StreamChunkReader
// presents to the AEADReader behind bufio.ChunkReader.
type round26OneRecordReader struct {
	reader     io.Reader
	recordSize int
}

func (r *round26OneRecordReader) Read(p []byte) (int, error) {
	if len(p) > r.recordSize {
		p = p[:r.recordSize]
	}
	return r.reader.Read(p)
}

func (r *round26OneRecordReader) ReadBuffer(buffer *buf.Buffer) error {
	if buffer.FreeLen() < r.recordSize {
		return io.ErrShortBuffer
	}
	n, err := io.ReadFull(r.reader, buffer.FreeBytes()[:r.recordSize])
	buffer.Truncate(n)
	return err
}

func TestRound26AEADChunkLengthIndependentBoundary(t *testing.T) {
	for _, factory := range round26AEADFactories() {
		t.Run(factory.name, func(t *testing.T) {
			var wire bytes.Buffer
			var writer io.Writer
			if factory.name == "aes-128-gcm" {
				writer = NewAes128GcmChunkWriter(&wire, factory.key, factory.iv, nil)
			} else {
				writer = NewChacha20Poly1305ChunkWriter(&wire, factory.key, factory.iv, nil)
			}
			round26WriteChunks(t, writer, 1<<16)
			allowedWireLength := wire.Len()
			written, err := writer.Write([]byte{0x42})
			if written != 0 || !errors.Is(err, ErrAEADNonceExhausted) || wire.Len() != allowedWireLength {
				t.Fatalf("chunk-length writer chunk 65537: written=%d err=%v len=%d want %d", written, err, wire.Len(), allowedWireLength)
			}

			var reader io.Reader
			if factory.name == "aes-128-gcm" {
				reader = NewAes128GcmChunkReader(bytes.NewReader(wire.Bytes()), factory.key, factory.iv, nil)
			} else {
				reader = NewChacha20Poly1305ChunkReader(bytes.NewReader(wire.Bytes()), factory.key, factory.iv, nil)
			}
			payload := make([]byte, 4+CipherOverhead)
			for index := 0; index < 1<<16; index++ {
				n, err := reader.Read(payload)
				if err != nil || n != 1 || payload[0] != 0x41 {
					t.Fatalf("chunk-length read %d: n=%d err=%v", index, n, err)
				}
			}
			if n, err := reader.Read(payload); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("chunk-length clean EOF after 65536: n=%d err=%v", n, err)
			}

			var extra bytes.Buffer
			if factory.name == "aes-128-gcm" {
				round26WriteChunks(t, NewAes128GcmChunkWriter(&extra, factory.key, factory.iv, nil), 1)
				reader = NewAes128GcmChunkReader(bytes.NewReader(append(append([]byte(nil), wire.Bytes()...), extra.Bytes()...)), factory.key, factory.iv, nil)
			} else {
				round26WriteChunks(t, NewChacha20Poly1305ChunkWriter(&extra, factory.key, factory.iv, nil), 1)
				reader = NewChacha20Poly1305ChunkReader(bytes.NewReader(append(append([]byte(nil), wire.Bytes()...), extra.Bytes()...)), factory.key, factory.iv, nil)
			}
			for index := 0; index < 1<<16; index++ {
				if _, err := reader.Read(payload); err != nil {
					t.Fatalf("chunk-length wrapped read %d: %v", index, err)
				}
			}
			if n, err := reader.Read(payload); n != 0 || !errors.Is(err, ErrAEADNonceExhausted) {
				t.Fatalf("chunk-length wrapped record after 65536: n=%d err=%v", n, err)
			}
		})
	}
}
