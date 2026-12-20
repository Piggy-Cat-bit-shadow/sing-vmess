package vmess

import (
	"bytes"
	"testing"
)

// The VMess AEAD chunk nonce is counter_be16 || iv[2:12]. The wire counter is
// only 16 bits. A stream must stop at 65536 chunks instead of wrapping to zero
// and reusing the same AEAD key and nonce for a later record.
func TestRound26VMessAEADChunkNonceWrap(t *testing.T) {
	var wire bytes.Buffer
	writer := NewAes128GcmWriter(&wire, make([]byte, 16), make([]byte, 16))
	chunk := []byte{0x41}
	for index := 0; index < 1<<16; index++ {
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	encoded := wire.Len()
	if _, err := writer.Write(chunk); err == nil {
		t.Fatal("chunk 65537 wrapped the 16-bit nonce and reused nonce 0")
	}
	if wire.Len() != encoded {
		t.Fatal("writer emitted bytes after the nonce space was exhausted")
	}
	first := wire.Bytes()[:17]
	last := wire.Bytes()[encoded-17:]
	if bytes.Equal(first, last) {
		t.Fatal("last permitted chunk reused the first chunk's nonce")
	}
}

func TestRound26VMessAEADChunkReaderRejectsWrappedNonce(t *testing.T) {
	var wire bytes.Buffer
	writer := NewAes128GcmWriter(&wire, make([]byte, 16), make([]byte, 16))
	chunk := []byte{0x41}
	for index := 0; index < 1<<16; index++ {
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	reader := NewAes128GcmReader(bytes.NewReader(wire.Bytes()), make([]byte, 16), make([]byte, 16))
	buffer := make([]byte, 17)
	for index := 0; index < 1<<16; index++ {
		if _, err := reader.Read(buffer); err != nil {
			t.Fatalf("read %d: %v", index, err)
		}
	}
	if _, err := reader.Read(buffer); err == nil {
		t.Fatal("reader accepted a replayed nonce 0 after chunk 65536")
	}
}
