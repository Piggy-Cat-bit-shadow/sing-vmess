package vmess

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// Fixed VMess request header bytes before the variable-length destination:
// version, request nonce, request key, response header, option, padding/security,
// reserved, command.
const s69VMessHeaderFixedLen = 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1

// TestS69EncodeHeaderZeroFillsPadding drives the VMess request header encoder
// over a caller-owned buffer pre-filled with 0xA5. The old Extend(paddingLen)
// call exposed those 0xA5 bytes as wire padding; WriteZeroN must clear the
// declared padding while leaving the destination, declared padding length and
// trailing FNV-1a hash intact.
func TestS69EncodeHeaderZeroFillsPadding(t *testing.T) {
	destinations := []struct {
		name        string
		destination M.Socksaddr
	}{
		{
			name:        "ipv4",
			destination: M.Socksaddr{Addr: netip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: 443},
		},
		{
			name:        "fqdn",
			destination: M.ParseSocksaddr("example.com:443"),
		},
	}
	for _, destination := range destinations {
		addressLen := AddressSerializer.AddrPortLen(destination.destination)
		for paddingLen := 0; paddingLen < 16; paddingLen++ {
			t.Run(fmt.Sprintf("%s/padding%02d", destination.name, paddingLen), func(t *testing.T) {
				prefixLen := s69VMessHeaderFixedLen + addressLen
				totalLen := prefixLen + paddingLen + 4
				data := bytes.Repeat([]byte{0xa5}, totalLen)
				if paddingLen > 0 && data[prefixLen] != 0xa5 {
					t.Fatalf("test setup: padding sentinel = 0x%02x, want 0xa5", data[prefixLen])
				}

				headerBuffer := buf.With(data)
				client := &rawClientConn{
					Client:      &Client{},
					command:     CommandTCP,
					security:    SecurityTypeAes128Gcm,
					destination: destination.destination,
				}
				if err := client.encodeHeader(headerBuffer, paddingLen); err != nil {
					t.Fatalf("encodeHeader: %v", err)
				}
				if headerBuffer.Len() != totalLen {
					t.Fatalf("header length = %d, want %d", headerBuffer.Len(), totalLen)
				}
				if got := data[35] >> 4; got != byte(paddingLen) {
					t.Fatalf("declared padding nibble = %d, want %d", got, paddingLen)
				}
				for index, b := range data[prefixLen : prefixLen+paddingLen] {
					if b != 0 {
						t.Fatalf("padding byte %d = 0x%02x, want 0x00", index, b)
					}
				}
				hash := fnv.New32a()
				if _, err := hash.Write(data[:totalLen-4]); err != nil {
					t.Fatalf("fnv write: %v", err)
				}
				if got := binary.BigEndian.Uint32(data[totalLen-4:]); got != hash.Sum32() {
					t.Fatalf("trailing header hash = 0x%08x, want 0x%08x", got, hash.Sum32())
				}
			})
		}
	}
}
