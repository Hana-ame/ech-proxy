package cloudflare_ech

import (
	"bytes"
	"testing"
)

func buildTestClientHelloRecord(host string) []byte {
	name := []byte(host)
	// server_name extension (0x0000)
	nameEntryLen := 1 + 2 + len(name)
	sniExt := make([]byte, 4+2+nameEntryLen)
	sniExt[0], sniExt[1] = 0x00, 0x00
	extLen := 2 + nameEntryLen
	sniExt[2], sniExt[3] = byte(extLen>>8), byte(extLen)
	sniExt[4], sniExt[5] = byte(nameEntryLen>>8), byte(nameEntryLen)
	sniExt[6] = 0x00 // host_name
	sniExt[7], sniExt[8] = byte(len(name)>>8), byte(len(name))
	copy(sniExt[9:], name)

	// ClientHello handshake payload
	var ch []byte
	ch = append(ch, 0x01, 0x00, 0x00, 0x00) // type + placeholder length
	ch = append(ch, 0x03, 0x03)             // legacy version TLS 1.2
	ch = append(ch, make([]byte, 32)...)    // random
	ch = append(ch, 0x00)                   // session id len
	ch = append(ch, 0x00, 0x02, 0x13, 0x01) // cipher suites len=2, TLS_AES_128_GCM_SHA256
	ch = append(ch, 0x01, 0x00)             // compression methods len=1, null
	ch = append(ch, byte(len(sniExt)>>8), byte(len(sniExt)))
	ch = append(ch, sniExt...)

	bodyLen := len(ch) - 4
	ch[1], ch[2], ch[3] = byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen)

	rec := make([]byte, 5+len(ch))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	rec[3], rec[4] = byte(len(ch)>>8), byte(len(ch))
	copy(rec[5:], ch)
	return rec
}

func TestSplitClientHelloAtSNICoalescedTrailingRecord(t *testing.T) {
	chRec := buildTestClientHelloRecord("inv.nadeko.net")
	// Trailing fake TLS ChangeCipherSpec record coalesced behind ClientHello
	trailing := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	combined := append(append([]byte(nil), chRec...), trailing...)

	parts := splitClientHelloAtSNI(combined)
	if len(parts) != 2 {
		t.Fatalf("got %d parts, want 2", len(parts))
	}
	if parts[0][0] != 0x16 || parts[1][0] != 0x16 {
		t.Fatalf("expected handshake record headers, got 0x%02x and 0x%02x", parts[0][0], parts[1][0])
	}
	len0 := int(parts[0][3])<<8 | int(parts[0][4])
	len1 := int(parts[1][3])<<8 | int(parts[1][4])
	if 5+len0 != len(parts[0]) {
		t.Fatalf("first fragment length mismatch: header=%d total=%d", len0, len(parts[0]))
	}
	gotTrailing := parts[1][5+len1:]
	if !bytes.Equal(gotTrailing, trailing) {
		t.Fatalf("trailing record mismatch: got %x, want %x", gotTrailing, trailing)
	}
	reassembled := append(append([]byte(nil), parts[0][5:]...), parts[1][5:5+len1]...)
	if !bytes.Equal(reassembled, chRec[5:]) {
		t.Fatalf("reassembled ClientHello payload mismatch")
	}
}

func TestSplitClientHelloAtSNITruncatedAndShort(t *testing.T) {
	chRec := buildTestClientHelloRecord("inv.nadeko.net")
	truncated := chRec[:len(chRec)-3]
	if parts := splitClientHelloAtSNI(truncated); len(parts) != 1 || !bytes.Equal(parts[0], truncated) {
		t.Fatalf("truncated record should be returned unsplit")
	}

	shortRec := []byte{0x16, 0x03, 0x01, 0x00, 0x10}
	shortRec = append(shortRec, make([]byte, 16)...)
	if parts := splitClientHelloAtSNI(shortRec); len(parts) != 1 || !bytes.Equal(parts[0], shortRec) {
		t.Fatalf("short record (recLen <= 16) should be returned unsplit")
	}
}
