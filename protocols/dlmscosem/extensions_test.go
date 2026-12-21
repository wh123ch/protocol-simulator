package dlmscosem

import (
	"bytes"
	"testing"
)

func TestDLMSAdvancedFeatures(t *testing.T) {
	// 1. HDLC-over-TCP framing + CRC-16/X-25
	frame := EncodeHDLC(0x03, 0x21, 0x10, []byte{0xE6, 0xE6, 0x00, 0xC0})
	dst, src, ctrl, payload, err := DecodeHDLC(frame)
	if err != nil || dst != 0x03 || src != 0x21 || ctrl != 0x10 || !bytes.Equal(payload, []byte{0xE6, 0xE6, 0x00, 0xC0}) {
		t.Fatalf("HDLC round-trip failed: err=%v payload=% X", err, payload)
	}
	bad := append([]byte(nil), frame...)
	bad[len(bad)-3] ^= 0xAA
	if _, _, _, _, err := DecodeHDLC(bad); err == nil {
		t.Fatal("expected HDLC FCS error")
	}

	// 2. Block Transfer
	big := bytes.Repeat([]byte("LOADPROFILE;"), 30)
	blocks := BuildGetResponseBlocks(5, big, 128)
	if len(blocks) != 3 || blocks[2][3] != 1 {
		t.Fatalf("expected 3 blocks with last=1, got %d", len(blocks))
	}
	if nxt := BuildGetRequestNext(5, 1); nxt[0] != TagGetRequest || nxt[1] != 0x02 {
		t.Fatalf("invalid GET-Next: % X", nxt)
	}

	// 3. GET-With-List (0xC0 0x03)
	srv := NewServer(nil)
	req, err := BuildGetRequestWithList(9, []AttrDescriptor{
		{ClassID: 3, OBIS: "1.0.1.8.0.255", Attr: 2},
		{ClassID: 7, OBIS: "1.0.99.1.0.255", Attr: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := srv.handleGet(req)
	if res[0] != TagGetResponse || res[1] != 0x03 || res[3] != 2 {
		t.Fatalf("GET-With-List failed: % X", res)
	}

	// 4. HLS-GMAC / AES-128-GCM ciphered APDU
	key := []byte("0123456789ABCDEF")
	sysTitle := []byte("PROTOSIM")
	plain := []byte{TagGetRequest, 0x01, 0x01, 0x00, 0x03}
	ciphered, err := CipherAPDU(TagGloGetRequest, key, sysTitle, 100, plain)
	if err != nil {
		t.Fatal(err)
	}
	tag, gotPlain, err := DecipherAPDU(key, sysTitle, ciphered)
	if err != nil || tag != TagGloGetRequest || !bytes.Equal(gotPlain, plain) {
		t.Fatalf("AES-GCM round-trip failed: tag=0x%02X err=%v", tag, err)
	}
}
