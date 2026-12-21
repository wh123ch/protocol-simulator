package bacnetip

import (
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestBACnetAdvancedFeatures(t *testing.T) {
	// 1. APDU Segmentation & Reassembly
	big := make([]byte, 1050)
	for i := range big {
		big[i] = byte(i % 251)
	}
	segs := SplitComplexACKSegments(7, SvcReadPropertyMultiple, big, 300)
	if len(segs) != 4 {
		t.Fatalf("expected 4 segments, got %d", len(segs))
	}
	inv, svc, got, err := ReassembleComplexACKSegments(segs)
	if err != nil || inv != 7 || svc != SvcReadPropertyMultiple || len(got) != len(big) {
		t.Fatalf("reassemble failed: inv=%d svc=%d len=%d err=%v", inv, svc, len(got), err)
	}
	if ack := EncodeSegmentACK(7, 3, 16, false, false); ack[0]&0xF0 != PDUSegmentACK {
		t.Fatalf("invalid segment ACK: % X", ack)
	}

	// 2. Record File Access
	eof, recs := HandleAtomicReadFileRecord("line0\nline1\nline2", 1, 2)
	if !eof || len(recs) != 2 || recs[0] != "line1" || recs[1] != "line2" {
		t.Fatalf("record read failed: eof=%v recs=%+v", eof, recs)
	}

	// 3. BACnet/SC (WSS Hub + Connect + Heartbeat + Encapsulated Who-Is -> I-Am)
	srv := NewServer(nil)
	tlsCfg, err := GenerateSelfSignedTLS("bacnet-sc-hub")
	if err != nil {
		t.Fatalf("tls: %v", err)
	}
	ts := httptest.NewUnstartedServer(NewSCHubHandler(srv))
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https")
	d := websocket.Dialer{Subprotocols: []string{"hub.bsc.bacnet.org"}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	conn, _, err := d.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("bacnet/sc dial: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.BinaryMessage, EncodeSCMessage(SCMessage{Function: SCFuncConnectRequest, MsgID: 1, OrigVAddr: []byte{1, 2, 3, 4, 5, 6}})); err != nil {
		t.Fatal(err)
	}
	_, rsp, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m, derr := DecodeSCMessage(rsp); derr != nil || m.Function != SCFuncConnectAccept {
		t.Fatalf("expected ConnectAccept, got %+v err=%v", m, derr)
	}
	whoIs := EncodeNPDU(false, EncodeUnconfirmedRequest(USvcWhoIs, nil))
	_ = conn.WriteMessage(websocket.BinaryMessage, EncodeSCMessage(SCMessage{Function: SCFuncEncapsulatedNPDU, MsgID: 2, Payload: whoIs}))
	_, rsp2, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m, derr := DecodeSCMessage(rsp2); derr != nil || m.Function != SCFuncEncapsulatedNPDU {
		t.Fatalf("expected Encapsulated I-Am, got %+v err=%v", m, derr)
	}
}
