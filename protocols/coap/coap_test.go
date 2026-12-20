package coap

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

func TestCoAPFullRFCsUDPAndTCP(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.EnableTCP = "127.0.0.1", 0, true
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)

	cli := NewClient(testHost{})
	if err := cli.Start(ClientConfig{Host: h, Port: port, Transport: "udp", RequestTimeoutMs: 1000, MaxRetransmit: 2}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// RFC 6690 /.well-known/core query filter
	wk, err := cli.Request("GET", "/.well-known/core?rt=sensor.temp", "", false, 0)
	if err != nil || !strings.Contains(fmt.Sprint(wk["payload"]), "/sensors/temp") || strings.Contains(fmt.Sprint(wk["payload"]), "/hello") {
		t.Fatalf(".well-known/core filter failed: %+v err=%v", wk, err)
	}

	// RFC 7252 ETag -> 2.03 Valid & If-Match -> 4.12 Precondition Failed & If-None-Match -> 4.12
	g1, err := cli.RequestEx(RequestOptions{Method: "GET", Path: "/hello", Accept: -1})
	if err != nil || g1["etagHex"] == "" {
		t.Fatalf("GET /hello missing ETag: %+v err=%v", g1, err)
	}
	v203, err := cli.RequestEx(RequestOptions{Method: "GET", Path: "/hello", ETagHex: fmt.Sprint(g1["etagHex"]), Accept: -1})
	if err != nil || v203["code"] != "2.03" {
		t.Fatalf("expected 2.03 Valid, got %+v err=%v", v203, err)
	}
	p412, err := cli.RequestEx(RequestOptions{Method: "PUT", Path: "/hello", Payload: "nope", IfMatchHex: "DEADBEEF", Accept: -1})
	if err != nil || p412["code"] != "4.12" {
		t.Fatalf("expected 4.12 on bad If-Match, got %+v err=%v", p412, err)
	}
	inm412, err := cli.RequestEx(RequestOptions{Method: "PUT", Path: "/hello", Payload: "nope", IfNoneMatch: true, Accept: -1})
	if err != nil || inm412["code"] != "4.12" {
		t.Fatalf("expected 4.12 on If-None-Match existing, got %+v err=%v", inm412, err)
	}

	// RFC 7252 §5.4.1 unknown critical option -> 4.02 Bad Option
	badMsg := Message{Type: TypeCON, Code: CodeGET, Options: []Option{{Number: 255, Value: []byte{1}}}}
	badMsg.SetPath("/hello")
	badResp, err := cli.sendOnce(badMsg)
	if err != nil || badResp.Code != CodeBadOption {
		t.Fatalf("expected 4.02 Bad Option for critical opt 255, got %v err=%v", CodeString(badResp.Code), err)
	}

	// RFC 7252 §5.2.2 Separate Response (empty ACK -> async CON with same Token)
	sep, err := cli.RequestEx(RequestOptions{Method: "GET", Path: "/separate", Accept: -1})
	if err != nil || sep["code"] != "2.05" || !strings.Contains(fmt.Sprint(sep["payload"]), "Separate") {
		t.Fatalf("Separate response failed: %+v err=%v", sep, err)
	}

	// RFC 8132 FETCH / PATCH / iPATCH
	fRes, err := cli.RequestEx(RequestOptions{Method: "FETCH", Path: "/sensors/temp", Payload: "temp", Accept: -1})
	if err != nil || !strings.Contains(fmt.Sprint(fRes["payload"]), `"temp"`) || strings.Contains(fmt.Sprint(fRes["payload"]), `"unit"`) {
		t.Fatalf("FETCH projection failed: %+v err=%v", fRes, err)
	}
	pRes, err := cli.RequestEx(RequestOptions{Method: "PATCH", Path: "/sensors/temp", Payload: `{"temp":31.5}`, Accept: -1})
	if err != nil || pRes["code"] != "2.04" {
		t.Fatalf("PATCH failed: %+v err=%v", pRes, err)
	}
	badPatch, err := cli.RequestEx(RequestOptions{Method: "iPATCH", Path: "/sensors/temp", Payload: `{invalid`, Accept: -1})
	if err != nil || badPatch["code"] != "4.00" {
		t.Fatalf("expected 4.00 for bad JSON iPATCH, got %+v err=%v", badPatch, err)
	}

	// Read-only 4.05 & Ping RST
	ro, err := cli.RequestEx(RequestOptions{Method: "DELETE", Path: "/readonly", Accept: -1})
	if err != nil || ro["code"] != "4.05" {
		t.Fatalf("expected 4.05 on readonly DELETE, got %+v err=%v", ro, err)
	}
	ping, err := cli.Request("PING", "", "", false, 0)
	if err != nil || ping["type"] != "RST" {
		t.Fatalf("PING failed: %+v err=%v", ping, err)
	}

	// Block1 & Block2 & Size1 -> 4.13
	big := strings.Repeat("ABCDEFGH01234567", 12)
	if _, err := cli.Request("PUT", "/bigupload", big, false, 64); err != nil {
		t.Fatalf("Block1 PUT failed: %v", err)
	}
	got, err := cli.Request("GET", "/bigupload", "", false, 64)
	if err != nil || fmt.Sprint(got["payload"]) != big {
		t.Fatalf("Block2 GET mismatch: %+v err=%v", got, err)
	}
	if _, err := cli.Request("DELETE", "/bigupload", "", false, 0); err != nil {
		t.Fatal(err)
	}

	// Observe + Cancel (Observe=1)
	if _, err := cli.Request("GET", "/sensors/temp", "", true, 0); err != nil {
		t.Fatal(err)
	}
	srv.UpdateResourceAndNotify("/sensors/temp", `{"temp":32.1}`)
	time.Sleep(80 * time.Millisecond)
	if n := cli.ListNotifs(); len(n) == 0 || !strings.Contains(fmt.Sprint(n[0]["payload"]), "32.1") {
		t.Fatalf("expected Observe notif, got %+v", n)
	}
	if _, err := cli.RequestEx(RequestOptions{Method: "GET", Path: "/sensors/temp", CancelObs: true, Accept: -1}); err != nil {
		t.Fatal(err)
	}

	// RFC 7252 §4.5 Deduplication: resend exact same MsgID -> dedup hit!
	dupRaw := Message{Type: TypeCON, Code: CodeGET, MsgID: 0x4444, Token: []byte{1, 2}}
	dupRaw.SetPath("/hello")
	enc, _ := EncodeMessage(dupRaw)
	uc, _ := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(h), Port: port})
	defer func() { _ = uc.Close() }()
	_, _ = uc.Write(enc)
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = uc.Read(buf)
	_, _ = uc.Write(enc)
	_, _ = uc.Read(buf)
	if srv.Stats().DedupHits == 0 {
		t.Fatalf("expected deduplication cache hit")
	}

	// RFC 8323 CoAP over TCP
	cliTCP := NewClient(testHost{})
	if err := cliTCP.Start(ClientConfig{Host: h, Port: port, Transport: "tcp", RequestTimeoutMs: 2000}); err != nil {
		t.Fatalf("CoAP TCP start failed: %v", err)
	}
	defer func() { _ = cliTCP.Stop() }()
	tcpRes, err := cliTCP.Request("GET", "/hello", "", false, 0)
	if err != nil || tcpRes["code"] != "2.05" {
		t.Fatalf("CoAP TCP GET failed: %+v err=%v", tcpRes, err)
	}
}
