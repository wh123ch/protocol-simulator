package ethercat

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (*testHost) Emit(string, any)     {}
func (h *testHost) Log(l core.FrameLog) { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (*testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string  { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var tx, rx int
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q has empty Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.RawHex)
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestFrameMultiDatagramCodec(t *testing.T) {
	f := Frame{
		Type: ECATFrameTypeCmd,
		Datagrams: []Datagram{
			{Cmd: CmdAPRD, Idx: 1, ADP: 0x0000, ADO: RegType, Data: []byte{0x11, 0x01}},
			{Cmd: CmdBRD, Idx: 2, ADP: 0x0000, ADO: RegALStat, Data: []byte{0x01, 0x00}, WKC: 2},
		},
	}
	raw, err := EncodeFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	// 2B frame hdr + (10+2+2) + (10+2+2) = 30B
	if len(raw) != 30 {
		t.Fatalf("expected 30 bytes, got %d", len(raw))
	}
	dec, err := DecodeFrame(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(dec.Datagrams) != 2 || !dec.Datagrams[0].MoreFollows || dec.Datagrams[1].MoreFollows {
		t.Fatalf("unexpected decoded datagrams: %+v", dec.Datagrams)
	}
	if dec.Datagrams[1].WKC != 2 || dec.Datagrams[0].Cmd != CmdAPRD {
		t.Fatalf("decoded field mismatch: %+v", dec.Datagrams)
	}
}

func TestEthercatUDPE2EAllServices(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host, sc.Transport, sc.Port = "127.0.0.1", "udp", 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	la := strings.TrimPrefix(srv.ListenAddr(), "udp://")
	h, ps, _ := net.SplitHostPort(la)
	port, _ := strconv.Atoi(ps)

	cli := NewClient(ch)
	if err := cli.Start(ClientConfig{Host: h, Transport: "udp", Port: port, RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Verify illegal state jump INIT -> OP returns 0x0011 (AL_ERR_INVALID_STATE_CHG)
	if err := cli.setState(0x1001, StateOp); err != nil {
		t.Fatal(err)
	}
	// Slave hasn't received station address 0x1001 yet, so use APWR ADP=0
	bad := make([]byte, 2)
	binary.LittleEndian.PutUint16(bad, uint16(StateOp))
	if _, err := cli.Exchange(Datagram{Cmd: CmdAPWR, ADP: 0, ADO: RegALCtl, Data: bad}); err != nil {
		t.Fatal(err)
	}
	stResp, err := cli.Exchange(Datagram{Cmd: CmdAPRD, ADP: 0, ADO: RegALStat, Data: make([]byte, 6)})
	if err != nil {
		t.Fatal(err)
	}
	if stResp.Datagrams[0].WKC != 1 || stResp.Datagrams[0].Data[0] != (StateInit|StateError) {
		t.Fatalf("expected INIT+ERR after illegal jump, got WKC=%d status=0x%02X", stResp.Datagrams[0].WKC, stResp.Datagrams[0].Data[0])
	}
	if code := binary.LittleEndian.Uint16(stResp.Datagrams[0].Data[4:6]); code != ALErrInvalidStateChg {
		t.Fatalf("expected AL status code 0x0011, got 0x%04X", code)
	}

	// 2. ConfigInit brings both cascaded slaves INIT -> PRE_OP -> SAFE_OP -> OP
	initRes, err := cli.ConfigInit(StateOp)
	if err != nil {
		t.Fatalf("ConfigInit failed: %v", err)
	}
	if initRes["slaveCount"] != 2 {
		t.Fatalf("expected 2 slaves, got %+v", initRes)
	}
	for _, sl := range initRes["slaves"].([]map[string]any) {
		if sl["state"] != "OP" {
			t.Fatalf("expected slave OP, got %+v", sl)
		}
	}

	// 3. Test remaining commands: APRW, FPRW, BRW, LRD, LWR, LRW, ARMW, FRMW, NOP
	cmds := []struct {
		d   Datagram
		wkc uint16
	}{
		{Datagram{Cmd: CmdNOP, Data: make([]byte, 2)}, 0},
		{Datagram{Cmd: CmdAPRW, ADP: 0, ADO: RegAlias, Data: []byte{0x05, 0x00}}, 3},
		{Datagram{Cmd: CmdFPRW, ADP: 0x1001, ADO: RegAlias, Data: []byte{0x00, 0x00}}, 3},
		{Datagram{Cmd: CmdBRW, ADO: RegDLAlias, Data: []byte{0x00}}, 6}, // 2 slaves * 3
		{Datagram{Cmd: CmdBWR, ADO: RegDCTime0, Data: make([]byte, 4)}, 2},
		{Datagram{Cmd: CmdARMW, ADP: 0, ADO: RegDCSysTime, Data: make([]byte, 8)}, 2},
		{Datagram{Cmd: CmdFRMW, ADP: 0x1001, ADO: RegDCSysTime, Data: make([]byte, 8)}, 2},
		{Datagram{Cmd: CmdLRD, ADP: 0x0000, ADO: 0x0000, Data: make([]byte, 4)}, 1}, // slave 0 FMMU0
		{Datagram{Cmd: CmdLWR, ADP: 0x0100, ADO: 0x0000, Data: []byte{0xDE, 0xAD, 0xBE, 0xEF}}, 1}, // slave 0 FMMU1
	}
	for _, tc := range cmds {
		resp, err := cli.Exchange(tc.d)
		if err != nil {
			t.Fatalf("cmd %s failed: %v", cmdName(tc.d.Cmd), err)
		}
		if resp.Datagrams[0].WKC != tc.wkc {
			t.Fatalf("cmd %s expected WKC=%d, got %d", cmdName(tc.d.Cmd), tc.wkc, resp.Datagrams[0].WKC)
		}
	}

	// Verify LRW reads slave 0 input ("01 00") via FMMU0 and writes FMMU1 when overlapping or separate
	lrwIn, err := cli.LRWExchange(0x0000, "00 00 00 00")
	if err != nil || lrwIn["wkc"].(uint16) != 1 || !strings.HasPrefix(lrwIn["dataHex"].(string), "01 00") {
		t.Fatalf("LRW read mismatch: %+v err=%v", lrwIn, err)
	}
	lrwOut, err := cli.LRWExchange(0x0100, "55 AA 00 00")
	if err != nil || lrwOut["wkc"].(uint16) != 2 {
		t.Fatalf("LRW write mismatch: %+v err=%v", lrwOut, err)
	}

	// 4. CoE SDO Expedited Read/Write + Segmented Read + Abort + SDO Info List
	vid, err := cli.SDORead(0, 0x1018, 1)
	if err != nil || vid["mode"] != "expedited" || vid["hex"] != "02 00 00 00" {
		t.Fatalf("SDO expedited read 0x1018:1 mismatch: %+v err=%v", vid, err)
	}
	devName, err := cli.SDORead(0, 0x1008, 0)
	if err != nil || devName["mode"] != "segmented" || !strings.Contains(devName["text"].(string), "EK1100") {
		t.Fatalf("SDO segmented read 0x1008:0 mismatch: %+v err=%v", devName, err)
	}
	if wr, err := cli.SDOWrite(0, 0x7000, 1, "34 12"); err != nil || wr["ok"] != true {
		t.Fatalf("SDO write 0x7000:1 failed: %+v err=%v", wr, err)
	}
	if rd, err := cli.SDORead(0, 0x7000, 1); err != nil || rd["hex"] != "34 12" {
		t.Fatalf("SDO readback 0x7000:1 mismatch: %+v err=%v", rd, err)
	}
	if ab, err := cli.SDORead(0, 0x9999, 0); err != nil || ab["error"] != true || !strings.Contains(ab["abort"].(string), "06020000") {
		t.Fatalf("SDO abort missing object mismatch: %+v err=%v", ab, err)
	}
	odList, err := cli.SDOInfoList(0)
	if err != nil || len(odList) < 6 {
		t.Fatalf("SDOInfoList mismatch: %+v err=%v", odList, err)
	}

	// 5. FoE Read (existing + missing 0x8001)
	foeOK, err := cli.FoERead(0, "README.txt")
	if err != nil || foeOK["ok"] != true || !strings.Contains(foeOK["text"].(string), "EtherCAT FoE") {
		t.Fatalf("FoERead README.txt mismatch: %+v err=%v", foeOK, err)
	}
	foeMiss, err := cli.FoERead(0, "missing.bin")
	if err != nil || foeMiss["error"] != true || !strings.Contains(foeMiss["code"].(string), "8001") {
		t.Fatalf("FoERead missing expected 0x8001, got: %+v err=%v", foeMiss, err)
	}

	// 6. SoE Read & Write
	soeR, err := cli.SoERead(0, 0x8001)
	if err != nil || soeR["idn"] != "P-0-0001" || soeR["hex"] != "E8 03" {
		t.Fatalf("SoERead 0x8001 mismatch: %+v err=%v", soeR, err)
	}
	wReq := []byte{SoEOpWriteReq, SoEElemValue, 0x01, 0x80, 0xAA, 0xBB}
	if _, body, err := cli.mbxRoundTrip(0x1001, MbxTypeSoE, wReq); err != nil || body[0] != SoEOpWriteRes {
		t.Fatalf("SoE write response mismatch: body=%X err=%v", body, err)
	}
	if soeR2, err := cli.SoERead(0, 0x8001); err != nil || soeR2["hex"] != "AA BB" {
		t.Fatalf("SoERead after write mismatch: %+v err=%v", soeR2, err)
	}

	// 7. EoE GetIP & SetIP (reversed IPv4 byte order per ethercateoe.c)
	ip1, err := cli.EoEGetIP(0)
	if err != nil || ip1["ip"] != "192.168.100.10" {
		t.Fatalf("EoEGetIP mismatch: %+v err=%v", ip1, err)
	}
	setReq := make([]byte, 4+58)
	binary.LittleEndian.PutUint16(setReq[0:2], EoESetIPReq)
	binary.LittleEndian.PutUint32(setReq[4:8], EoEParamIP|EoEParamDNSName)
	setReq[14], setReq[15], setReq[16], setReq[17] = 55, 1, 168, 192 // reversed 192.168.1.55
	copy(setReq[30:62], "ecat-updated")
	if _, body, err := cli.mbxRoundTrip(0x1001, MbxTypeEoE, setReq); err != nil || binary.LittleEndian.Uint16(body[0:2]) != EoESetIPRes {
		t.Fatalf("EoESetIP failed: body=%X err=%v", body, err)
	}
	ip2, err := cli.EoEGetIP(0)
	if err != nil || ip2["ip"] != "192.168.1.55" || ip2["dnsName"] != "ecat-updated" {
		t.Fatalf("EoEGetIP after SetIP mismatch: %+v err=%v", ip2, err)
	}

	assertAllTXRXHaveFields(t, "ethercat/server", sh.snapshot())
	assertAllTXRXHaveFields(t, "ethercat/client", ch.snapshot())
}

func TestEthercatTCPStopAndReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	sh1 := &testHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	sc := DefaultServerConfig()
	sc.Host, sc.Transport, sc.Port = "127.0.0.1", "tcp", port
	if err := srv1.Start(sc); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := ClientConfig{Host: "127.0.0.1", Transport: "tcp", Port: port, RequestTimeoutMs: 2000, AutoReconnect: true, ReconnectIntervalMs: 500}
	if err := cli.Start(cc); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if res, err := cli.ConfigInit(StatePreOp); err != nil || res["slaveCount"] != 2 {
		_ = srv1.Stop()
		t.Fatalf("TCP ConfigInit failed: %+v err=%v", res, err)
	}

	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("EtherCAT TCP Server Stop() hung >2s with active client")
	}

	time.Sleep(350 * time.Millisecond)
	if cli.Status().State == core.ConnStateConnected {
		t.Fatalf("expected client to detect TCP disconnect, still connected")
	}

	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == core.ConnStateConnected {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cli.Status().State != core.ConnStateConnected {
		t.Fatalf("client failed to auto-reconnect: %+v", cli.Status())
	}
}
