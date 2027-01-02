package smb

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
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
			t.Fatalf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestMD4RFC1320Vectors(t *testing.T) {
	vectors := []struct {
		in   string
		want string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536"},
	}
	for _, tc := range vectors {
		sum := md4Sum([]byte(tc.in))
		got := hex.EncodeToString(sum[:])
		if got != tc.want {
			t.Fatalf("md4(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestNTLMv2RoundTripAndRedaction(t *testing.T) {
	nc := &ntlmClient{User: "alice", Password: "SecretPassword123!", Domain: "WORKGROUP", Workstation: "CLI1"}
	ns := &ntlmServer{targetName: "WORKGROUP", computer: "PROTOSIM-SMB"}

	t1 := nc.buildNegotiate()
	t2, err := ns.buildChallenge(t1)
	if err != nil {
		t.Fatalf("buildChallenge: %v", err)
	}
	t3, err := nc.buildAuthenticate(t2)
	if err != nil {
		t.Fatalf("buildAuthenticate: %v", err)
	}

	// Verify valid password succeeds.
	res, err := ns.authenticate(t3, func(u string) (string, bool) {
		if strings.EqualFold(u, "alice") {
			return "SecretPassword123!", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("expected valid NTLMv2 auth, got: %v", err)
	}
	if res.Username != "alice" || res.Domain != "WORKGROUP" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Verify wrong password fails.
	ns2 := &ntlmServer{targetName: "WORKGROUP", computer: "PROTOSIM-SMB"}
	t2b, _ := ns2.buildChallenge(t1)
	t3b, _ := nc.buildAuthenticate(t2b)
	if _, err := ns2.authenticate(t3b, func(u string) (string, bool) { return "WrongPass", true }); err == nil {
		t.Fatal("expected NTLMv2 auth failure on wrong password")
	}

	// Verify redaction zeroes NT response & MIC in framed SESSION_SETUP packet.
	wrapped := spnegoWrapResp(spnegoAcceptIncomplete, false, t3)
	pkt := FrameNetBIOS(BuildPacket(Header{CreditCharge: 1, Command: CmdSessionSetup, SessionID: 1}, EncodeSessionSetupReq(wrapped, 0)))
	redacted, did := RedactSMB2ForLog(pkt)
	if !did {
		t.Fatal("expected RedactSMB2ForLog to redact NTLMSSP Type 3 credentials")
	}
	// Original NTProofStr (16B at token ntRespOff) must NOT appear in redacted frame.
	ntOff := binary.LittleEndian.Uint32(t3[24:28])
	proof := t3[ntOff : ntOff+16]
	if bytes.Contains(redacted, proof) {
		t.Fatal("redacted frame still contains NTLMv2 NTProofStr!")
	}
	sum, _, fields, _, _ := DescribeSMB2Packet(pkt)
	if !strings.Contains(sum, "脱敏") && !strings.Contains(sum, "REDACTED") {
		t.Fatalf("expected redacted summary tag, got %q", sum)
	}
	if len(fields) == 0 {
		t.Fatal("expected non-empty fields")
	}
}

func TestHeaderAndNetBIOSFragmentationAndCoalescing(t *testing.T) {
	// Build two compounded SMB2 packets (Echo + Echo).
	p1 := BuildPacket(Header{CreditCharge: 1, Command: CmdEcho, Credits: 1, MessageID: 10}, EncodeLogoffOrEchoBody())
	p2 := BuildPacket(Header{CreditCharge: 1, Command: CmdEcho, Credits: 1, MessageID: 11, Flags: FlagRelatedOps}, EncodeLogoffOrEchoBody())
	comp := JoinCompound([][]byte{p1, p2})
	if len(comp) < 2*SMB2HeaderSize {
		t.Fatalf("unexpected compound len: %d", len(comp))
	}
	if binary.LittleEndian.Uint32(comp[20:24])%8 != 0 {
		t.Fatalf("NextCommand not 8-byte aligned: %d", binary.LittleEndian.Uint32(comp[20:24]))
	}
	parts, err := SplitCompound(comp)
	if err != nil || len(parts) != 2 {
		t.Fatalf("SplitCompound failed: len=%d err=%v", len(parts), err)
	}

	// Test TCP coalescing (2 NetBIOS frames concatenated) and byte-by-byte fragmentation.
	f1 := FrameNetBIOS(comp)
	f2 := FrameNetBIOS(p1)
	stream := append(append([]byte(nil), f1...), f2...)

	pr, pw := io.Pipe()
	go func() {
		for _, b := range stream {
			_, _ = pw.Write([]byte{b}) // 1 byte at a time!
		}
		_ = pw.Close()
	}()
	got1, _, err := ReadNetBIOS(pr)
	if err != nil || !bytes.Equal(got1, comp) {
		t.Fatalf("ReadNetBIOS frame 1 mismatch: err=%v len=%d/%d", err, len(got1), len(comp))
	}
	got2, _, err := ReadNetBIOS(pr)
	if err != nil || !bytes.Equal(got2, p1) {
		t.Fatalf("ReadNetBIOS frame 2 mismatch: err=%v len=%d/%d", err, len(got2), len(p1))
	}
}

func TestE2EGuestAndNTLMv2AndFileOps(t *testing.T) {
	port := freeTCPPort(t)
	shareDir := filepath.Join(t.TempDir(), "share")
	if err := EnsureDemoFiles(shareDir); err != nil {
		t.Fatal(err)
	}

	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.RootDir = shareDir
	scfg.Shares = []ShareConfig{{Name: "share", Path: shareDir}}
	scfg.Users = []UserConfig{{Username: "tester", Password: "Pw#456", Domain: "CORP", Enabled: true}}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	// 1. Guest session negotiating SMB 3.1.1
	ch1 := &captureHost{dir: t.TempDir()}
	cli1 := NewClient(ch1)
	ccfg1 := DefaultClientConfig()
	ccfg1.Host = "127.0.0.1"
	ccfg1.Port = port
	ccfg1.Dialect = "3.1.1"
	ccfg1.AuthMode = "guest"
	ccfg1.Share = "share"
	if err := cli1.Start(ccfg1); err != nil {
		t.Fatalf("guest client start (3.1.1): %v", err)
	}
	if st := cli1.Status(); st["dialect"] != "SMB 3.1.1" {
		t.Fatalf("expected SMB 3.1.1, got %v", st["dialect"])
	}
	if err := cli1.Echo(); err != nil {
		t.Fatalf("echo failed: %v", err)
	}

	// Directory list with wildcard "*"
	entries, err := cli1.ListDir("", "*", FileIdBothDirectoryInformation)
	if err != nil {
		t.Fatalf("ListDir failed: %v", err)
	}
	if len(entries) < 2 {
		t.Fatalf("expected README.txt and demo dir, got %+v", entries)
	}
	// Wildcard filter "*.csv" inside demo/
	csvEntries, err := cli1.ListDir("demo", "*.csv", FileBothDirectoryInformation)
	if err != nil || len(csvEntries) != 1 || csvEntries[0].Name != "sample.csv" {
		t.Fatalf("wildcard *.csv failed: %+v err=%v", csvEntries, err)
	}

	// Mkdir + Write + Read + QueryInfo + Rename + Delete
	if err := cli1.Mkdir("sub"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	content := "hello smb2/3 中文测试 12345"
	if n, err := cli1.WriteFile(`sub\note.txt`, 0, []byte(content), true); err != nil || n != uint32(len(content)) {
		t.Fatalf("WriteFile: n=%d err=%v", n, err)
	}
	rr, err := cli1.ReadFile(`sub\note.txt`, 0, 1024)
	if err != nil || rr.Text != content {
		t.Fatalf("ReadFile mismatch: %+v err=%v", rr, err)
	}
	fv, fs, err := cli1.QueryInfo(`sub\note.txt`)
	if err != nil || fv.Size != uint64(len(content)) || fs.VolumeLabel == "" {
		t.Fatalf("QueryInfo failed: fv=%+v fs=%+v err=%v", fv, fs, err)
	}
	if err := cli1.Rename(`sub\note.txt`, `sub\renamed.txt`, true); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := cli1.Delete(`sub\renamed.txt`); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(shareDir, "sub", "renamed.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected deleted file to be removed, stat err=%v", err)
	}

	// Path traversal blocked!
	if _, err := cli1.ReadFile(`..\..\etc\passwd`, 0, 64); err == nil {
		t.Fatal("expected path traversal to be rejected!")
	}
	if _, _, err := safeJoin(shareDir, `C:\Windows\System32\cmd.exe`); err == nil {
		t.Fatal("expected drive letter path to be rejected!")
	}

	// Compound request E2E (CREATE + QUERY_INFO + CLOSE in one NetBIOS message!)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", "0"), 100*time.Millisecond)
	if conn != nil {
		_ = conn.Close()
	}
	_ = err
	testCompoundE2E(t, port)

	if err := cli1.Stop(); err != nil {
		t.Fatal(err)
	}

	// 2. NTLMv2 session negotiating SMB 2.1
	ch2 := &captureHost{dir: t.TempDir()}
	cli2 := NewClient(ch2)
	ccfg2 := DefaultClientConfig()
	ccfg2.Host = "127.0.0.1"
	ccfg2.Port = port
	ccfg2.Dialect = "2.1"
	ccfg2.AuthMode = "ntlmv2"
	ccfg2.Domain = "CORP"
	ccfg2.Username = "tester"
	ccfg2.Password = "Pw#456"
	ccfg2.Share = "share"
	if err := cli2.Start(ccfg2); err != nil {
		t.Fatalf("ntlmv2 client start (2.1): %v", err)
	}
	if st := cli2.Status(); st["dialect"] != "SMB 2.1" || st["authUser"] != "tester" {
		t.Fatalf("unexpected ntlmv2 status: %+v", st)
	}
	// Ensure password plaintext never appears in client or server logs.
	for _, l := range append(ch2.snapshot(), sh.snapshot()...) {
		if strings.Contains(l.Summary, "Pw#456") || strings.Contains(l.RawHex, strings.ToUpper(hex.EncodeToString([]byte("Pw#456")))) {
			t.Fatalf("plaintext password leaked in log: %+v", l)
		}
	}
	// Wrong password fails cleanly.
	cliBad := NewClient(&captureHost{dir: t.TempDir()})
	ccfgBad := ccfg2
	ccfgBad.Password = "wrong"
	if err := cliBad.Start(ccfgBad); err == nil {
		_ = cliBad.Stop()
		t.Fatal("expected bad NTLMv2 password to fail")
	}
	_ = cli2.Stop()

	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client-guest", ch1.snapshot())
	assertAllTXRXHaveFields(t, "client-ntlm", ch2.snapshot())
}

func testCompoundE2E(t *testing.T, port int) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", jsonInt(port))
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	round := func(payload []byte) [][]byte {
		if _, err := conn.Write(FrameNetBIOS(payload)); err != nil {
			t.Fatal(err)
		}
		rx, _, err := ReadNetBIOS(conn)
		if err != nil {
			t.Fatal(err)
		}
		parts, err := SplitCompound(rx)
		if err != nil {
			t.Fatal(err)
		}
		return parts
	}

	// Negotiate + Guest SessionSetup
	var guid [16]byte
	neg := BuildPacket(Header{CreditCharge: 1, Command: CmdNegotiate, Credits: 1, MessageID: 0}, EncodeNegotiateReq(AllDialects, guid, SecModeSigningEnabled, nil))
	r := round(neg)
	ss := BuildPacket(Header{CreditCharge: 1, Command: CmdSessionSetup, Credits: 1, MessageID: 1}, EncodeSessionSetupReq(nil, 0))
	rs := round(ss)
	hss, _ := DecodeHeader(rs[0])
	sid := hss.SessionID

	// Compound: TREE_CONNECT + CREATE(README.txt) + READ + CLOSE (with RELATED_OPERATIONS + sentinel FileId!)
	sentinel := FileID{Persistent: ^uint64(0), Volatile: ^uint64(0)}
	pTC := BuildPacket(Header{CreditCharge: 1, Command: CmdTreeConnect, Credits: 1, MessageID: 2, SessionID: sid}, EncodeTreeConnectReq(`\\127.0.0.1\share`))
	pCR := BuildPacket(Header{CreditCharge: 1, Command: CmdCreate, Credits: 1, MessageID: 3, Flags: FlagRelatedOps}, EncodeCreateReq("README.txt", AccessReadData, FileAttrNormal, FileShareRead, FileOpen, CreateOptNonDirectoryFile))
	pRD := BuildPacket(Header{CreditCharge: 1, Command: CmdRead, Credits: 1, MessageID: 4, Flags: FlagRelatedOps}, EncodeReadReq(sentinel, 0, 16))
	pCL := BuildPacket(Header{CreditCharge: 1, Command: CmdClose, Credits: 1, MessageID: 5, Flags: FlagRelatedOps}, EncodeCloseReq(sentinel, 0))

	res := round(JoinCompound([][]byte{pTC, pCR, pRD, pCL}))
	if len(res) != 4 {
		t.Fatalf("expected 4 compound responses, got %d", len(res))
	}
	for i, pkt := range res {
		h, err := DecodeHeader(pkt)
		if err != nil {
			t.Fatalf("resp[%d] header err: %v", i, err)
		}
		if h.Status != StatusSuccess {
			t.Fatalf("compound resp[%d] (%s) failed: %s", i, CommandName(h.Command), NTStatusName(h.Status))
		}
	}
	// Verify READ returned "ProtoSim SMB2/3 ".
	rdDataLen := binary.LittleEndian.Uint32(res[2][SMB2HeaderSize+4 : SMB2HeaderSize+8])
	rdOff := int(res[2][SMB2HeaderSize+2])
	got := string(res[2][rdOff : rdOff+int(rdDataLen)])
	if !strings.HasPrefix(got, "ProtoSim SMB2/3") {
		t.Fatalf("compound read unexpected payload: %q", got)
	}
	// Verify treeId was preserved on unrelated check? Also check IPC$ works:
	pIPC := BuildPacket(Header{CreditCharge: 1, Command: CmdTreeConnect, Credits: 1, MessageID: 6, SessionID: sid}, EncodeTreeConnectReq(`\\127.0.0.1\IPC$`))
	rIPC := round(pIPC)
	hIPC, _ := DecodeHeader(rIPC[0])
	if hIPC.Status != StatusSuccess {
		t.Fatalf("IPC$ tree connect failed: %s", NTStatusName(hIPC.Status))
	}
	_ = r
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestFaultInjectionAndStopAndIdleReconnect(t *testing.T) {
	port := freeTCPPort(t)
	shareDir := filepath.Join(t.TempDir(), "share")
	_ = EnsureDemoFiles(shareDir)

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.RootDir = shareDir
	scfg.Shares = []ShareConfig{{Name: "share", Path: shareDir}}
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "err-echo", Enabled: true, Op: "ECHO", Action: core.FaultErrorCode, ErrorCode: "0xC0000022", Remaining: 1},
	}

	sh1 := &captureHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// First ECHO triggers fault injection (STATUS_ACCESS_DENIED), second succeeds.
	if err := cli.Echo(); err == nil || !strings.Contains(err.Error(), "0xC0000022") {
		t.Fatalf("expected injected 0xC0000022 on ECHO, got: %v", err)
	}
	if err := cli.Echo(); err != nil {
		t.Fatalf("expected second ECHO to succeed after Remaining=1, got: %v", err)
	}

	// Stop server while client is completely idle -> must return < 2s.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() hung (>2s) with idle client connected!")
	}

	// Wait for idle disconnect detection.
	deadline := time.Now().Add(2 * time.Second)
	sawDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				sawDisc = true
				break
			}
		}
		if sawDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !sawDisc {
		t.Fatal("client did not detect idle disconnect!")
	}

	// Restart server -> client auto-reconnects.
	scfg.Governance.FaultRules = nil
	srv2 := NewServer(&captureHost{dir: t.TempDir()})
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(3 * time.Second)
	sawReconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				sawReconn = true
				break
			}
		}
		if sawReconn {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawReconn {
		t.Fatal("client did not auto-reconnect after server restart!")
	}

	// Verify server lifecycle SYS logs.
	slogs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		found := false
		for _, l := range slogs {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), kind) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("server missing SYS %s log", kind)
		}
	}
}
