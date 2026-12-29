package nfs

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	dir  string
	mu   sync.Mutex
	logs []core.FrameLog
}

func (h *testHost) Emit(string, any)    {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string   { return h.dir }
func (h *testHost) Log(e core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, e)
	h.mu.Unlock()
}
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestXDRCodecRoundTripAndBounds(t *testing.T) {
	e := NewXDREncoder()
	e.WriteInt32(-42)
	e.WriteUint32(0x12345678)
	e.WriteBool(true)
	e.WriteUint64(0x0102030405060708)
	e.WriteString("hi")        // padded with 2 bytes
	e.WriteOpaque([]byte{1, 2, 3}) // padded with 1 byte
	e.WriteFixedOpaque([]byte{9})  // padded with 3 bytes

	raw := e.Bytes()
	if len(raw)%4 != 0 {
		t.Fatalf("XDR output length %d not multiple of 4", len(raw))
	}

	d := NewXDRDecoder(raw)
	i32, err := d.ReadInt32()
	if err != nil || i32 != -42 {
		t.Fatalf("int32 mismatch: %d %v", i32, err)
	}
	u32, err := d.ReadUint32()
	if err != nil || u32 != 0x12345678 {
		t.Fatalf("uint32 mismatch: %x %v", u32, err)
	}
	b, err := d.ReadBool()
	if err != nil || !b {
		t.Fatalf("bool mismatch: %v %v", b, err)
	}
	u64, err := d.ReadUint64()
	if err != nil || u64 != 0x0102030405060708 {
		t.Fatalf("uint64 mismatch: %x %v", u64, err)
	}
	s, err := d.ReadString(16)
	if err != nil || s != "hi" {
		t.Fatalf("string mismatch: %q %v", s, err)
	}
	op, err := d.ReadOpaque(16)
	if err != nil || !bytes.Equal(op, []byte{1, 2, 3}) {
		t.Fatalf("opaque mismatch: %v %v", op, err)
	}
	fop, err := d.ReadFixedOpaque(1)
	if err != nil || !bytes.Equal(fop, []byte{9}) {
		t.Fatalf("fixed opaque mismatch: %v %v", fop, err)
	}

	// Overflow / truncated length check
	bad := NewXDREncoder()
	bad.WriteUint32(0x7FFFFFFF)
	if _, err := NewXDRDecoder(bad.Bytes()).ReadOpaque(64); err == nil {
		t.Fatal("expected error for oversized opaque")
	}
}

func TestRPCRecordMarkingSplitFragments(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	orig := EncodeCall(0x42, ProgNFS, VersNFS3, NFS3ProcWrite,
		OpaqueAuth{Flavor: AuthSys, Body: EncodeAuthSys(AuthSysParms{Stamp: 1, MachineName: "tester", UID: 1001, GID: 1002, GIDs: []uint32{1002, 4}})},
		OpaqueAuth{Flavor: AuthNone},
		bytes.Repeat([]byte("A"), 120),
	)

	go func() {
		if err := WriteRecordFragments(c1, orig, 23); err != nil {
			t.Errorf("WriteRecordFragments: %v", err)
		}
	}()

	got, framed, err := ReadRecord(c2)
	if err != nil {
		t.Fatalf("ReadRecord: %v", err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("reassembled payload mismatch: got %dB want %dB", len(got), len(orig))
	}
	sum, fc, fields, isErr := DescribeRPCPacket(framed, true)
	if isErr || len(fields) < 6 || fc != "NFS.WRITE" || !strings.Contains(sum, "NFS") {
		t.Fatalf("unexpected DescribeRPCPacket: sum=%q fc=%q err=%v fields=%+v", sum, fc, isErr, fields)
	}
}

func TestDescribeRPCPacketMalformed(t *testing.T) {
	cases := []struct {
		name  string
		raw   []byte
		isTCP bool
	}{
		{"empty_tcp", nil, true},
		{"short_rm", []byte{0x80, 0x00}, true},
		{"short_rpc_tcp", []byte{0x80, 0x00, 0x00, 0x04, 0x01, 0x02}, true},
		{"short_rpc_udp", []byte{0x01, 0x02, 0x03}, false},
		{"bad_mtype", []byte{0, 0, 0, 1, 0, 0, 0, 9}, false},
		{"truncated_call", []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2}, false},
		{"truncated_reply", []byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}, false},
	}
	for _, tc := range cases {
		_, _, fields, isErr := DescribeRPCPacket(tc.raw, tc.isTCP)
		if !isErr {
			t.Errorf("%s: expected isErr=true", tc.name)
		}
		if len(fields) == 0 {
			t.Errorf("%s: expected non-empty fields", tc.name)
		}
		for _, f := range fields {
			if f.Name == "" {
				t.Errorf("%s: empty field Name", tc.name)
			}
		}
	}
}

func TestPathTraversalDefense(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"../secret", "../../etc/passwd", "/abs", "C:\\Windows\\win.ini", "a/../../b", "bad\x00name"} {
		if _, err := safeJoin(root, bad); err == nil {
			t.Errorf("expected safeJoin to reject %q", bad)
		}
	}
	for _, bn := range []string{"", "a/b", "a\\b", "a\x00b", strings.Repeat("x", 256)} {
		if st := validateName(bn); st == NFS3OK {
			t.Errorf("expected validateName to reject %q", bn)
		}
	}
}

func runFullFlow(t *testing.T, transport string, port int) {
	t.Helper()
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = transport
	scfg.RootDir = srvDir
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start server (%s): %v", transport, err)
	}
	defer func() { _ = srv.Stop() }()

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = transport
	ccfg.AuthFlavor = "sys"
	ccfg.UID = 1001
	ccfg.GID = 1002
	ccfg.MachineName = "unit-tester"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client (%s): %v", transport, err)
	}
	defer func() { _ = cli.Stop() }()

	// NULL pings
	for _, p := range []string{"nfs", "mount", "portmap"} {
		if err := cli.NullPing(p); err != nil {
			t.Fatalf("%s NULL(%s): %v", transport, p, err)
		}
	}

	// Portmap v2 GETPORT & DUMP
	prot := IPProtoTCP
	if transport == "udp" {
		prot = IPProtoUDP
	}
	gotPort, err := cli.PortmapGetPort(ProgNFS, VersNFS3, prot)
	if err != nil || int(gotPort) != port {
		t.Fatalf("%s GETPORT mismatch: got %d want %d err=%v", transport, gotPort, port, err)
	}
	pmapList, err := cli.PortmapDump()
	if err != nil || len(pmapList) < 3 {
		t.Fatalf("%s PMAP DUMP failed: %v %+v", transport, err, pmapList)
	}

	// EXPORT & MNT
	exports, err := cli.ExportList()
	if err != nil || len(exports) != 1 || exports[0] != DefaultExportPath {
		t.Fatalf("%s EXPORT mismatch: %v %v", transport, exports, err)
	}
	rootFH, flavors, err := cli.MountExport(DefaultExportPath)
	if err != nil || rootFH == "" || len(flavors) == 0 {
		t.Fatalf("%s MNT failed: fh=%q flavors=%v err=%v", transport, rootFH, flavors, err)
	}

	// FSINFO / FSSTAT / PATHCONF / ACCESS
	if fi, err := cli.FSInfo(rootFH); err != nil || fi.RTMax == 0 {
		t.Fatalf("%s FSINFO failed: %v %+v", transport, err, fi)
	}
	if fs, err := cli.FSStat(rootFH); err != nil || fs.TBytes == 0 {
		t.Fatalf("%s FSSTAT failed: %v %+v", transport, err, fs)
	}
	if pc, err := cli.PathConf(rootFH); err != nil || pc.NameMax != 255 {
		t.Fatalf("%s PATHCONF failed: %v %+v", transport, err, pc)
	}
	if mask, err := cli.Access(rootFH, Access3Read|Access3Lookup|Access3Modify); err != nil || mask == 0 {
		t.Fatalf("%s ACCESS failed: %v mask=%x", transport, err, mask)
	}

	// READDIR & READDIRPLUS
	if ents, err := cli.ReadDir(rootFH); err != nil || len(ents) < 5 {
		t.Fatalf("%s READDIR failed: %v len=%d", transport, err, len(ents))
	}
	plus, err := cli.ReadDirPlus(rootFH, "/")
	if err != nil || len(plus) < 5 {
		t.Fatalf("%s READDIRPLUS failed: %v len=%d", transport, err, len(plus))
	}

	// LOOKUP("..") clamped at export root
	upFH, _, err := cli.Lookup(rootFH, "..")
	if err != nil || upFH != rootFH {
		t.Fatalf("%s LOOKUP(..) escaped root: %s vs %s err=%v", transport, upFH, rootFH, err)
	}

	// LOOKUP + GETATTR + READ seeded README.txt
	readmeFH, ra, err := cli.Lookup(rootFH, "README.txt")
	if err != nil || ra == nil || ra.Size == 0 {
		t.Fatalf("%s LOOKUP README.txt: %v %+v", transport, err, ra)
	}
	if _, err := cli.GetAttr(readmeFH); err != nil {
		t.Fatalf("%s GETATTR: %v", transport, err)
	}
	rr, err := cli.ReadFile(readmeFH, "README.txt", 0, 1024)
	if err != nil || !rr.EOF || !strings.Contains(rr.Text, "ProtoSim NFSv3") {
		t.Fatalf("%s READ README.txt unexpected: %+v err=%v", transport, rr, err)
	}

	// MKDIR + CREATE + WRITE (UNSTABLE + COMMIT) + READ + RENAME (handle stays valid!) + REMOVE (handle becomes STALE!) + RMDIR
	subFH, err := cli.Mkdir(rootFH, "work")
	if err != nil || subFH == "" {
		t.Fatalf("%s MKDIR: %v", transport, err)
	}
	var verf [NFS3CreateVerfSize]byte
	copy(verf[:], "verf1234")
	fileFH, err := cli.CreateFile(subFH, "note.txt", CreateExclusive, verf)
	if err != nil || fileFH == "" {
		t.Fatalf("%s CREATE EXCLUSIVE: %v", transport, err)
	}
	// Retrying EXCLUSIVE with same verifier succeeds
	if _, err := cli.CreateFile(subFH, "note.txt", CreateExclusive, verf); err != nil {
		t.Fatalf("%s CREATE EXCLUSIVE idempotent retry failed: %v", transport, err)
	}
	// Retrying EXCLUSIVE with different verifier fails with NFS3ERR_EXIST
	var badVerf [NFS3CreateVerfSize]byte
	copy(badVerf[:], "diff5678")
	if _, err := cli.CreateFile(subFH, "note.txt", CreateExclusive, badVerf); err == nil || !strings.Contains(err.Error(), "EXIST") {
		t.Fatalf("%s expected NFS3ERR_EXIST for wrong exclusive verf, got %v", transport, err)
	}

	wcnt, comm, wv1, err := cli.WriteFile(fileFH, "work/note.txt", 0, []byte("hello nfs3 async"), UnstableHow, false)
	if err != nil || wcnt != 16 || comm != UnstableHow || wv1 == "" {
		t.Fatalf("%s WRITE UNSTABLE: cnt=%d comm=%d verf=%q err=%v", transport, wcnt, comm, wv1, err)
	}
	wv2, err := cli.Commit(fileFH, 0, 0)
	if err != nil || wv2 != wv1 {
		t.Fatalf("%s COMMIT verf mismatch: %q vs %q err=%v", transport, wv2, wv1, err)
	}
	// Non-empty RMDIR must fail with NOTEMPTY
	if err := cli.Rmdir(rootFH, "work"); err == nil || !strings.Contains(err.Error(), "NOTEMPTY") {
		t.Fatalf("%s expected NOTEMPTY, got %v", transport, err)
	}

	// RENAME keeps fileFH valid
	if err := cli.Rename(subFH, "note.txt", subFH, "renamed.txt"); err != nil {
		t.Fatalf("%s RENAME: %v", transport, err)
	}
	rr2, err := cli.ReadFile(fileFH, "work/renamed.txt", 0, 64)
	if err != nil || rr2.Text != "hello nfs3 async" {
		t.Fatalf("%s READ after RENAME with old handle failed: %+v err=%v", transport, rr2, err)
	}

	// REMOVE invalidates handle -> STALE
	if err := cli.Remove(subFH, "renamed.txt"); err != nil {
		t.Fatalf("%s REMOVE: %v", transport, err)
	}
	if _, err := cli.GetAttr(fileFH); err == nil || !strings.Contains(err.Error(), "STALE") {
		t.Fatalf("%s expected STALE after REMOVE, got %v", transport, err)
	}

	if err := cli.Rmdir(rootFH, "work"); err != nil {
		t.Fatalf("%s RMDIR empty: %v", transport, err)
	}

	// Verify AUTH_SYS appeared in server RX fields
	foundAuthSys := false
	for _, l := range sh.snapshot() {
		for _, f := range l.Fields {
			if f.Name == "RPC.AuthSys" && strings.Contains(f.Value, "uid=1001") {
				foundAuthSys = true
				break
			}
		}
	}
	if !foundAuthSys {
		t.Fatalf("%s AUTH_SYS uid=1001 not found in server RX fields", transport)
	}

	// UMNT
	if err := cli.UmountExport(DefaultExportPath); err != nil {
		t.Fatalf("%s UMNT: %v", transport, err)
	}

	assertAllTXRXFields(t, transport+"-server", sh.snapshot())
	assertAllTXRXFields(t, transport+"-client", ch.snapshot())
}

func TestNFSv3FullFlowTCPAndUDP(t *testing.T) {
	runFullFlow(t, "tcp", freeTCPPort(t))
	runFullFlow(t, "udp", freeUDPPort(t))
}

func TestNFSv3ReadOnlyEnforcement(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	srv := NewServer(&testHost{dir: srvDir})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = "tcp"
	scfg.RootDir = srvDir
	scfg.ReadOnly = true
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(&testHost{dir: t.TempDir()})
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	rootFH, _, err := cli.MountExport(DefaultExportPath)
	if err != nil {
		t.Fatal(err)
	}
	var zero [NFS3CreateVerfSize]byte
	if _, err := cli.CreateFile(rootFH, "ro.txt", CreateUnchecked, zero); err == nil || !strings.Contains(err.Error(), "ROFS") {
		t.Fatalf("expected ROFS on CREATE, got %v", err)
	}
	if _, err := cli.Mkdir(rootFH, "rodir"); err == nil || !strings.Contains(err.Error(), "ROFS") {
		t.Fatalf("expected ROFS on MKDIR, got %v", err)
	}
	readmeFH, _, err := cli.Lookup(rootFH, "README.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := cli.WriteFile(readmeFH, "README.txt", 0, []byte("x"), FileSyncHow, false); err == nil || !strings.Contains(err.Error(), "ROFS") {
		t.Fatalf("expected ROFS on WRITE, got %v", err)
	}
	if err := cli.Remove(rootFH, "README.txt"); err == nil || !strings.Contains(err.Error(), "ROFS") {
		t.Fatalf("expected ROFS on REMOVE, got %v", err)
	}
	if err := cli.SetAttr(readmeFH, true, 1, false, 0, false, 0, 0); err == nil || !strings.Contains(err.Error(), "ROFS") {
		t.Fatalf("expected ROFS on SETATTR, got %v", err)
	}
	if mask, err := cli.Access(rootFH, Access3Read|Access3Modify|Access3Delete); err != nil || (mask&(Access3Modify|Access3Delete)) != 0 {
		t.Fatalf("expected read-only ACCESS to clear MODIFY/DELETE, got mask=%x err=%v", mask, err)
	}
}

func TestNFSIdleDisconnectReconnectAndPromptStop(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh1 := &testHost{dir: srvDir}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = "tcp"
	scfg.RootDir = srvDir
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(100 * time.Millisecond)

	// Prompt Stop() with idle TCP client still connected
	stopDone := make(chan struct{})
	go func() {
		_ = srv1.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(1 * time.Second):
		t.Fatal("server Stop() blocked >1s with active TCP client")
	}

	// Idle client must emit SYS DISCONNECT promptly
	hasDisc := func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasDisc() {
		time.Sleep(25 * time.Millisecond)
	}
	if !hasDisc() {
		t.Fatalf("idle TCP client did not emit DISCONNECT SYS log! logs=%+v", ch.snapshot())
	}

	// Restart server on same port -> client must auto-reconnect
	srv2 := NewServer(&testHost{dir: srvDir})
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	hasRec := func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				return true
			}
		}
		return false
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !hasRec() {
		time.Sleep(30 * time.Millisecond)
	}
	if !hasRec() {
		t.Fatalf("idle TCP client did not auto-reconnect! logs=%+v", ch.snapshot())
	}

	// Verify plugin factory registration & Invoke("reconnect") / NULL ping
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("nfs plugin not registered")
	}
	raw, _ := json.Marshal(ccfg)
	ci, err := f.New(core.RoleClient, &testHost{dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := ci.Start(raw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ci.Stop() }()
	if _, err := ci.Invoke("null_ping", nil); err != nil {
		t.Fatalf("Invoke null_ping: %v", err)
	}
}
