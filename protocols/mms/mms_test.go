package mms

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu     sync.Mutex
	logs   []core.FrameLog
	cfgDir string
}

func (h *testHost) Emit(event string, payload any) {}
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(reason string) {}
func (h *testHost) ConfigDir() string           { return h.cfgDir }

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	port, _ := strconv.Atoi(p)
	return port
}

func TestBERPrimitivesAndOIDs(t *testing.T) {
	// Verify standard OID BER encodings match libiec61850 constants byte-for-byte.
	cases := []struct {
		oid  string
		want []byte
	}{
		{"2.2.1.0.1", oidACSEBytes},
		{"1.0.9506.2.1", oidMMSAbsBytes},
		{"1.0.9506.2.3", oidMMSAppCtx},
		{"2.1.1", oidBERBytes},
		{"2.2.3.1", oidAuthPassBytes},
	}
	for _, tc := range cases {
		got, err := EncodeOID(tc.oid)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("EncodeOID(%s) = %X, want %X (err=%v)", tc.oid, got, tc.want, err)
		}
		roundtrip, err := DecodeOID(got)
		if err != nil || roundtrip != tc.oid {
			t.Fatalf("DecodeOID(%X) = %q, want %q (err=%v)", got, roundtrip, tc.oid, err)
		}
	}

	// Signed / unsigned integers.
	for _, v := range []int64{-128, -1, 0, 1, 127, 128, 32767, -32768, 123456789} {
		enc := EncodeInt(v)
		if got := DecodeInt(enc); got != v {
			t.Fatalf("int roundtrip %d -> %X -> %d", v, enc, got)
		}
	}
	for _, u := range []uint64{0, 1, 127, 128, 255, 65535, 0x80000000} {
		enc := EncodeUint(u)
		if got := DecodeUint(enc); got != u {
			t.Fatalf("uint roundtrip %d -> %X -> %d", u, enc, got)
		}
	}

	// Floating point (0x08 float32 and 0x0B float64).
	f32 := EncodeMMSFloat32(125.5)
	if len(f32) != 5 || f32[0] != 0x08 {
		t.Fatalf("unexpected float32 encoding: %X", f32)
	}
	if fv, bw, err := DecodeMMSFloat(f32); err != nil || bw != 32 || fv != 125.5 {
		t.Fatalf("float32 decode mismatch: fv=%v bw=%d err=%v", fv, bw, err)
	}
	f64 := EncodeMMSFloat64(3.141592653589793)
	if len(f64) != 9 || f64[0] != 0x0B {
		t.Fatalf("unexpected float64 encoding: %X", f64)
	}
	if fv, bw, err := DecodeMMSFloat(f64); err != nil || bw != 64 || fv != 3.141592653589793 {
		t.Fatalf("float64 decode mismatch: fv=%v bw=%d err=%v", fv, bw, err)
	}

	// Bit string with padding.
	bs, err := EncodeBitString("10110")
	if err != nil {
		t.Fatal(err)
	}
	bits, pad, err := DecodeBitString(bs)
	if err != nil || bits != "10110" || pad != 3 {
		t.Fatalf("bitstring roundtrip failed: bits=%q pad=%d err=%v", bits, pad, err)
	}

	// Indefinite-length constructed TLV decoding.
	indef := []byte{0x30, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00}
	tlv, consumed, err := DecodeTLV(indef)
	if err != nil || consumed != len(indef) || len(tlv.Value) != 3 {
		t.Fatalf("indefinite TLV decode failed: %+v n=%d err=%v", tlv, consumed, err)
	}
}

func TestOSIStackSegmentationAndRoundTrip(t *testing.T) {
	// Force COTP segmentation with small TPDU size = 128 on a full AARQ+Initiate payload!
	osi := DefaultOSIParams()
	osi.TPDUSize = 128
	osi.AuthEnabled = true
	osi.AuthPassword = "secret-password-123"

	initReq := EncodeInitiatePDU(false, DefaultInitiateParams(65000))
	aarq := EncodeAARQ(osi, 3, initReq)
	cp := EncodePresCP(osi.CallingPSEL, osi.CalledPSEL, 1, 3, aarq)
	cn := EncodeSessionCN(osi.CallingSSEL, osi.CalledSSEL, cp)
	frames, err := EncodeCOTPDataFrames(cn, 128)
	if err != nil || len(frames) < 2 {
		t.Fatalf("expected multi-frame COTP segmentation, got %d frames err=%v", len(frames), err)
	}

	var reasm []byte
	var stream []byte
	for _, f := range frames {
		stream = append(stream, f...)
	}
	r := bytes.NewReader(stream)
	for {
		cotpBytes, _, err := ReadTPKT(r)
		if err != nil {
			t.Fatalf("ReadTPKT failed: %v", err)
		}
		pkt, err := ParseCOTP(cotpBytes)
		if err != nil {
			t.Fatalf("ParseCOTP failed: %v", err)
		}
		reasm = append(reasm, pkt.Payload...)
		if pkt.EOT {
			break
		}
	}
	spdu, err := ParseSession(reasm)
	if err != nil || spdu.Code != SPDUConnect {
		t.Fatalf("ParseSession CN failed: %v code=%d", err, spdu.Code)
	}
	pres, err := ParsePresConnect(spdu.UserData)
	if err != nil || pres.ACSECtxID != 1 || pres.MMSCtxID != 3 {
		t.Fatalf("ParsePresConnect failed: %+v err=%v", pres, err)
	}
	acse, err := ParseACSE(pres.UserData)
	if err != nil || !acse.HasAuth || acse.Password != "secret-password-123" {
		t.Fatalf("ParseACSE failed: %+v err=%v", acse, err)
	}
}

func TestEndToEndMMSServerClient(t *testing.T) {
	port := pickFreePort(t)
	store := NewVMDStore()
	srv := NewServer(&testHost{}, store)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	sCfg.TPDUSize = 128 // force COTP segmentation during live TCP handshake & data!
	sCfg.GetNameListPage = 2 // force GetNameList pagination!
	sCfg.AuthEnabled = true
	sCfg.AuthPassword = "iec61850-pass"
	if err := srv.Start(sCfg); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	// Wrong password must be rejected by server AARE.
	badCli := NewClient(&testHost{})
	badCfg := DefaultClientConfig()
	badCfg.Host = "127.0.0.1"
	badCfg.Port = port
	badCfg.AuthEnabled = true
	badCfg.AuthPassword = "wrong"
	if err := badCli.Start(badCfg); err == nil {
		_ = badCli.Stop()
		t.Fatal("expected wrong password to be rejected")
	}

	// Valid client association.
	cli := NewClient(&testHost{})
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.TPDUSize = 128
	cCfg.AuthEnabled = true
	cCfg.AuthPassword = "iec61850-pass"
	cCfg.ResponseTimeoutMs = 2000
	if err := cli.Start(cCfg); err != nil {
		t.Fatalf("client start failed: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// Status & Identify.
	stRes, err := cli.StatusService()
	if err != nil || stRes["logicalStatus"].(int64) != 0 {
		t.Fatalf("Status failed: %+v err=%v", stRes, err)
	}
	idRes, err := cli.Identify()
	if err != nil || idRes["identify"].(IdentifyInfo).VendorName != "ProtoSim" {
		t.Fatalf("Identify failed: %+v err=%v", idRes, err)
	}

	// BrowseModel exercises paginated GetNameList across domains/variables/datasets.
	model, err := cli.BrowseModel()
	if err != nil {
		t.Fatalf("BrowseModel failed: %v", err)
	}
	domains := model["domains"].([]string)
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %v", domains)
	}
	domVars := model["domVars"].(map[string][]string)
	if len(domVars["IED1_LD0"]) < 5 {
		t.Fatalf("expected paginated variables in IED1_LD0, got %v", domVars["IED1_LD0"])
	}

	// Read single variable + dataset + non-existent variable.
	readRes, err := cli.Read(VariableAccessSpec{
		Variables: []ObjectName{
			{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$MX$TotW$mag$f"},
			{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "DOES_NOT_EXIST"},
		},
	})
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	results := readRes["results"].([]AccessResult)
	if len(results) != 2 || !results[0].OK || results[1].OK || results[1].ErrorCode != DAEObjectNonExistent {
		t.Fatalf("unexpected Read results: %+v", results)
	}

	// Write writable variable + verify read-only denied + type mismatch rejected.
	wRes, err := cli.Write(
		VariableAccessSpec{Variables: []ObjectName{
			{Scope: "domain", DomainID: "IED1_LD0", ItemID: "XCBR1$ST$Pos$stVal"},
			{Scope: "domain", DomainID: "IED1_LD0", ItemID: "LLN0$ST$Health$stVal"},
			{Scope: "domain", DomainID: "IED1_LD0", ItemID: "CSWI1$CO$Pos$ctlVal"},
		}},
		[]DataValue{
			{Type: "bit-string", StrVal: "01"},
			{Type: "integer", IntVal: 2},
			{Type: "integer", IntVal: 99}, // wrong type (should be boolean)
		},
	)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	wr := wRes["results"].([]WriteResult)
	if !wr[0].OK || wr[1].ErrorCode != DAEObjectAccessDenied || wr[2].ErrorCode != DAETypeInconsistent {
		t.Fatalf("unexpected Write results: %+v", wr)
	}

	// Read back UTF-8 MMSString variable.
	uRes, err := cli.Read(VariableAccessSpec{
		Variables: []ObjectName{{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$CF$desc"}},
	})
	if err != nil || uRes["results"].([]AccessResult)[0].Value.StrVal != "1号主变测控单元" {
		t.Fatalf("UTF-8 MMSString read failed: %+v err=%v", uRes, err)
	}

	// GetVariableAccessAttributes.
	attr, err := cli.GetVarAttrs(ObjectName{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$MX$TotW$mag$f"})
	if err != nil || attr["typeSpec"] != "floating-point" {
		t.Fatalf("GetVarAttrs failed: %+v err=%v", attr, err)
	}

	// Define / Get / Read / Delete NamedVariableList (DataSet).
	dsName := ObjectName{Scope: "domain", DomainID: "IED1_LD0", ItemID: "LLN0$dsDynamic"}
	if _, err := cli.DefineDataSet(dsName, []ObjectName{
		{Scope: "domain", DomainID: "IED1_LD0", ItemID: "XCBR1$ST$Pos$stVal"},
	}); err != nil {
		t.Fatalf("DefineDataSet failed: %v", err)
	}
	dsAttr, err := cli.GetDataSetAttrs(dsName)
	if err != nil || len(dsAttr["members"].([]ObjectName)) != 1 {
		t.Fatalf("GetDataSetAttrs failed: %+v err=%v", dsAttr, err)
	}
	dsRead, err := cli.Read(VariableAccessSpec{IsListName: true, ListName: dsName})
	if err != nil || dsRead["results"].([]AccessResult)[0].Value.StrVal != "01" {
		t.Fatalf("Read dataset failed: %+v err=%v", dsRead, err)
	}
	delRes, err := cli.DeleteDataSet(dsName)
	if err != nil || delRes["deleted"].(uint64) != 1 {
		t.Fatalf("DeleteDataSet failed: %+v err=%v", delRes, err)
	}

	// Push unsolicited InformationReport and verify client receives it.
	sent, err := srv.PushDataSetReport("IED1_MEAS", "LLN0$dsMeas")
	if err != nil || sent != 1 {
		t.Fatalf("PushDataSetReport failed: sent=%d err=%v", sent, err)
	}
	time.Sleep(150 * time.Millisecond)
	rpts := cli.ListReports()
	if len(rpts) != 1 || len(rpts[0].Results) != 4 {
		t.Fatalf("expected 1 report with 4 items, got %+v", rpts)
	}
}

func TestMMSConfigFileAutoGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	host := &testHost{cfgDir: dir}
	f := &factory{}

	inst1, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected %s to be generated: %v", cfgPath, err)
	}

	if _, err := inst1.Invoke("update_config", json.RawMessage(`{"host":"127.0.0.1","port":10102,"authEnabled":true,"authPassword":"abc"}`)); err != nil {
		t.Fatalf("update_config failed: %v", err)
	}
	if _, err := inst1.Invoke("set_identify", json.RawMessage(`{"vendorName":"TestCo","modelName":"M1","revision":"2.0"}`)); err != nil {
		t.Fatalf("set_identify failed: %v", err)
	}

	inst2, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := inst2.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap)
	var got struct {
		Config ServerConfig     `json:"config"`
		Model  VMDModelSnapshot `json:"model"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Config.Port != 10102 || !got.Config.AuthEnabled || got.Config.AuthPassword != "abc" {
		t.Fatalf("unexpected reloaded MMS config: %+v", got.Config)
	}
	if got.Model.Identify.VendorName != "TestCo" {
		t.Fatalf("unexpected reloaded identify: %+v", got.Model.Identify)
	}
}

func TestFileStoreSanitizationAndPagination(t *testing.T) {
	badNames := []string{"", "/", "..", "/../secret.txt", "COMTRADE/../../x", "C:\\Windows\\win.ini", "a:b", "bad\x00name"}
	for _, n := range badNames {
		if _, err := NormalizeMMSFileName(n); err == nil {
			t.Fatalf("expected NormalizeMMSFileName(%q) to fail", n)
		}
	}
	norm, err := NormalizeMMSFileName(`COMTRADE\sub\rec01.cfg`)
	if err != nil || norm != "/COMTRADE/sub/rec01.cfg" {
		t.Fatalf("unexpected normalized name: %q err=%v", norm, err)
	}

	dir := t.TempDir()
	fs := NewFileStore(dir)
	if err := fs.EnsureDemoFiles(); err != nil {
		t.Fatalf("EnsureDemoFiles failed: %v", err)
	}
	page1, more1, err := fs.List("", "", 2)
	if err != nil || len(page1) != 2 || !more1 {
		t.Fatalf("unexpected page1: %+v more=%v err=%v", page1, more1, err)
	}
	page2, more2, err := fs.List("", page1[1].FileName, 2)
	if err != nil || len(page2) != 1 || more2 {
		t.Fatalf("unexpected page2: %+v more=%v err=%v", page2, more2, err)
	}
	// Verify FileDirectory BER codec handles direct and wrapped listOfDirectoryEntry.
	pdu := EncodeFileDirectoryRsp(7, page1, more1)
	tlv, _, err := DecodeTLV(pdu)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeConfirmedPDU(tlv)
	if err != nil {
		t.Fatal(err)
	}
	entries, more, err := DecodeFileDirectoryRsp(dec.ServiceTLV)
	if err != nil || len(entries) != 2 || !more || entries[0].FileName != page1[0].FileName {
		t.Fatalf("DecodeFileDirectoryRsp mismatch: %+v more=%v err=%v", entries, more, err)
	}
	// FileRead-Response with omitted moreFollows MUST default to TRUE per mms.asn.
	frPDU := EncodeConfirmedResponse(9, SvcFileRead, true, EncodeContext(0, false, []byte("abc")))
	frTLV, _, _ := DecodeTLV(frPDU)
	frDec, _ := DecodeConfirmedPDU(frTLV)
	frData, frMore, err := DecodeFileReadRsp(frDec.ServiceTLV)
	if err != nil || string(frData) != "abc" || !frMore {
		t.Fatalf("DecodeFileReadRsp default moreFollows failed: data=%q more=%v err=%v", frData, frMore, err)
	}
}

func TestEndToEndMMSFileServices(t *testing.T) {
	srvDir := t.TempDir()
	cliDir := t.TempDir()
	host := &testHost{cfgDir: srvDir}
	store := NewVMDStore()
	srv := NewServer(host, store)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	// Prepare server files: demo files + 10KB binary + 0-byte file.
	srvFiles := filepath.Join(srvDir, "files")
	payload := make([]byte, 10000)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xFF)
	}
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.TPDUSize = 128 // force COTP segmentation too
	cfg.FileStoreDir = srvFiles
	cfg.FileChunkSize = 256 // force multi-chunk FileRead
	cfg.AllowFileWrite = true
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("server Start failed: %v", err)
	}
	defer srv.Stop()

	if err := srv.FileStore().EnsureDemoFiles(); err != nil {
		t.Fatal(err)
	}
	if code, msg := srv.FileStore().WriteFileAtomic("/BIN/wave10k.dat", payload); code >= 0 {
		t.Fatalf("seed binary failed: %s", msg)
	}
	if code, msg := srv.FileStore().WriteFileAtomic("/EMPTY.txt", nil); code >= 0 {
		t.Fatalf("seed empty failed: %s", msg)
	}

	cli := NewClient(&testHost{})
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = cfg.Port
	ccfg.TPDUSize = 128
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client Start failed: %v", err)
	}
	defer cli.Stop()

	// 1. BrowseFiles (all + filter).
	allFiles, err := cli.BrowseFiles("")
	if err != nil || len(allFiles) != 5 {
		t.Fatalf("expected 5 files, got %+v err=%v", allFiles, err)
	}
	cfgFiles, err := cli.BrowseFiles("/COMTRADE/*.cfg")
	if err != nil || len(cfgFiles) != 1 || cfgFiles[0].FileName != "/COMTRADE/sample.cfg" {
		t.Fatalf("filtered BrowseFiles mismatch: %+v err=%v", cfgFiles, err)
	}

	// 2. DownloadFile multi-chunk 10KB binary.
	dlPath := filepath.Join(cliDir, "downloaded.dat")
	dlRes, err := cli.DownloadFile("/BIN/wave10k.dat", dlPath)
	if err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	gotBytes, err := os.ReadFile(dlPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes mismatch (len=%d vs %d, err=%v)", len(gotBytes), len(payload), err)
	}
	if dlRes["chunks"].(int) < 10 {
		t.Fatalf("expected multi-chunk transfer, got %+v", dlRes)
	}

	// 3. DownloadFile 0-byte file.
	emptyDL := filepath.Join(cliDir, "empty.txt")
	if _, err := cli.DownloadFile("/EMPTY.txt", emptyDL); err != nil {
		t.Fatalf("Download empty file failed: %v", err)
	}
	if b, err := os.ReadFile(emptyDL); err != nil || len(b) != 0 {
		t.Fatalf("expected 0-byte file, got len=%d err=%v", len(b), err)
	}

	// 4. UploadFile (ObtainFile reverse FileOpen/FileRead/FileClose).
	upPayload := make([]byte, 9500)
	for i := range upPayload {
		upPayload[i] = byte((i*13 + 7) & 0xFF)
	}
	upLocal := filepath.Join(cliDir, "upload_test.bin")
	if err := os.WriteFile(upLocal, upPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.UploadFile(upLocal, "/UPLOAD/upload_test.bin"); err != nil {
		t.Fatalf("UploadFile (ObtainFile) failed: %v", err)
	}
	srvAbs, _, err := srv.FileStore().ResolvePath("/UPLOAD/upload_test.bin")
	if err != nil {
		t.Fatal(err)
	}
	srvGot, err := os.ReadFile(srvAbs)
	if err != nil || !bytes.Equal(srvGot, upPayload) {
		t.Fatalf("uploaded bytes mismatch (len=%d vs %d, err=%v)", len(srvGot), len(upPayload), err)
	}

	// 5. Security: unstaged local file must NOT be readable via raw server FileOpen.
	secretLocal := filepath.Join(cliDir, "secret.txt")
	_ = os.WriteFile(secretLocal, []byte("topsecret"), 0o644)
	srv.mu.RLock()
	var activeSC *mmsServerConn
	for _, sc := range srv.conns {
		activeSC = sc
	}
	stopCh := srv.stopCh
	srv.mu.RUnlock()
	if activeSC != nil {
		pCh := make(chan pendingMMS, 1)
		pID := activeSC.allocInvokeID(pCh)
		rep, rerr := activeSC.sendConfirmedReq(srv, pID, EncodeFileOpenReq(pID, "/secret.txt", 0), pCh, 3*time.Second, stopCh)
		if rerr != nil || rep.tlv.Number != PDUConfirmedError {
			t.Fatalf("expected unstaged FileOpen to be rejected with ConfirmedError, got rep=%+v err=%v", rep, rerr)
		}
	}

	// 6. RenameFile + duplicate error + DeleteFile + missing error.
	if _, err := cli.RenameFile("/UPLOAD/upload_test.bin", "/UPLOAD/renamed.bin"); err != nil {
		t.Fatalf("RenameFile failed: %v", err)
	}
	if _, err := cli.RenameFile("/README.txt", "/UPLOAD/renamed.bin"); err == nil {
		t.Fatalf("expected duplicate rename to fail")
	}
	if _, err := cli.DeleteFile("/UPLOAD/renamed.bin"); err != nil {
		t.Fatalf("DeleteFile failed: %v", err)
	}
	if _, err := cli.DeleteFile("/UPLOAD/renamed.bin"); err == nil {
		t.Fatalf("expected deleting missing file to fail")
	}

	// 7. Security: allowFileWrite=false rejects upload/rename/delete.
	roCfg := srv.GetConfig()
	roCfg.AllowFileWrite = false
	srv.ApplyConfig(roCfg)
	if _, err := cli.UploadFile(upLocal, "/UPLOAD/blocked.bin"); err == nil {
		t.Fatalf("expected UploadFile to fail when allowFileWrite=false")
	}
	if _, err := cli.RenameFile("/README.txt", "/README2.txt"); err == nil {
		t.Fatalf("expected RenameFile to fail when allowFileWrite=false")
	}
	if _, err := cli.DeleteFile("/README.txt"); err == nil {
		t.Fatalf("expected DeleteFile to fail when allowFileWrite=false")
	}
}

func TestMMSDisconnectAndReconnectFailureLog(t *testing.T) {
	srvDir := t.TempDir()
	store := NewVMDStore()
	srv := NewServer(&testHost{cfgDir: srvDir}, store)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.AutoReconnect = true
	cCfg.ReconnectIntervalMs = 200
	if err := cli.Start(cCfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	hasDisc, hasRetryFail := false, false
	for time.Now().Before(deadline) {
		cliHost.mu.Lock()
		for _, l := range cliHost.logs {
			if bytes.Contains([]byte(l.Summary), []byte("MMS 关联已断开")) {
				hasDisc = true
			}
			if bytes.Contains([]byte(l.Summary), []byte("MMS 重连失败")) {
				hasRetryFail = true
			}
		}
		cliHost.mu.Unlock()
		if hasDisc && hasRetryFail && cli.Status().State == "reconnecting" && cli.Status().LastError != "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected MMS disconnect+retry logs and lastError, state=%s lastErr=%q disc=%v retry=%v",
		cli.Status().State, cli.Status().LastError, hasDisc, hasRetryFail)
}
