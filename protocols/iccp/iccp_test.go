package iccp

import (
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/protocols/mms"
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has EMPTY Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func assertNoSecretLeak(t *testing.T, logs []core.FrameLog, secret string) {
	t.Helper()
	secretHex := strings.ReplaceAll(mms.FormatHex([]byte(secret)), " ", "")
	for i, l := range logs {
		rawClean := strings.ReplaceAll(l.RawHex, " ", "")
		if strings.Contains(l.Summary, secret) || strings.Contains(rawClean, secretHex) {
			t.Errorf("log[%d] leaked secret in summary or RawHex!", i)
		}
		for _, f := range l.Fields {
			if strings.Contains(f.Value, secret) || strings.Contains(f.Raw, secret) {
				t.Errorf("log[%d] field %s leaked secret!", i, f.Name)
			}
		}
	}
}

func hasSysFC(logs []core.FrameLog, fc string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.EqualFold(l.FC, fc) {
			return true
		}
	}
	return false
}

func TestDataFlagsAnd20PointTypes(t *testing.T) {
	// Verified vector from icsnpp-iccp-main supplemental-state-semantics.zeek: 0xAA
	fl := DecodeDataFlagsByte(0xAA)
	if fl.State != 2 || fl.Validity != ValiditySuspect || fl.Source != SourceEntered || !fl.NormalValue || fl.TSQuality {
		t.Fatalf("unexpected 0xAA decode: %+v", fl)
	}
	if got := fl.Byte(); got != 0xAA {
		t.Fatalf("re-encode 0xAA mismatch: 0x%02X", got)
	}
	if FlagNormalByte != 0x03 {
		t.Fatalf("normal DataFlags must be 0x03, got 0x%02X", FlagNormalByte)
	}
	// StateSupplemental vector: 0x6C => state=1, tag=2, expected=3, reserved=0
	ss := DecodeStateSupplementalByte(0x6C)
	if ss.StateValue != 1 || ss.TagValue != 2 || ss.ExpectedStateValue != 3 || ss.Reserved != 0 {
		t.Fatalf("unexpected 0x6C decode: %+v", ss)
	}
	if ss.Byte() != 0x6C {
		t.Fatalf("re-encode 0x6C mismatch: 0x%02X", ss.Byte())
	}

	if len(All20PointTypes) != 20 {
		t.Fatalf("expected 20 Data_* types, got %d", len(All20PointTypes))
	}
	sample := PointValue{
		RealVal:   123.5,
		DiscVal:   -42,
		StateVal:  StateOpen,
		SuppByte:  0x6C,
		Flags:     0xAA,
		Timestamp: 1700000000,
		TimeMs:    345,
		COV:       9,
	}
	for _, tp := range All20PointTypes {
		dv := EncodePointToMMS(tp, sample, false)
		raw, err := mms.EncodeData(dv)
		if err != nil {
			t.Fatalf("%s encode BER failed: %v", tp, err)
		}
		tlv, _, err := mms.DecodeTLV(raw)
		if err != nil {
			t.Fatalf("%s decode TLV failed: %v", tp, err)
		}
		dv2, err := mms.DecodeData(tlv)
		if err != nil {
			t.Fatalf("%s decode MMS Data failed: %v", tp, err)
		}
		got, err := DecodeMMSPoint(tp, dv2, CompatOptions{})
		if err != nil {
			t.Fatalf("%s DecodeMMSPoint failed: %v", tp, err)
		}
		if tp == TypeStateQ && (dv.Type != "structure" || len(dv.Children) != 2) {
			t.Fatalf("Data_StateQ must be strict 2-component {Bits8, Bits8}, got %+v", dv)
		}
		if strings.HasSuffix(tp, "Extended") && !strings.Contains(tp, "QTimeTagExtended") && got.COV != 9 {
			t.Fatalf("%s COV mismatch: %d", tp, got.COV)
		}
		if strings.Contains(tp, "QTimeTagExtended") && got.TimeMs != 345 {
			t.Fatalf("%s TimeMs mismatch: %d", tp, got.TimeMs)
		}
	}
}

func TestTypeSpecExactISO9506(t *testing.T) {
	// Verify float32 encodes formatWidth=32, exponentWidth=8 (fixing mms's 24 bug).
	tlv, _, err := mms.DecodeTLV(EncodePointTypeSpec(TypeReal))
	if err != nil {
		t.Fatal(err)
	}
	sum := SummarizeTypeSpecTLV(tlv)
	if sum != "float(format=32,exp=8)" {
		t.Fatalf("expected float(format=32,exp=8), got %q", sum)
	}

	// Verify negative variable-length VisibleString(-32) and VisibleString(-255).
	tagTLV, _, err := mms.DecodeTLV(EncodeTagTypeSpec())
	if err != nil {
		t.Fatal(err)
	}
	tagSum := SummarizeTypeSpecTLV(tagTLV)
	if !strings.Contains(tagSum, "bit-string(3)") || !strings.Contains(tagSum, "visible-string(-255)") {
		t.Fatalf("unexpected Tag_Value TypeSpec: %q", tagSum)
	}
	dsTLV, _, err := mms.DecodeTLV(EncodeDSTransferSetTypeSpec(false))
	if err != nil {
		t.Fatal(err)
	}
	dsSum := SummarizeTypeSpecTLV(dsTLV)
	if !strings.Contains(dsSum, "Scope:unsigned(8)") || !strings.Contains(dsSum, "visible-string(-32)") || !strings.Contains(dsSum, "bit-string(5)") {
		t.Fatalf("unexpected DSTransferSet TypeSpec: %q", dsSum)
	}
}

func TestACSEDirectRefAndRedaction(t *testing.T) {
	osi := mms.DefaultOSIParams()
	osi.CallingAPTitle = "1.1.1.999.2"
	osi.CallingAEQual = 12
	osi.AuthEnabled = true
	osi.AuthPassword = "SuperSecretPassword!"
	initReq := mms.EncodeInitiatePDU(false, mms.DefaultInitiateParams(65000))
	aarq := EncodeAARQExt(osi, 3, initReq)
	parsed, err := ParseACSEExt(aarq)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.DirectRef != "1.0.9506.2.1" {
		t.Fatalf("expected direct-reference 1.0.9506.2.1, got %q", parsed.DirectRef)
	}
	if parsed.CallingAPTitle != "1.1.1.999.2" || parsed.CallingAEQual != 12 {
		t.Fatalf("AP-Title/AE-Qual mismatch: %+v", parsed)
	}
	if !parsed.HasAuth || parsed.Password != "SuperSecretPassword!" {
		t.Fatalf("auth parse failed: %+v", parsed)
	}
	safeRaw := RedactAARQPasswordBytes(aarq)
	if strings.Contains(string(safeRaw), "SuperSecretPassword!") {
		t.Fatalf("RedactAARQPasswordBytes failed to mask password")
	}
	_, _, _, fields, _ := DescribeICCP(initReq, "OSI", &parsed, false, CompatOptions{})
	for _, f := range fields {
		if strings.Contains(f.Value, "SuperSecretPassword!") || strings.Contains(f.Raw, "SuperSecretPassword!") {
			t.Fatalf("DescribeICCP leaked password in field %s", f.Name)
		}
	}
}

func TestEndToEndBlocks1245AndBLTAndAuthAndStop(t *testing.T) {
	core.SetLanguage(core.LangZhCN)
	dir := t.TempDir()
	port := freeTCPPort(t)
	sh := &captureHost{dir: dir}
	ch := &captureHost{dir: dir}

	srv := NewServer(sh, NewICCPStore())
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.AuthEnabled = true
	scfg.AuthPassword = "iccp-secret-pw"
	scfg.PostStopReportCount = 1
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.CallingAPTitle = "1.1.1.999.2"
	ccfg.CallingAEQual = 12
	ccfg.AuthEnabled = true
	ccfg.AuthPassword = "iccp-secret-pw"
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start failed: %v", err)
	}

	// Wait for bootstrap
	time.Sleep(150 * time.Millisecond)
	st := cli.Status()
	if st.PeerVersion != "2000.8" {
		t.Fatalf("expected peerVersion 2000.8, got %q", st.PeerVersion)
	}
	if st.BilateralTableID != "BLT-ICC1" {
		t.Fatalf("expected BLT-ICC1, got %q", st.BilateralTableID)
	}

	// Block 1: GetVariableAccessAttributes exact TypeSpec check
	attrs, err := cli.GetVarAttrs(mms.ObjectName{Scope: "domain", DomainID: "ICC1", ItemID: "PT_Real"})
	if err != nil {
		t.Fatalf("GetVarAttrs failed: %v", err)
	}
	if attrs["typeSpec"] != "float(format=32,exp=8)" {
		t.Fatalf("expected float(format=32,exp=8), got %v", attrs["typeSpec"])
	}

	// Block 1: Read unauthorized domain ICC2 (BLT default-deny)
	resICC2, err := cli.Read(mms.VariableAccessSpec{Variables: []mms.ObjectName{{Scope: "domain", DomainID: "ICC2", ItemID: "PEER2_MW"}}})
	if err != nil {
		t.Fatalf("Read ICC2 unexpected transport error: %v", err)
	}
	arr2 := resICC2["results"].([]mms.AccessResult)
	if len(arr2) != 1 || arr2[0].OK || arr2[0].ErrorCode != mms.DAEObjectAccessDenied {
		t.Fatalf("expected DAEObjectAccessDenied for ICC2, got %+v", arr2)
	}

	// Block 1: Define / reject duplicate / Delete DataSet
	dsName := mms.ObjectName{Scope: "domain", DomainID: "ICC1", ItemID: "DS_Test"}
	mems := []mms.ObjectName{
		{Scope: "domain", DomainID: "ICC1", ItemID: VarTransferSetName},
		{Scope: "domain", DomainID: "ICC1", ItemID: VarTransferSetTime},
		{Scope: "domain", DomainID: "ICC1", ItemID: VarDSConditionsDetect},
		{Scope: "domain", DomainID: "ICC1", ItemID: "PT_Real"},
	}
	if _, err := cli.DefineDataSet(dsName, mems); err != nil {
		t.Fatalf("DefineDataSet failed: %v", err)
	}
	if _, err := cli.DefineDataSet(dsName, mems); err == nil {
		t.Fatalf("expected duplicate DefineDataSet to fail")
	}

	// Block 2: Alloc DSTS, Start with Interval=1s + RBE object-change
	tsObj, err := cli.AllocDSTransferSet("ICC1")
	if err != nil {
		t.Fatalf("AllocDSTransferSet failed: %v", err)
	}
	p := DSTransferSetParams{
		DataSetName:           dsName,
		StartTime:             0,
		Interval:              1,
		TLE:                   60,
		BufferTime:            0,
		IntegrityCheck:        0,
		DSConditionsRequested: DSCondIntervalTimeout | DSCondObjectChange,
		RBE:                   true,
		Status:                true,
	}
	if _, err := cli.StartDSTransferSet("ICC1", tsObj.ItemID, p); err != nil {
		t.Fatalf("StartDSTransferSet failed: %v", err)
	}
	// Trigger RBE change
	if _, err := cli.Write(
		mms.VariableAccessSpec{Variables: []mms.ObjectName{{Scope: "domain", DomainID: "ICC1", ItemID: "PT_Real"}}},
		[]mms.DataValue{{Type: "float32", FloatVal: 235.75}},
	); err != nil {
		t.Fatalf("Write PT_Real failed: %v", err)
	}
	time.Sleep(1300 * time.Millisecond)
	if cli.Status().Reports < 2 {
		t.Fatalf("expected >=2 DSTS reports (RBE + periodic), got %d", cli.Status().Reports)
	}
	// Stop DSTS and verify post-stop report tolerated
	if _, err := cli.StopDSTransferSet("ICC1", tsObj.ItemID, p); err != nil {
		t.Fatalf("StopDSTransferSet failed: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := cli.DeleteDataSet(dsName); err != nil {
		t.Fatalf("DeleteDataSet failed: %v", err)
	}

	// Block 4: IM_Transfer_Set + Info_Mess_Header / Info_Buff_64 (redacted by default)
	if _, err := cli.SetIMTransferSet(true); err != nil {
		t.Fatalf("SetIMTransferSet failed: %v", err)
	}
	if err := cli.SendInfoMessage("ICC1", 10, 20, 30, 64, "TOP-SECRET-DISPATCH"); err != nil {
		t.Fatalf("SendInfoMessage failed: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	srvIMs := srv.Store().Snapshot().InfoMessages
	if len(srvIMs) == 0 || !srvIMs[0].Valid || strings.Contains(srvIMs[0].PayloadText, "TOP-SECRET-DISPATCH") {
		t.Fatalf("server IM missing/invalid or not redacted: %+v", srvIMs)
	}

	// Block 5: SBO Select -> Operate (consume-on-operate) + Tag inhibit + Direct Operate
	if _, err := cli.OperateDevice("ICC1", "CB_101", mms.DataValue{Type: "integer", IntVal: 1}); err != nil {
		t.Fatalf("unexpected transport error on unselected operate: %v", err)
	}
	sboRes, err := cli.SelectSBO("ICC1", "CB_101")
	if err != nil {
		t.Fatalf("SelectSBO failed: %v", err)
	}
	if sboRes["results"].([]mms.AccessResult)[0].Value.IntVal <= 0 {
		t.Fatalf("expected positive CheckBackID")
	}
	opRes, err := cli.OperateDevice("ICC1", "CB_101", mms.DataValue{Type: "integer", IntVal: 2})
	if err != nil || !opRes["results"].([]mms.WriteResult)[0].OK {
		t.Fatalf("SBO Operate failed: %v %+v", err, opRes)
	}
	// Second operate without re-select must fail (consume-on-operate)
	opRes2, _ := cli.OperateDevice("ICC1", "CB_101", mms.DataValue{Type: "integer", IntVal: 1})
	if opRes2["results"].([]mms.WriteResult)[0].OK {
		t.Fatalf("expected second operate without select to be denied")
	}
	// Tag inhibit
	if _, err := cli.SetTag("ICC1", "AGC_MW", TagState{Tag: TagOpenAndCloseInhibit, Armed: true, Reason: "Maintenance"}); err != nil {
		t.Fatalf("SetTag failed: %v", err)
	}
	tagRead, err := cli.GetTag("ICC1", "AGC_MW")
	if err != nil || tagRead["tag"].(TagState).Tag != TagOpenAndCloseInhibit {
		t.Fatalf("GetTag mismatch: %v %+v", err, tagRead)
	}
	dirOp, _ := cli.OperateDevice("ICC1", "AGC_MW", mms.DataValue{Type: "float32", FloatVal: 180})
	if dirOp["results"].([]mms.WriteResult)[0].OK {
		t.Fatalf("expected tagged device operate to be denied")
	}
	time.Sleep(100 * time.Millisecond)
	if cli.Status().Events == 0 {
		t.Fatalf("expected EventNotification(s) received")
	}

	// Verify Stop() completes well under 2s with active client connected
	tStop := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatalf("server Stop error: %v", err)
	}
	if time.Since(tStop) > 2*time.Second {
		t.Fatalf("server Stop took too long: %v", time.Since(tStop))
	}
	discDeadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(discDeadline) && !hasSysFC(ch.snapshot(), "DISCONNECT") {
		time.Sleep(15 * time.Millisecond)
	}
	_ = cli.Stop()

	// Audit logs: non-empty Fields, non-empty Name, no secret leak, required SYS events
	sLogs := sh.snapshot()
	cLogs := ch.snapshot()
	assertAllTXRXHaveFields(t, "server", sLogs)
	assertAllTXRXHaveFields(t, "client", cLogs)
	assertNoSecretLeak(t, sLogs, "iccp-secret-pw")
	assertNoSecretLeak(t, cLogs, "iccp-secret-pw")
	for _, fc := range []string{"START", "STOP", "CONNECT", "DISCONNECT"} {
		if !hasSysFC(sLogs, fc) {
			t.Errorf("server missing SYS log FC=%s", fc)
		}
	}
	for _, fc := range []string{"CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(cLogs, fc) {
			t.Errorf("client missing SYS log FC=%s", fc)
		}
	}
}

func TestOptionalTLSMTLSAndAutoCerts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DefaultCertsDirName)
	port := freeTCPPort(t)
	sh := &captureHost{dir: dir}
	ch := &captureHost{dir: dir}

	srv := NewServer(sh, NewICCPStore())
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.TLSMode = TLSModeMTLS
	scfg.TLSPort = port
	scfg.CertsDir = dir
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("mTLS server start failed: %v", err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.TLSMode = TLSModeMTLS
	ccfg.CertsDir = dir
	ccfg.SkipTLSVerify = false // validate against generated Root CA!
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("mTLS client start failed: %v", err)
	}
	defer cli.Stop()

	if !cli.Status().TLSActive {
		t.Fatalf("expected TLSActive=true")
	}
	if _, err := cli.Identify(); err != nil {
		t.Fatalf("mTLS Identify failed: %v", err)
	}
}

func TestCompatSwitchesAndIdleReconnectAndBilingual(t *testing.T) {
	// Bilingual error message assertion
	core.SetLanguage(core.LangZhCN)
	zh := mms.ObjectName{Scope: "vmd", ItemID: "X"}
	_ = zh
	zhErr := core.Tr("测试中文", "Test English")
	if zhErr != "测试中文" {
		t.Fatalf("expected zh, got %q", zhErr)
	}
	core.SetLanguage(core.LangEnUS)
	enErr := core.Tr("测试中文", "Test English")
	if enErr != "Test English" {
		t.Fatalf("expected en, got %q", enErr)
	}
	core.SetLanguage(core.LangZhCN)

	// Compat switches: legacy TASE2_Version + 2-field DataSetName
	dir := t.TempDir()
	port := freeTCPPort(t)
	srv := NewServer(&captureHost{dir: dir}, NewICCPStore())
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.CompatLegacyVersionVar = true
	scfg.CompatTwoFieldDataSetName = true
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cliHost := &captureHost{dir: dir}
	cli := NewClient(cliHost)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	ccfg.CompatLegacyVersionVar = true
	ccfg.CompatTwoFieldDataSetName = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(150 * time.Millisecond)
	if cli.Status().PeerVersion != "2000.8" {
		t.Fatalf("legacy TASE2_Version bootstrap failed: got %q", cli.Status().PeerVersion)
	}

	// Disconnect client connection from server side and verify idle disconnect detection + auto-reconnect
	_, conns := srv.gov.Snapshot(false)
	if len(conns) == 0 {
		t.Fatalf("expected active server connection")
	}
	_ = srv.DisconnectConn(conns[0].ID)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysFC(cliHost.snapshot(), "RECONNECT") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected client to detect idle disconnect and auto-reconnect")
}
