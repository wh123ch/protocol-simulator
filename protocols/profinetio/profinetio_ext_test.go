package profinetio

import (
	"bytes"
	"strings"
	"testing"

	"protosim/core"
)

func TestProfinetExtendedBlocksAlarmsAndGSDML(t *testing.T) {
	srv := NewServer(&testHost{})
	// Multi-block Connect: AR + IOCR + AlarmCR + spec ExpectedSubmodule (Slot 1 exists, Slot 9 missing!)
	arUUID := newUUID()
	var req []byte
	req = append(req, encodeARBlockReq(arUUID, 1, "ioc-ext")...)
	req = append(req, encodeIOCRBlockReq(1, 10, RTFrameIDInput, 40, nil)...)
	req = append(req, encodeAlarmCRBlockReq(20)...)
	req = append(req, encodeExpectedSubmoduleBlockReq([]expSubslot{
		{API: 0, Slot: 1, Subslot: 1, ModID: 0x0002, SubID: 1},
		{API: 0, Slot: 9, Subslot: 1, ModID: 0x1234, SubID: 1},
	})...)

	resStub, st := srv.dispatch(nil, DCERPCPacket{OpNum: OpConnect, Stub: encodeReqStub(4096, req)})
	if st != StatusOK {
		t.Fatalf("multi-block Connect failed: 0x%08X", st)
	}
	_, pnioRes, err := decodeResStub(resStub)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint16]bool{}
	var diffBody []byte
	for off := 0; off < len(pnioRes); {
		bt, body, next, perr := parseBlock(pnioRes[off:])
		if perr != nil {
			break
		}
		seen[bt] = true
		if bt == BlkModuleDiffBlock {
			diffBody = body
		}
		off += next
	}
	if !seen[BlkARBlockRes] || !seen[BlkIOCRBlockRes] || !seen[BlkAlarmCRBlockRes] || !seen[BlkARServerBlockRes] || !seen[BlkModuleDiffBlock] {
		t.Fatalf("expected AR+IOCR+AlarmCR+ARServer+ModuleDiff in ConnectRes, got %+v", seen)
	}
	// Check SubmoduleState FormatIndicator=1: Slot 1 OK = 0x8000, Slot 9 Missing = 0x9800.
	if !bytes.Contains(diffBody, []byte{0x80, 0x00}) || !bytes.Contains(diffBody, []byte{0x98, 0x00}) {
		t.Fatalf("ModuleDiffBlock missing expected SubmoduleState 0x8000/0x9800: % X", diffBody)
	}

	// Verify Fault injection error code parsing on OpRead
	g := srv.gov.GetConfig()
	g.FaultRules = []core.FaultRule{
		{ID: "f1", Enabled: true, Op: "ReadImplicit", Action: core.FaultErrorCode, ErrorCode: "0xDE80C200", Remaining: 1},
	}
	srv.ApplyGovernance(g)
	if fo, ok := srv.gov.MatchFault("ReadImplicit", "127.0.0.1:1"); !ok || parseFaultPNIOStatus(fo.ErrorCode, OpReadImplicit) != 0xDE80C200 {
		t.Fatalf("fault rule mismatch: ok=%v fo=%+v", ok, fo)
	}

	// Raise Alarm -> visible in DiagnosisData (0xF00A) -> AckAlarm clears it
	al := srv.RaiseAlarm(1, 1, AlarmTypeDiagnosis, "Wire break Ch0")
	diag, dst := srv.readRecordLocked(OpReadImplicit, 0, 0, 1, IdxDiagAllDevice)
	if dst != StatusOK || !strings.Contains(string(diag), "Wire break") {
		t.Fatalf("DiagnosisData missing alarm: %s st=0x%08X", string(diag), dst)
	}
	if !srv.AckAlarm(al.Seq) {
		t.Fatal("AckAlarm returned false")
	}
	diag2, _ := srv.readRecordLocked(OpReadImplicit, 0, 0, 1, IdxDiagAllDevice)
	if !strings.Contains(string(diag2), "NO_ACTIVE_DIAGNOSIS") {
		t.Fatalf("DiagnosisData still active after Ack: %s", string(diag2))
	}

	// Standard records
	for _, idx := range []uint16{IdxRealIdentDev, IdxExpectedIdent, IdxARData, IdxAPIData, IdxLogBookData, IdxPDRealData} {
		b, rst := srv.readRecordLocked(OpReadImplicit, 0, 0, 1, idx)
		if rst != StatusOK || len(b) == 0 {
			t.Fatalf("record 0x%04X failed: st=0x%08X len=%d", idx, rst, len(b))
		}
	}

	// GSDML parser
	gsd, err := ParseGSDML(`<ISO15745Profile><DeviceIdentity VendorID="0x002A" DeviceID="0x0301"/><ModuleItem ID="ID_DI8" ModuleIdentNumber="0x10"/></ISO15745Profile>`)
	if err != nil || gsd.VendorID != "0x002A" || len(gsd.Modules) == 0 {
		t.Fatalf("GSDML parse failed: %+v err=%v", gsd, err)
	}
}
