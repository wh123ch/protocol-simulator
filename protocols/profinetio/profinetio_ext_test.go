package profinetio

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestProfinetExtendedBlocksAlarmsAndGSDML(t *testing.T) {
	srv := NewServer(testHost{})
	// Multi-block Connect: AR + IOCR + AlarmCR + ExpectedSubmodule (Slot 1 exists, Slot 9 missing!)
	arUUID := newUUID()
	var req []byte
	req = append(req, encodeARBlockReq(arUUID, 1, "ioc-ext")...)
	var iocrBody bytes.Buffer
	_ = binary.Write(&iocrBody, binary.BigEndian, uint16(1))
	_ = binary.Write(&iocrBody, binary.BigEndian, uint16(10))
	req = append(req, wrapBlock(BlkIOCRBlockReq, iocrBody.Bytes())...)
	var almBody bytes.Buffer
	_ = binary.Write(&almBody, binary.BigEndian, uint16(1))
	_ = binary.Write(&almBody, binary.BigEndian, uint16(20))
	req = append(req, wrapBlock(BlkAlarmCRBlockReq, almBody.Bytes())...)
	var expBody bytes.Buffer
	_ = binary.Write(&expBody, binary.BigEndian, uint16(1))
	_ = binary.Write(&expBody, binary.BigEndian, uint32(0))
	_ = binary.Write(&expBody, binary.BigEndian, uint16(9)) // missing slot 9 -> ModuleDiffBlock
	_ = binary.Write(&expBody, binary.BigEndian, uint32(0x1234))
	req = append(req, wrapBlock(BlkExpectedSubReq, expBody.Bytes())...)

	resStub, st := srv.dispatch(nil, DCERPCPacket{OpNum: OpConnect, Stub: encodeReqStub(4096, req)})
	if st != StatusOK {
		t.Fatalf("multi-block Connect failed: 0x%08X", st)
	}
	_, pnioRes, err := decodeResStub(resStub)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint16]bool{}
	for off := 0; off < len(pnioRes); {
		bt, _, next, perr := parseBlock(pnioRes[off:])
		if perr != nil {
			break
		}
		seen[bt] = true
		off += next
	}
	if !seen[BlkARBlockRes] || !seen[BlkIOCRBlockRes] || !seen[BlkAlarmCRBlockRes] || !seen[BlkModuleDiffBlock] {
		t.Fatalf("expected AR+IOCR+AlarmCR+ModuleDiff in ConnectRes, got %+v", seen)
	}

	// Raise Alarm -> visible in DiagnosisData (0xF00A) -> AckAlarm clears it
	al := srv.RaiseAlarm(1, 1, AlarmTypeDiagnostic, "Wire break Ch0")
	diag, dst := srv.readRecordLocked(0, 0, 1, IdxDiagAllDevice)
	if dst != StatusOK || !strings.Contains(string(diag), "Wire break") {
		t.Fatalf("DiagnosisData missing alarm: %s st=0x%08X", string(diag), dst)
	}
	if !srv.AckAlarm(al.Seq) {
		t.Fatal("AckAlarm returned false")
	}
	diag2, _ := srv.readRecordLocked(0, 0, 1, IdxDiagAllDevice)
	if !strings.Contains(string(diag2), "NO_ACTIVE_DIAGNOSIS") {
		t.Fatalf("DiagnosisData still active after Ack: %s", string(diag2))
	}

	// Standard records
	for _, idx := range []uint16{IdxRealIdentDev, IdxExpectedIdent, IdxARData, IdxAPIData, IdxLogBookData, IdxPDRealData} {
		b, rst := srv.readRecordLocked(0, 0, 1, idx)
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
