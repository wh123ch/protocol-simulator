package s7plus

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu     sync.Mutex
	logs   []core.FrameLog
	events []string
	dir    string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}

func (h *testHost) Emit(event string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, event)
	h.mu.Unlock()
}

func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }

func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func mustHaveFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has EMPTY Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysFC(logs []core.FrameLog, want string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), want) {
			return true
		}
	}
	return false
}

func TestVLQMatchesRealPcapBytes(t *testing.T) {
	u32Cases := []struct {
		hex  string
		want uint32
	}{
		{"00", 0},
		{"7F", 127},
		{"81 69", 233},
		{"87 3E", 0x03BE},
		{"93 76", 0x09F6},
		{"9D 18", 0x0E98},
		{"88 18", 1048},
		{"88 19", 1049},
		{"88 1D", 1053},
		{"88 D0 B8 80 03", 0x8A0E0003},
		{"81 80 80 80 6A", 0x1000006A},
		{"8F FF FF FF 7F", 0xFFFFFFFF},
	}
	for _, tc := range u32Cases {
		raw, err := core.ParseHexString(tc.hex)
		if err != nil {
			t.Fatal(err)
		}
		got, n, err := ReadVarUint32(raw, 0)
		if err != nil || n != len(raw) || got != tc.want {
			t.Fatalf("ReadVarUint32(%s) = (%#x, %d, %v), want (%#x, %d, nil)", tc.hex, got, n, err, tc.want, len(raw))
		}
		enc := AppendVarUint32(nil, tc.want)
		back, n2, err := ReadVarUint32(enc, 0)
		if err != nil || n2 != len(enc) || back != tc.want {
			t.Fatalf("roundtrip varuint32(%#x) -> % X -> (%#x, %d, %v)", tc.want, enc, back, n2, err)
		}
	}

	i32Vals := []int32{0, 1, 63, 64, 127, 128, 16383, 16384, -1, -2, -64, -65, -12, -255, -100000, 100000, 2147483647, -2147483648}
	for _, v := range i32Vals {
		enc := AppendVarInt32(nil, v)
		got, n, err := ReadVarInt32(enc, 0)
		if err != nil || n != len(enc) || got != v {
			t.Fatalf("roundtrip varint32(%d) -> % X -> (%d, %d, %v)", v, enc, got, n, err)
		}
	}

	u64Vals := []uint64{0, 1, 0x7F, 0x3FFF, (1 << 56) - 1, 1 << 56, 0x8000000000000001, ^uint64(0)}
	for _, v := range u64Vals {
		enc := AppendVarUint64(nil, v)
		got, n, err := ReadVarUint64(enc, 0)
		if err != nil || n != len(enc) || got != v {
			t.Fatalf("roundtrip varuint64(%#x) -> % X -> (%#x, %d, %v)", v, enc, got, n, err)
		}
	}

	i64Vals := []int64{0, 1, -1, 63, -64, (1 << 55) - 1, 1 << 55, -(1 << 55), -(1 << 55) - 1, 1<<63 - 1, -1 << 63}
	for _, v := range i64Vals {
		enc := AppendVarInt64(nil, v)
		got, n, err := ReadVarInt64(enc, 0)
		if err != nil || n != len(enc) || got != v {
			t.Fatalf("roundtrip varint64(%d) -> % X -> (%d, %d, %v)", v, enc, got, n, err)
		}
	}
}

func TestRealCapturedFramesRegression(t *testing.T) {
	// 1. Real HMI COTP CR/CC from s7-1200-hmi.pcap #6 / #8
	crHex := "03 00 00 24 1F E0 00 00 01 12 00 C1 02 06 20 C2 10 53 49 4D 41 54 49 43 2D 52 4F 4F 54 2D 48 4D 49 C0 01 0A"
	crRaw, _ := core.ParseHexString(crHex)
	cr, err := ParseCOTP(crRaw[4:])
	if err != nil || cr.Type != COTPCR || FormatTSAP(cr.DstTSAP) != "SIMATIC-ROOT-HMI" || cr.TPDUSize != 0x0A {
		t.Fatalf("CR parse mismatch: %+v err=%v", cr, err)
	}
	if fields := DescribeCOTPFields(crRaw, cr); len(fields) == 0 {
		t.Fatal("CR DescribeCOTPFields empty")
	}

	// 2. Real V1 CreateObject Response from s7-1200-hmi.pcap #12
	createResHex := "03 00 00 89 02 F0 80 72 01 00 7A 32 00 00 04 CA 00 00 00 01 36 11 02 87 3E 87 23 A1 00 00 01 20 82 1F 00 00 A3 81 69 00 15 00 A3 82 32 00 17 00 00 01 3A 82 3B 00 04 82 00 82 3C 00 04 81 40 82 3D 00 04 84 80 C0 40 82 3E 00 04 84 80 C0 40 82 3F 00 15 1B 31 3B 36 45 53 37 20 32 31 31 2D 31 42 45 33 31 2D 30 58 42 30 20 3B 56 33 2E 30 82 40 00 15 05 32 3B 32 38 38 82 41 00 03 00 03 00 A2 00 00 00 00 72 01 00 00"
	createResTPKT, _ := core.ParseHexString(createResHex)
	f, err := ParseFrame(createResTPKT[7:])
	if err != nil {
		t.Fatalf("ParseFrame CreateObject res: %v", err)
	}
	if f.PDUType != PDUTypeConnect || f.Opcode != OpcodeResponse || f.Function != FuncCreateObject || !f.HasTrailer {
		t.Fatalf("CreateObject res header mismatch: %+v", f)
	}
	ec, ids, err := DecodeCreateObjectRes(f.Body)
	if err != nil || ec != 17 || len(ids) != 2 || ids[0] != 0x03BE || ids[1] != 0x03A3 {
		t.Fatalf("DecodeCreateObjectRes = (%d, %#x, %v), want (17, [0x3be 0x3a3], nil)", ec, ids, err)
	}

	// 3. Real V2 GetMultiVariables Req (DB3) from s7-1200-hmi.pcap #25
	gmvReqHex := "03 00 00 5D 02 F0 80 72 02 00 4E 31 00 00 05 4C 00 00 00 04 00 00 03 BE 34 00 00 00 00 02 0C 81 FF CC B5 77 88 D0 B8 80 03 02 93 76 0A 8E FA A6 A8 5C 88 D0 B8 80 03 04 93 76 0E 00 82 00 00 00 04 E8 89 69 00 12 00 00 00 00 89 6A 00 13 00 89 6B 00 04 00 00 00 00 00 00 72 02 00 00"
	gmvReqTPKT, _ := core.ParseHexString(gmvReqHex)
	f, err = ParseFrame(gmvReqTPKT[7:])
	if err != nil || f.Function != FuncGetMultiVariables || f.SessionID != 0x03BE {
		t.Fatalf("GetMultiVar req parse failed: %+v err=%v", f, err)
	}
	linkID, addrs, _, err := DecodeGetMultiVarReq(f.Body)
	if err != nil || linkID != 0 || len(addrs) != 2 || addrs[0].Area1 != Area1DB || addrs[0].Area2 != 3 || addrs[0].LIDs[0] != 10 || addrs[1].LIDs[0] != 14 {
		t.Fatalf("DecodeGetMultiVarReq mismatch: link=%d addrs=%+v err=%v", linkID, addrs, err)
	}

	// 4. Real V2 GetMultiVariables Res from s7-1200-hmi.pcap #22
	gmvResHex := "03 00 00 2C 02 F0 80 72 02 00 1D 32 00 00 05 4C 00 00 00 03 34 00 01 00 08 01 02 00 08 32 03 00 08 32 00 00 00 00 00 00 72 02 00 00"
	gmvResTPKT, _ := core.ParseHexString(gmvResHex)
	f, err = ParseFrame(gmvResTPKT[7:])
	if err != nil {
		t.Fatalf("GetMultiVar res parse failed: %v", err)
	}
	ec, vals, errs, err := DecodeGetMultiVarRes(f.Body)
	if err != nil || ec != 0 || len(errs) != 0 || len(vals) != 3 || vals[0].Value.IntVal != 1 || vals[1].Value.IntVal != 50 {
		t.Fatalf("DecodeGetMultiVarRes mismatch: ec=%d vals=%+v errs=%+v err=%v", ec, vals, errs, err)
	}

	// 5. Real V2 GetMultiVariables Res WITH 32-byte S7-1511 FW V1.0 integrity digest (S7-1511_db2_var1_HMI.pcap #17)
	s1511Hex := "03 00 00 42 02 F0 80 72 02 00 33 32 00 00 05 4C 00 00 00 04 34 00 01 80 0A 1A 00 00 06 20 7B F6 DA F8 1D F6 DF C2 A1 E0 02 49 7A 2E 4F F7 3E 6F F8 11 40 E0 27 F6 09 38 72 84 07 66 EB 73 72 02 00 00"
	s1511TPKT, _ := core.ParseHexString(s1511Hex)
	f, err = ParseFrame(s1511TPKT[7:])
	if err != nil || !f.HasIntegrityID || f.IntegrityID != 6 || f.DigestLen != 32 {
		t.Fatalf("S7-1511 integrity parse mismatch: has=%v id=%d dlen=%d err=%v", f.HasIntegrityID, f.IntegrityID, f.DigestLen, err)
	}
	ec, vals, _, err = DecodeGetMultiVarRes(f.Body)
	if err != nil || ec != 0 || len(vals) != 1 || vals[0].Value.UintVal != 0x1A {
		t.Fatalf("S7-1511 value decode mismatch: ec=%d vals=%+v err=%v", ec, vals, err)
	}

	// 6. Real V2 SetMultiVariables Res (s7-1200-hmi.pcap #17)
	smvResHex := "03 00 00 1F 02 F0 80 72 02 00 10 32 00 00 05 42 00 00 00 02 34 00 00 00 00 00 00 72 02 00 00"
	smvResTPKT, _ := core.ParseHexString(smvResHex)
	f, err = ParseFrame(smvResTPKT[7:])
	if err != nil || f.Function != FuncSetMultiVariables {
		t.Fatalf("SetMultiVar res mismatch: %+v err=%v", f, err)
	}
	if ec, _, err = DecodeSetMultiVarRes(f.Body); err != nil || ec != 0 {
		t.Fatalf("DecodeSetMultiVarRes = (%d, %v)", ec, err)
	}

	// 7. Real V2 Notification (0x33) from V13_1200_...pcapng #35 & error item from #36
	notifHex := "03 00 00 33 02 F0 80 72 02 00 24 33 10 00 00 6A 04 00 00 00 00 00 01 01 92 FF FF FF FF 00 07 03 E9 92 FF FF FF FE 00 07 00 02 00 00 00 00 00 72 02 00 00"
	notifTPKT, _ := core.ParseHexString(notifHex)
	f, err = ParseFrame(notifTPKT[7:])
	if err != nil || f.Opcode != OpcodeNotification {
		t.Fatalf("Notification frame mismatch: %+v err=%v", f, err)
	}
	nmsg, err := DecodeNotificationBody(f.Body)
	if err != nil || nmsg.SubscrObjID != 0x1000006A || nmsg.SeqNum != 1 || len(nmsg.Items) != 2 {
		t.Fatalf("DecodeNotificationBody mismatch: %+v err=%v", nmsg, err)
	}
	if nmsg.Items[0].Value.IntVal != 1001 || nmsg.Items[1].Value.IntVal != 2 {
		t.Fatalf("Notification values mismatch: %+v", nmsg.Items)
	}
	notifErrHex := "03 00 00 2F 02 F0 80 72 02 00 20 33 10 00 00 6A 04 00 00 00 00 00 01 01 92 FF FF FF FF 00 07 08 17 13 FF FF FF FE 00 00 00 00 00 72 02 00 00"
	notifErrTPKT, _ := core.ParseHexString(notifErrHex)
	fe, err := ParseFrame(notifErrTPKT[7:])
	if err != nil {
		t.Fatal(err)
	}
	nerr, err := DecodeNotificationBody(fe.Body)
	if err != nil || len(nerr.Items) != 2 || !nerr.Items[1].IsError || nerr.Items[1].ReturnCode != NotifRetAccessError {
		t.Fatalf("Notification error item mismatch: %+v err=%v", nerr, err)
	}

	// 8. Real GetLink (0x0524), BeginSequence (0x0556), EndSequence (0x0560) from S7-1200-Uploading-OB1-TIAV12.pcap
	glResHex := "03 00 00 5F 02 F0 80 72 02 00 50 32 00 00 05 24 00 00 00 0A 34 00 10 88 E1 01 02 88 E1 01 03 88 E1 01 04 88 E1 01 05 88 E1 01 06 88 E1 01 07 88 E1 01 08 88 E1 01 09 88 E1 01 0A 88 E1 01 0B 00 00 00 21 00 00 00 41 00 00 00 40 00 00 00 33 00 00 00 34 00 00 00 32 00 00 00 00 72 02 00 00"
	glTPKT, _ := core.ParseHexString(glResHex)
	f, err = ParseFrame(glTPKT[7:])
	if err != nil || f.Function != FuncGetLink {
		t.Fatalf("GetLink res mismatch: %+v err=%v", f, err)
	}
	bsResHex := "03 00 00 24 02 F0 80 72 02 00 15 32 00 00 05 56 00 00 00 25 34 00 00 12 10 00 00 6A 00 00 00 00 72 02 00 00"
	bsTPKT, _ := core.ParseHexString(bsResHex)
	if fb, err := ParseFrame(bsTPKT[7:]); err != nil || fb.Function != FuncBeginSequence {
		t.Fatalf("BeginSequence res mismatch: %+v err=%v", fb, err)
	}
	esResHex := "03 00 00 1E 02 F0 80 72 02 00 0F 32 00 00 05 60 00 00 00 28 34 00 00 00 00 00 72 02 00 00"
	esTPKT, _ := core.ParseHexString(esResHex)
	if fs, err := ParseFrame(esTPKT[7:]); err != nil || fs.Function != FuncEndSequence {
		t.Fatalf("EndSequence res mismatch: %+v err=%v", fs, err)
	}

	// 9. Dynamically scan all real .pcap files in doc/test-traces if present on disk.
	traceDir := filepath.Join("..", "..", "docs", "S7-PLUS", "docs", "s7commwireshark-master", "doc", "test-traces")
	if entries, err := os.ReadDir(traceDir); err == nil {
		parsedCount := 0
		for _, e := range entries {
			if !strings.HasSuffix(strings.ToLower(e.Name()), ".pcap") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(traceDir, e.Name()))
			if err != nil || len(data) < 24 || binary.LittleEndian.Uint32(data[:4]) != 0xA1B2C3D4 {
				continue
			}
			lt := binary.LittleEndian.Uint32(data[20:24])
			off := 24
			for off+16 <= len(data) {
				incl := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
				off += 16
				if off+incl > len(data) {
					break
				}
				pkt := data[off : off+incl]
				off += incl
				pay := extractTCPPayload102(pkt, lt)
				if len(pay) >= 12 && pay[0] == 0x03 && pay[1] == 0x00 && pay[5] == COTPDT && pay[7] == ProtocolByte {
					pf, perr := ParseFrame(pay[7:])
					if perr == nil && pf.HasTrailer {
						fields := DescribeS7PlusFields(pay, pf)
						if len(fields) == 0 {
							t.Errorf("empty fields for %s frame", e.Name())
						}
						parsedCount++
					}
				}
			}
		}
		if parsedCount < 10 {
			t.Fatalf("expected >=10 real pcap 0x72 frames parsed dynamically, got %d", parsedCount)
		}
		t.Logf("Dynamically parsed and described %d real 0x72 frames from .pcap traces", parsedCount)
	}
}

func extractTCPPayload102(pkt []byte, linkType uint32) []byte {
	ipOff := 14
	var ethType uint16
	switch linkType {
	case 1:
		if len(pkt) < 34 {
			return nil
		}
		ethType = binary.BigEndian.Uint16(pkt[12:14])
		if ethType == 0x8100 {
			ethType = binary.BigEndian.Uint16(pkt[16:18])
			ipOff = 18
		}
	case 113:
		if len(pkt) < 36 {
			return nil
		}
		ethType = binary.BigEndian.Uint16(pkt[14:16])
		ipOff = 16
	default:
		return nil
	}
	if ethType != 0x0800 || ipOff+20 > len(pkt) || pkt[ipOff+9] != 6 {
		return nil
	}
	ihl := int(pkt[ipOff]&0x0F) * 4
	ipTot := int(binary.BigEndian.Uint16(pkt[ipOff+2 : ipOff+4]))
	tcpOff := ipOff + ihl
	if tcpOff+20 > len(pkt) {
		return nil
	}
	sport := binary.BigEndian.Uint16(pkt[tcpOff : tcpOff+2])
	dport := binary.BigEndian.Uint16(pkt[tcpOff+2 : tcpOff+4])
	if sport != 102 && dport != 102 {
		return nil
	}
	doff := int((pkt[tcpOff+12]>>4)&0x0F) * 4
	payOff := tcpOff + doff
	payEnd := ipOff + ipTot
	if payOff >= payEnd || payEnd > len(pkt) {
		return nil
	}
	return pkt[payOff:payEnd]
}

func TestV3BoundaryExplicitRejection(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	conn, err := net.DialTimeout("tcp", srv.SnapshotMap()["listenAddr"].(string), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Complete COTP handshake first
	_, _ = conn.Write(BuildTPKT(EncodeCOTPCR(1, DefaultSrcTSAPBytes, []byte(DefaultDstTSAPHMI), 0x0A)))
	if _, _, err := ReadTPKT(conn); err != nil {
		t.Fatal(err)
	}

	// Send synthetic V3 (0x03 DataFW1_5) frame with 32-byte digest placeholder after header
	var data []byte
	data = append(data, 0x20)
	data = append(data, make([]byte, 32)...)
	data = append(data, OpcodeRequest, 0, 0, 0x05, 0x4C, 0, 0, 0, 7, 0, 0, 1, 1, 0x34)
	v3 := BuildFrame(PDUTypeDataFW1_5, data)
	_, _ = conn.Write(BuildTPKTDT(v3))

	respTPKT, cotpRaw, err := ReadTPKT(conn)
	if err != nil {
		t.Fatal(err)
	}
	cotp, err := ParseCOTP(cotpRaw)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := ParseFrame(cotp.Data)
	if err != nil {
		t.Fatalf("expected honest V2 error response, got err=%v raw=% X", err, respTPKT)
	}
	ec, _, _, _ := DecodeReturnValue(rf.Body, 0)
	if ec != ErrSessionDelegitimated {
		t.Fatalf("expected ErrSessionDelegitimated (22), got %d", ec)
	}
	time.Sleep(50 * time.Millisecond)
	logs := sh.snapshot()
	if !hasSysFC(logs, "V3_REJECT") {
		t.Fatalf("expected V3_REJECT SYS log, got %+v", logs)
	}
	mustHaveFields(t, "v3-server", logs)
}

func TestEndToEndClientServerAndLifecycle(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	sraw, _ := json.Marshal(sCfg)
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}

	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srvInst.Stop()
		t.Fatal(err)
	}
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.AutoReconnect = true
	cCfg.ReconnectIntervalMs = 500
	craw, _ := json.Marshal(cCfg)
	if err := cliInst.Start(craw); err != nil {
		_ = srvInst.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cliInst.Stop() }()

	// 1. Explore symbolic tree
	expAny, err := cliInst.Invoke("explore", json.RawMessage(`{"area":"0x00000003"}`))
	if err != nil {
		t.Fatalf("explore: %v", err)
	}
	expMap := expAny.(map[string]any)
	tags := expMap["tags"].([]ExploredTag)
	if len(tags) < 10 {
		t.Fatalf("expected >=10 explored tags, got %d", len(tags))
	}

	// 2. GetMultiVariables read
	readAny, err := cliInst.Invoke("get_multi_variables", json.RawMessage(`{"items":[{"name":"DB1.Temp","area":"DB","dbNumber":1,"lid":12},{"name":"DB1.Counter","area":"DB","dbNumber":1,"lid":15},{"name":"DB1.Label","area":"DB","dbNumber":1,"lid":16}]}`))
	if err != nil {
		t.Fatalf("get_multi_variables: %v", err)
	}
	readRes := readAny.([]VarResult)
	if readRes[0].Value != "42.5" || readRes[1].Value != "1024" || readRes[2].Value != "LINE-A-BATCH-01" {
		t.Fatalf("unexpected initial read values: %+v", readRes)
	}

	// 3. Subscribe and receive unsolicited 0x33 Notification upon SetMultiVariables write
	subAny, err := cliInst.Invoke("subscribe", json.RawMessage(`{"name":"Sub_Test","rateMs":500,"items":[{"name":"DB1.Temp","area":"DB","dbNumber":1,"lid":12}]}`))
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	sub := subAny.(*ClientSubscription)

	if _, err := cliInst.Invoke("set_multi_variables", json.RawMessage(`{"items":[{"name":"DB1.Temp","area":"DB","dbNumber":1,"lid":12,"dataType":"Real","value":"61.25"}]}`)); err != nil {
		t.Fatalf("set_multi_variables: %v", err)
	}
	// Verify server pushed notification while client waits
	deadline := time.Now().Add(2 * time.Second)
	gotNotif := false
	for time.Now().Before(deadline) {
		snapAny, _ := cliInst.Invoke("get_snapshot", nil)
		notifs := snapAny.(map[string]any)["notifications"].([]NotifEvent)
		if len(notifs) > 0 && notifs[0].Items[0].ValueStr == "61.25" {
			gotNotif = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotNotif {
		snapAny, _ := cliInst.Invoke("get_snapshot", nil)
		t.Fatalf("client did not receive unsolicited 0x33 Notification with 61.25; snap=%+v srvLogs=%+v cliLogs=%+v", snapAny, sh.snapshot(), ch.snapshot())
	}

	// 4. GetLink, SetVariable, BeginSequence/EndSequence, KeepAlive, SendRawHex, Unsubscribe
	if _, err := cliInst.Invoke("get_link", json.RawMessage(`{"rid":"0x31"}`)); err != nil {
		t.Fatalf("get_link: %v", err)
	}
	if _, err := cliInst.Invoke("set_variable", json.RawMessage(`{"objId":"0x10000001","aid":1049,"dataType":"UDInt","value":"800"}`)); err != nil {
		t.Fatalf("set_variable: %v", err)
	}
	if _, err := cliInst.Invoke("begin_sequence", nil); err != nil {
		t.Fatalf("begin_sequence: %v", err)
	}
	if _, err := cliInst.Invoke("end_sequence", nil); err != nil {
		t.Fatalf("end_sequence: %v", err)
	}
	if _, err := cliInst.Invoke("keep_alive", nil); err != nil {
		t.Fatalf("keep_alive: %v", err)
	}
	if _, err := cliInst.Invoke("send_raw_hex", json.RawMessage(`{"hex":"72 FF 09 00"}`)); err != nil {
		t.Fatalf("send_raw_hex: %v", err)
	}
	if _, err := cliInst.Invoke("unsubscribe", json.RawMessage(`{"subId":`+strconvUint(sub.ID)+`}`)); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}

	// 5. Server Stop() must finish in <2s with active client open + client detects idle disconnect
	stopDone := make(chan error, 1)
	go func() { stopDone <- srvInst.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("server Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop hung >2s with active client connection")
	}

	discDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(discDeadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not detect idle disconnect: %+v", ch.snapshot())
	}

	// 6. Restart server on same port and verify client auto-reconnects
	if err := srvInst.Start(sraw); err != nil {
		t.Fatalf("restart server: %v", err)
	}
	defer func() { _ = srvInst.Stop() }()

	recDeadline := time.Now().Add(3 * time.Second)
	reconnected := false
	for time.Now().Before(recDeadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONNECT") && !l.IsError {
				reconnected = true
				break
			}
		}
		if reconnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("client did not auto-reconnect: %+v", ch.snapshot())
	}

	// 7. Audit TX/RX Fields + server lifecycle SYS events
	sLogs := sh.snapshot()
	cLogs := ch.snapshot()
	mustHaveFields(t, "server", sLogs)
	mustHaveFields(t, "client", cLogs)
	for _, want := range []string{"START", "STOP", "CONNECT", "DISCONNECT"} {
		if !hasSysFC(sLogs, want) {
			t.Errorf("server missing SYS event %s", want)
		}
	}
	for _, want := range []string{"CONNECT", "DISCONNECT", "RECONNECT"} {
		if !hasSysFC(cLogs, want) {
			t.Errorf("client missing SYS event %s", want)
		}
	}

	// 8. Verify config file written in ConfigDir
	cfgFile := filepath.Join(sh.dir, ServerConfigFileName)
	if _, err := os.Stat(cfgFile); err != nil {
		t.Fatalf("expected persisted config file %s: %v", cfgFile, err)
	}
}

func strconvUint(v uint32) string {
	b, _ := json.Marshal(v)
	return string(b)
}
