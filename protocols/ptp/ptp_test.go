package ptp

import (
	"encoding/binary"
	"encoding/json"
	"net"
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

func freeAdjacentUDPPorts(t *testing.T) (int, int) {
	t.Helper()
	ev, gen, err := bindAdjacentUDPPair("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ep := ev.LocalAddr().(*net.UDPAddr).Port
	gp := gen.LocalAddr().(*net.UDPAddr).Port
	_ = ev.Close()
	_ = gen.Close()
	return ep, gp
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Fatalf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Fatalf("%s log[%d] %s field[%d] empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestCodecHeaderTimestampAndAllMessages(t *testing.T) {
	// 48-bit seconds timestamp roundtrip (above 32-bit boundary to prove full 48-bit support)
	bigTS := Timestamp{Seconds: (uint64(0x1234) << 32) | 0x56789ABC, Nanoseconds: 987654321}
	var buf10 [10]byte
	EncodeTimestamp(buf10[:], bigTS)
	decTS := DecodeTimestamp(buf10[:])
	if decTS != bigTS {
		t.Fatalf("48-bit timestamp mismatch: got %+v want %+v", decTS, bigTS)
	}
	if binary.BigEndian.Uint16(buf10[0:2]) != 0x1234 || binary.BigEndian.Uint32(buf10[2:6]) != 0x56789ABC || binary.BigEndian.Uint32(buf10[6:10]) != 987654321 {
		t.Fatalf("wire timestamp layout wrong: %X", buf10)
	}

	cid1, err := ParseClockIdentity("00:1B:1B:FF:FE:00:00:01")
	if err != nil {
		t.Fatal(err)
	}
	cid2, err := ParseClockIdentity("00-1B-1B-FF-FE-00-01-01")
	if err != nil {
		t.Fatal(err)
	}
	src := PortIdentity{ClockID: cid1, PortNumber: 1}
	reqPort := PortIdentity{ClockID: cid2, PortNumber: 2}
	nowTS := TimeToTimestamp(time.Date(2027, 1, 2, 11, 22, 33, 444555666, time.UTC))

	cases := []struct {
		name    string
		msg     Message
		wantLen int
	}{
		{
			name: "Sync-2step",
			msg: Message{
				Header: Header{
					MessageType: MsgSync, MinorVersionPTP: MinorVersion2019, VersionPTP: 2,
					DomainNumber: 24, Flags: FlagTwoStep | FlagUnicast | FlagPtpTimescale,
					CorrectionField: NsToCorrScaled(1500), SourcePortIdentity: src, SequenceID: 11,
					ControlField: ControlSync, LogMessageInterval: -1,
				},
				Timestamp: nowTS,
			},
			wantLen: SyncSize,
		},
		{
			name: "Delay_Req",
			msg: Message{
				Header: Header{
					MessageType: MsgDelayReq, VersionPTP: 2, DomainNumber: 0,
					Flags: FlagUnicast, SourcePortIdentity: reqPort, SequenceID: 12,
					ControlField: ControlDelayReq, LogMessageInterval: 0x7F,
				},
				Timestamp: nowTS,
			},
			wantLen: DelayReqSize,
		},
		{
			name: "Follow_Up",
			msg: Message{
				Header: Header{
					MessageType: MsgFollowUp, VersionPTP: 2, DomainNumber: 24,
					Flags: FlagUnicast, CorrectionField: NsToCorrScaled(-250),
					SourcePortIdentity: src, SequenceID: 11, ControlField: ControlFollowUp,
				},
				Timestamp: nowTS,
			},
			wantLen: FollowUpSize,
		},
		{
			name: "Delay_Resp",
			msg: Message{
				Header: Header{
					MessageType: MsgDelayResp, VersionPTP: 2, DomainNumber: 0,
					Flags: FlagUnicast, CorrectionField: NsToCorrScaled(300),
					SourcePortIdentity: src, SequenceID: 12, ControlField: ControlDelayResp,
				},
				Timestamp: nowTS, RequestingPortID: reqPort,
			},
			wantLen: DelayRespSize,
		},
		{
			name: "Pdelay_Req",
			msg: Message{
				Header: Header{
					MessageType: MsgPdelayReq, VersionPTP: 2, DomainNumber: 0,
					Flags: FlagUnicast, SourcePortIdentity: reqPort, SequenceID: 21,
				},
				Timestamp: nowTS,
			},
			wantLen: PdelayReqSize,
		},
		{
			name: "Pdelay_Resp",
			msg: Message{
				Header: Header{
					MessageType: MsgPdelayResp, VersionPTP: 2, DomainNumber: 0,
					Flags: FlagTwoStep | FlagUnicast, SourcePortIdentity: src, SequenceID: 21,
				},
				Timestamp: nowTS, RequestingPortID: reqPort,
			},
			wantLen: PdelayRespSize,
		},
		{
			name: "Pdelay_Resp_Follow_Up",
			msg: Message{
				Header: Header{
					MessageType: MsgPdelayRespFollowUp, VersionPTP: 2, DomainNumber: 0,
					Flags: FlagUnicast, SourcePortIdentity: src, SequenceID: 21,
				},
				Timestamp: nowTS, RequestingPortID: reqPort,
			},
			wantLen: PdelayRespFollowUpSize,
		},
		{
			name: "Announce",
			msg: Message{
				Header: Header{
					MessageType: MsgAnnounce, VersionPTP: 2, DomainNumber: 0,
					Flags: FlagTwoStep | FlagUtcOffsetValid | FlagPtpTimescale | FlagTimeTraceable | FlagFreqTraceable,
					SourcePortIdentity: src, SequenceID: 99, LogMessageInterval: 0,
				},
				Timestamp:        nowTS,
				CurrentUtcOffset: 37,
				GMPriority1:      100,
				GMClockQuality: ClockQuality{
					ClockClass: 6, ClockAccuracy: ClockAccuracyWithin25ns, OffsetScaledLogVariance: 0x436A,
				},
				GMPriority2:  120,
				GMIdentity:   cid1,
				StepsRemoved: 1,
				TimeSource:   TimeSourceGPS,
			},
			wantLen: AnnounceSize,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := tc.msg.Encode()
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if len(raw) != tc.wantLen {
				t.Fatalf("len=%d want=%d", len(raw), tc.wantLen)
			}
			if gotMsgLen := int(binary.BigEndian.Uint16(raw[2:4])); gotMsgLen != tc.wantLen {
				t.Fatalf("header messageLength=%d want=%d", gotMsgLen, tc.wantLen)
			}
			dec, err := Decode(raw)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if dec.Header.VersionPTP != 2 || dec.Header.SequenceID != tc.msg.Header.SequenceID ||
				dec.Header.CorrectionField != tc.msg.Header.CorrectionField ||
				dec.Header.SourcePortIdentity != tc.msg.Header.SourcePortIdentity ||
				dec.Timestamp != tc.msg.Timestamp {
				t.Fatalf("roundtrip mismatch:\ngot =%+v\nwant=%+v", dec, tc.msg)
			}
			if tc.msg.Header.MessageType == MsgAnnounce {
				if dec.CurrentUtcOffset != 37 || dec.GMPriority1 != 100 || dec.GMClockQuality.ClockClass != 6 ||
					dec.GMClockQuality.ClockAccuracy != ClockAccuracyWithin25ns || dec.GMClockQuality.OffsetScaledLogVariance != 0x436A ||
					dec.GMPriority2 != 120 || dec.GMIdentity != cid1 || dec.StepsRemoved != 1 || dec.TimeSource != TimeSourceGPS {
					t.Fatalf("announce fields mismatch: %+v", dec)
				}
			}
			_, _, fields, isErr := DescribePacket(raw)
			if isErr || len(fields) < 12 {
				t.Fatalf("DescribePacket(%s) unexpected isErr=%v len(fields)=%d", tc.name, isErr, len(fields))
			}
			for _, f := range fields {
				if strings.TrimSpace(f.Name) == "" {
					t.Fatalf("DescribePacket(%s) empty field Name", tc.name)
				}
			}
		})
	}

	// Malformed / short / bad version / bad length must return error and non-empty Fields
	badVer := make([]byte, SyncSize)
	badVer[0] = MsgSync
	badVer[1] = 0x01 // versionPTP = 1
	binary.BigEndian.PutUint16(badVer[2:4], SyncSize)

	badLen := make([]byte, SyncSize)
	badLen[0] = MsgSync
	badLen[1] = 0x02
	binary.BigEndian.PutUint16(badLen[2:4], 100) // exceeds payload

	for _, raw := range [][]byte{{}, {0x00}, {0x00, 0x02}, make([]byte, 33), badVer, badLen} {
		if _, err := Decode(raw); err == nil {
			t.Fatalf("expected Decode error for malformed len=%d", len(raw))
		}
		_, _, fields, isErr := DescribePacket(raw)
		if !isErr || len(fields) == 0 {
			t.Fatalf("DescribePacket malformed len=%d: isErr=%v len(fields)=%d", len(raw), isErr, len(fields))
		}
	}
}

func TestE2EAndP2POffsetDelayMathWithCorrectionAndSkew(t *testing.T) {
	base := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	// Master ahead of slave by +50 ms (+50_000_000 ns), one-way path delay = 5 ms (5_000_000 ns).
	// IEEE 1588 sign convention: offsetFromMaster = slave - master = -50_000_000 ns.
	t1 := TimeToTimestamp(base.Add(50 * time.Millisecond))
	t2 := TimeToTimestamp(base.Add(5 * time.Millisecond).Add(1000 * time.Nanosecond))  // +1us TC residence on Sync
	t3 := TimeToTimestamp(base.Add(10 * time.Millisecond))
	t4 := TimeToTimestamp(base.Add(65 * time.Millisecond).Add(2000 * time.Nanosecond)) // +2us TC residence on Delay_Req

	corrSync := NsToCorrScaled(400)
	corrFup := NsToCorrScaled(600)       // sum = 1000 ns
	corrDelayResp := NsToCorrScaled(2000)

	offNs, delNs := CalcE2EOffsetDelay(t1, t2, t3, t4, corrSync, corrFup, corrDelayResp)
	if offNs != -50_000_000 {
		t.Fatalf("E2E offset mismatch: got %d want -50000000", offNs)
	}
	if delNs != 5_000_000 {
		t.Fatalf("E2E meanPathDelay mismatch: got %d want 5000000", delNs)
	}

	// Fractional sub-nanosecond correction sum (0.5 + 0.5 = 1 ns)
	offFrac, delFrac := CalcE2EOffsetDelay(t1, t2, t3, t4, 32768+NsToCorrScaled(400), 32768+NsToCorrScaled(599), corrDelayResp)
	if offFrac != -50_000_000 || delFrac != 5_000_000 {
		t.Fatalf("E2E fractional corr mismatch: off=%d del=%d", offFrac, delFrac)
	}

	// P2P: requester sends at t1=0, responder receives at t2=50ms+5ms=55ms,
	// responder replies at t3=57ms, requester receives at t4=12ms (+3us TC residence).
	p1 := TimeToTimestamp(base)
	p2 := TimeToTimestamp(base.Add(55 * time.Millisecond))
	p3 := TimeToTimestamp(base.Add(57 * time.Millisecond))
	p4 := TimeToTimestamp(base.Add(12*time.Millisecond + 3000*time.Nanosecond))
	linkDelay := CalcP2PLinkDelay(p1, p2, p3, p4, NsToCorrScaled(1000), NsToCorrScaled(2000))
	if linkDelay != 5_000_000 {
		t.Fatalf("P2P meanLinkDelay mismatch: got %d want 5000000", linkDelay)
	}
	p2pOff := CalcP2POffset(t1, t2, corrSync, corrFup, linkDelay)
	if p2pOff != -50_000_000 {
		t.Fatalf("P2P offset mismatch: got %d want -50000000", p2pOff)
	}
}

func TestBMCAComparison(t *testing.T) {
	cidA, _ := ParseClockIdentity("00:00:00:00:00:00:00:01")
	cidB, _ := ParseClockIdentity("00:00:00:00:00:00:00:02")
	rx := PortIdentity{ClockID: cidB, PortNumber: 1}

	baseA := BMCADataset{
		GMIdentity: cidA, GMPriority1: 128,
		GMClockQuality: ClockQuality{ClockClass: 6, ClockAccuracy: 0x21, OffsetScaledLogVariance: 0x4E5D},
		GMPriority2: 128, StepsRemoved: 0,
		Sender: PortIdentity{ClockID: cidA, PortNumber: 1}, Receiver: rx,
	}
	baseB := BMCADataset{
		GMIdentity: cidB, GMPriority1: 128,
		GMClockQuality: ClockQuality{ClockClass: 6, ClockAccuracy: 0x21, OffsetScaledLogVariance: 0x4E5D},
		GMPriority2: 128, StepsRemoved: 0,
		Sender: PortIdentity{ClockID: cidB, PortNumber: 1}, Receiver: rx,
	}

	// Priority1
	b1 := baseB
	b1.GMPriority1 = 64
	if cmp, reason := CompareBMCA(baseA, b1); cmp >= 0 || reason != "priority1" {
		t.Fatalf("expected B better by priority1, got cmp=%d reason=%s", cmp, reason)
	}
	// ClockClass
	b2 := baseB
	b2.GMClockQuality.ClockClass = 135
	if cmp, reason := CompareBMCA(baseA, b2); cmp <= 0 || reason != "clockClass" {
		t.Fatalf("expected A better by clockClass, got cmp=%d reason=%s", cmp, reason)
	}
	// ClockAccuracy
	b3 := baseB
	b3.GMClockQuality.ClockAccuracy = 0x20
	if cmp, reason := CompareBMCA(baseA, b3); cmp >= 0 || reason != "clockAccuracy" {
		t.Fatalf("expected B better by clockAccuracy, got cmp=%d reason=%s", cmp, reason)
	}
	// Priority2
	b4 := baseB
	b4.GMPriority2 = 200
	if cmp, reason := CompareBMCA(baseA, b4); cmp <= 0 || reason != "priority2" {
		t.Fatalf("expected A better by priority2, got cmp=%d reason=%s", cmp, reason)
	}
	// Tie-break by GM Identity
	if cmp, reason := CompareBMCA(baseA, baseB); cmp <= 0 || reason != "gmIdentity" {
		t.Fatalf("expected A better by gmIdentity, got cmp=%d reason=%s", cmp, reason)
	}
	// Topology tie-break (same GMIdentity, stepsRemoved)
	t1 := baseA
	t2 := baseA
	t2.StepsRemoved = 2
	if cmp, reason := CompareBMCA(t1, t2); cmp <= 0 || reason != "stepsRemoved" {
		t.Fatalf("expected t1 better by stepsRemoved, got cmp=%d reason=%s", cmp, reason)
	}
}

func TestLoopbackTwoStepOneStepP2PFaultAndStop(t *testing.T) {
	evPort, genPort := freeAdjacentUDPPorts(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.EventPort = evPort
	scfg.GeneralPort = genPort
	scfg.TwoStep = true
	scfg.TimeOffsetNs = 50_000_000 // GM ahead by +50ms -> slave offset ~ -50ms
	scfg.AnnounceIntervalMs = 0
	scfg.SyncIntervalMs = 0
	scfg.LogEveryN = 1
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	stopServer := func() {
		done := make(chan struct{})
		go func() { _ = srv.Stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("PTP server Stop() exceeded 2s")
		}
	}
	defer stopServer()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.EventPort = evPort
	ccfg.GeneralPort = genPort
	ccfg.LocalHost = "127.0.0.1"
	ccfg.TimeoutMs = 1500
	ccfg.LogEveryN = 1
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Register slave on server with initial Delay_Req
	if _, err := cli.SendDelayReq(); err != nil {
		t.Fatalf("initial Delay_Req failed: %v", err)
	}

	// 2. Trigger Announce and verify BMCA best master populated
	sentAnn, err := srv.TriggerAnnounce()
	if err != nil || sentAnn != 1 {
		t.Fatalf("TriggerAnnounce sent=%d err=%v", sentAnn, err)
	}
	time.Sleep(50 * time.Millisecond)
	snap := cli.SnapshotMap()
	if snap["bestMaster"] == nil {
		t.Fatal("expected bestMaster populated after Announce")
	}

	// 3. 2-step Sync + Follow_Up + E2E Delay_Req
	sentSync, err := srv.TriggerSync()
	if err != nil || sentSync != 1 {
		t.Fatalf("TriggerSync(2-step) sent=%d err=%v", sentSync, err)
	}
	time.Sleep(50 * time.Millisecond)
	rec2, err := cli.SendDelayReq()
	if err != nil {
		t.Fatalf("E2E 2-step measurement failed: %v", err)
	}
	if !rec2.HasSync || !rec2.TwoStep || !rec2.Valid {
		t.Fatalf("expected valid 2-step E2E record: %+v", rec2)
	}
	// Allow generous OS scheduling jitter tolerance on Windows CI (±40ms around -50ms)
	if rec2.OffsetNs > -10_000_000 || rec2.OffsetNs < -95_000_000 {
		t.Fatalf("unexpected 2-step E2E offsetNs=%d (expected near -50_000_000)", rec2.OffsetNs)
	}

	// 4. 1-step Sync + E2E Delay_Req
	twoStepFalse := false
	negSkew := int64(-40_000_000)
	srv.ApplyDataset(DatasetUpdate{TwoStep: &twoStepFalse, TimeOffsetNs: &negSkew})
	if _, err := srv.TriggerSync(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	rec1, err := cli.SendDelayReq()
	if err != nil {
		t.Fatalf("E2E 1-step measurement failed: %v", err)
	}
	if !rec1.HasSync || rec1.TwoStep || !rec1.Valid {
		t.Fatalf("expected valid 1-step E2E record: %+v", rec1)
	}
	if rec1.OffsetNs < 5_000_000 || rec1.OffsetNs > 85_000_000 {
		t.Fatalf("unexpected 1-step E2E offsetNs=%d (expected near +40_000_000)", rec1.OffsetNs)
	}

	// 5. P2P (2-step Pdelay_Req -> Pdelay_Resp + Pdelay_Resp_Follow_Up)
	twoStepTrue := true
	srv.ApplyDataset(DatasetUpdate{TwoStep: &twoStepTrue})
	pRec, err := cli.SendPdelayReq()
	if err != nil {
		t.Fatalf("P2P measurement failed: %v", err)
	}
	if !pRec.Valid || !pRec.TwoStep || pRec.Mode != DelayModeP2P {
		t.Fatalf("unexpected P2P record: %+v", pRec)
	}

	// 6. Fault injection: drop DELAY_RESP once -> client must time out
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "drop-dr", Enabled: true, Op: "DELAY_RESP", Action: core.FaultDrop, Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	shortCfg := cli.GetConfig()
	shortCfg.TimeoutMs = 250
	cli.mu.Lock()
	cli.cfg = shortCfg
	cli.mu.Unlock()
	if _, err := cli.SendDelayReq(); err == nil {
		t.Fatal("expected timeout on dropped DELAY_RESP")
	}

	// 7. Fault injection: corrupt versionPTP once -> client records parse error
	gov = srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "corrupt-ver", Enabled: true, Op: "DELAY_RESP", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	_, _ = cli.SendDelayReq()

	// 8. Raw short frame to server (must log RX with non-empty Fields)
	if err := cli.SendRawHex("00 02", "event"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	// 9. Verify plugin factory, config persistence, and bilingual English mode
	srvInst, err := (&factory{}).New(core.RoleServer, &captureHost{dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sRaw, err := srvInst.Invoke("get_snapshot", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	sMap := sRaw.(map[string]any)
	if _, ok := sMap["configPath"]; !ok {
		t.Fatal("expected configPath in server snapshot")
	}
	if got := (&factory{}).DefaultConfigFileName(core.RoleServer); got != ServerConfigFileName {
		t.Fatalf("unexpected default config filename: %q", got)
	}

	// Bilingual check
	origLang := core.GetLanguage()
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(origLang)
	enMsg := Message{Header: Header{MessageType: MsgSync, VersionPTP: 2, ControlField: ControlSync}}
	enRaw, _ := enMsg.Encode()
	enSum, _, enFields, _ := DescribePacket(enRaw)
	if !strings.Contains(enSum, "2-step") && !strings.Contains(enSum, "1-step") {
		t.Fatalf("expected English summary, got %q", enSum)
	}
	if len(enFields) == 0 || !strings.Contains(enFields[0].Value, "Event") {
		t.Fatalf("expected English field value, got %+v", enFields)
	}
	core.SetLanguage(core.LangZhCN)

	// 10. Clean stop + TX/RX Fields audit
	_ = cli.Stop()
	stopServer()
	assertAllTXRXFields(t, "ptp/server", sh.snapshot())
	assertAllTXRXFields(t, "ptp/client", ch.snapshot())
}
