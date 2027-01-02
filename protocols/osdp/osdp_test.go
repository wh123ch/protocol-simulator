package osdp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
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

type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) Close() error {
	_ = p.r.Close()
	_ = p.w.Close()
	return nil
}

func newPipePair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeEnd{r: r1, w: w2}, &pipeEnd{r: r2, w: w1}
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
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func mustStopUnder2s(t *testing.T, label string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() hung > 2s", label)
	}
}

func TestCRC16AndChecksumVectors(t *testing.T) {
	if got := CRC16OSDP([]byte("123456789")); got != 0xE5CC {
		t.Fatalf("CRC16OSDP(123456789) = 0x%04X, want 0xE5CC", got)
	}
	// Checksum8 two's complement check
	raw := []byte{0x53, 0x00, 0x07, 0x00, 0x00, 0x60}
	cs := Checksum8(raw)
	var sum byte
	for _, b := range append(append([]byte(nil), raw...), cs) {
		sum += b
	}
	if sum != 0 {
		t.Fatalf("Checksum8 did not zero mod 256: got cs=0x%02X sum=0x%02X", cs, sum)
	}

	// Encode/decode roundtrip with CRC-16 and with legacy 8-bit checksum
	for _, useCRC := range []bool{true, false} {
		for _, hasMark := range []bool{true, false} {
			wire, err := EncodePacket(hasMark, false, 0x05, 2, useCRC, 0, nil, CmdPoll, nil)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := DecodePacket(wire)
			if err != nil || !dec.CheckOK || dec.Address != 0x05 || dec.SQN != 2 || dec.MsgID != CmdPoll || dec.HasMark != hasMark || dec.UseCRC != useCRC {
				t.Fatalf("roundtrip failed (crc=%v mark=%v): dec=%+v err=%v", useCRC, hasMark, dec, err)
			}
			// Corrupt check byte -> DecodePacket returns error + populated header
			bad := append([]byte(nil), wire...)
			bad[len(bad)-1] ^= 0xFF
			if _, err := DecodePacket(bad); err == nil {
				t.Fatalf("expected check error for crc=%v mark=%v", useCRC, hasMark)
			}
		}
	}
}

func TestExtractFrameCoalescingFragmentationNoise(t *testing.T) {
	f1, err := EncodePacket(true, false, 0, 1, true, 0, nil, CmdPoll, nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := EncodePacket(false, true, 0, 1, true, 0, nil, ReplyACK, nil)
	if err != nil {
		t.Fatal(err)
	}
	f3, err := EncodePacket(true, false, 1, 2, false, 0, nil, CmdID, []byte{0x00})
	if err != nil {
		t.Fatal(err)
	}

	// Noise (including false SOM with invalid len) + f1 + f2 + f3
	stream := []byte{0xAA, 0xBB, 0x53, 0x00, 0x01, 0x00, 0x04, 0x11}
	stream = append(stream, f1...)
	stream = append(stream, f2...)
	stream = append(stream, 0xDE, 0xAD)
	stream = append(stream, f3...)

	var got [][]byte
	var buf []byte
	// Feed 1 byte at a time (worst-case fragmentation).
	for _, b := range stream {
		buf = append(buf, b)
		for len(buf) > 0 {
			fr, drop := ExtractFrame(buf)
			if drop == 0 && len(fr) == 0 {
				break
			}
			buf = buf[drop:]
			if len(fr) > 0 {
				got = append(got, fr)
			}
		}
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 extracted frames, got %d", len(got))
	}
	if !bytes.Equal(got[0], f1) || !bytes.Equal(got[1], f2) || !bytes.Equal(got[2], f3) {
		t.Fatalf("extracted frames mismatch:\ngot0=%X want=%X\ngot1=%X want=%X\ngot2=%X want=%X", got[0], f1, got[1], f2, got[2], f3)
	}

	// Also verify coalesced single-chunk extraction
	coalesced := append(append([]byte(nil), f1...), f2...)
	frA, dA := ExtractFrame(coalesced)
	frB, dB := ExtractFrame(coalesced[dA:])
	if !bytes.Equal(frA, f1) || !bytes.Equal(frB, f2) || dA+dB != len(coalesced) {
		t.Fatalf("coalesced extraction failed")
	}
}

func TestSecureChannelCryptoAndKeysetPrimitives(t *testing.T) {
	var cpSC, pdSC SecureChannel
	rndA := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	rndB := [8]byte{9, 10, 11, 12, 13, 14, 15, 16}
	var custom [16]byte
	for i := range custom {
		custom[i] = byte(0xA0 + i)
	}
	cuid := ComputeCUID(DefaultPDID())

	// 1. Handshake with SCBK-D
	chlng := cpSC.CPBeginCHLNG(true, [16]byte{}, &rndA)
	ccrypt, err := pdSC.PDHandleCHLNG(chlng, cuid, true, [16]byte{}, &rndB)
	if err != nil {
		t.Fatal(err)
	}
	scrypt, err := cpSC.CPHandleCCRYPT(ccrypt)
	if err != nil {
		t.Fatal(err)
	}
	rmaci, err := pdSC.PDHandleSCRYPT(scrypt)
	if err != nil {
		t.Fatal(err)
	}
	if err := cpSC.CPHandleRMACI(rmaci); err != nil {
		t.Fatal(err)
	}
	if !cpSC.Active || !pdSC.Active {
		t.Fatal("SC should be active on both sides")
	}

	// 2. SCS_17 encrypted command + SCS_18 encrypted reply
	cmdPlain := EncodeTEXTPayload(0, 1, 5, 1, 1, "HELLO OSDP SC!")
	cmdWire, err := cpSC.WrapPacket(true, false, 0, 1, true, CmdTEXT, cmdPlain)
	if err != nil {
		t.Fatal(err)
	}
	cmdPkt, err := DecodePacket(cmdWire)
	if err != nil || cmdPkt.SCBType != SCS17 {
		t.Fatalf("expected SCS_17 cmd packet, got %+v err=%v", cmdPkt, err)
	}
	gotPlain, err := pdSC.UnwrapPacket(cmdPkt)
	if err != nil || !bytes.Equal(gotPlain, cmdPlain) {
		t.Fatalf("PD unwrap mismatch: got=%X want=%X err=%v", gotPlain, cmdPlain, err)
	}

	repPlain := EncodeRAWPayload(0, 1, 32, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	repWire, err := pdSC.WrapPacket(true, true, 0, 1, true, ReplyRAW, repPlain)
	if err != nil {
		t.Fatal(err)
	}
	repPkt, err := DecodePacket(repWire)
	if err != nil || repPkt.SCBType != SCS18 {
		t.Fatalf("expected SCS_18 reply packet, got %+v err=%v", repPkt, err)
	}
	gotRep, err := cpSC.UnwrapPacket(repPkt)
	if err != nil || !bytes.Equal(gotRep, repPlain) {
		t.Fatalf("CP unwrap mismatch: got=%X want=%X err=%v", gotRep, repPlain, err)
	}

	// 3. Wrong key handshake must fail
	wrong := custom
	wrong[0] ^= 0xFF
	chlng2 := cpSC.CPBeginCHLNG(false, wrong, &rndA)
	ccrypt2, err := pdSC.PDHandleCHLNG(chlng2, cuid, false, custom, &rndB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cpSC.CPHandleCCRYPT(ccrypt2); err == nil {
		t.Fatal("expected cryptogram mismatch with wrong SCBK")
	}

	// 4. Tampered MAC must fail
	_, _ = pdSC.PDHandleCHLNG(cpSC.CPBeginCHLNG(true, [16]byte{}, &rndA), cuid, true, [16]byte{}, &rndB)
	cc3, _ := pdSC.PDHandleCHLNG(cpSC.CPBeginCHLNG(true, [16]byte{}, &rndA), cuid, true, [16]byte{}, &rndB)
	sc3, _ := cpSC.CPHandleCCRYPT(cc3)
	rm3, _ := pdSC.PDHandleSCRYPT(sc3)
	_ = cpSC.CPHandleRMACI(rm3)
	w, _ := cpSC.WrapPacket(true, false, 0, 2, true, CmdPoll, nil)
	w[len(w)-3] ^= 0x01 // flip MAC byte
	// Recompute CRC so we specifically hit MAC failure
	crc := CRC16OSDP(w[1 : len(w)-2])
	w[len(w)-2] = byte(crc)
	w[len(w)-1] = byte(crc >> 8)
	dp, err := DecodePacket(w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pdSC.UnwrapPacket(dp); err == nil {
		t.Fatal("expected MAC mismatch error")
	}
}

func TestVirtualSerialE2EPlainAndSCAndKeysetAndFaults(t *testing.T) {
	srvEnd, cliEnd := newPipePair()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	cli := NewClient(ch)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }

	scfg := DefaultServerConfig()
	scfg.PortName = "VCOM1"
	scfg.PDAddress = 2
	scfg.InstallMode = true
	scfg.RedactCardData = true
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopUnder2s(t, "osdp server", srv.Stop)

	ccfg := DefaultClientConfig()
	ccfg.PortName = "VCOM2"
	ccfg.PDAddress = 2
	ccfg.RedactCardData = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopUnder2s(t, "osdp client", cli.Stop)

	// Plain commands
	if _, err := cli.SendCommand(CmdID, []byte{0x00}, true); err != nil {
		t.Fatalf("broadcast ID: %v", err)
	}
	if _, err := cli.SendCommand(CmdCAP, []byte{0x00}, false); err != nil {
		t.Fatalf("CAP: %v", err)
	}
	srv.SetPDState(true, false, []int{2}, []int{1, 0, 1, 0}, []int{0, 1})
	if rep, err := cli.SendCommand(CmdLSTAT, nil, false); err != nil || !bytes.Equal(rep.Payload, []byte{1, 0}) {
		t.Fatalf("LSTAT mismatch: rep=%+v err=%v", rep, err)
	}
	if rep, err := cli.SendCommand(CmdISTAT, nil, false); err != nil || !bytes.Equal(rep.Payload, []byte{1, 0, 1, 0}) {
		t.Fatalf("ISTAT mismatch: rep=%+v err=%v", rep, err)
	}
	if rep, err := cli.SendCommand(CmdOSTAT, nil, false); err != nil || !bytes.Equal(rep.Payload, []byte{0, 1}) {
		t.Fatalf("OSTAT mismatch: rep=%+v err=%v", rep, err)
	}
	if rep, err := cli.SendCommand(CmdRSTAT, nil, false); err != nil || !bytes.Equal(rep.Payload, []byte{2}) {
		t.Fatalf("RSTAT mismatch: rep=%+v err=%v", rep, err)
	}

	// Queue card RAW & KEYPAD and retrieve via POLL
	if err := srv.QueueCard(0, 1, 32, "AABBCCDD"); err != nil {
		t.Fatal(err)
	}
	if err := srv.QueueKeypad(0, "4321#"); err != nil {
		t.Fatal(err)
	}
	if rep, err := cli.SendCommand(CmdPoll, nil, false); err != nil || rep.MsgID != ReplyRAW {
		t.Fatalf("expected RAW on first POLL, got %+v err=%v", rep, err)
	}
	if rep, err := cli.SendCommand(CmdPoll, nil, false); err != nil || rep.MsgID != ReplyKEYPAD {
		t.Fatalf("expected KEYPAD on second POLL, got %+v err=%v", rep, err)
	}
	if rep, err := cli.SendCommand(CmdPoll, nil, false); err != nil || rep.MsgID != ReplyACK {
		t.Fatalf("expected ACK on empty queue POLL, got %+v err=%v", rep, err)
	}

	// Verify card redaction in logs
	foundRedacted := false
	for _, l := range sh.snapshot() {
		if strings.Contains(l.RawHex, "AABBCCDD") || strings.Contains(l.Summary, "AABBCCDD") {
			t.Fatalf("card plaintext leaked in log: %+v", l)
		}
		if strings.Contains(l.Summary, "REDACTED") {
			foundRedacted = true
		}
	}
	if !foundRedacted {
		t.Fatal("expected redacted RAW card entry in server logs")
	}

	// Establish Secure Channel via SCBK-D
	if err := cli.EstablishSC(true, ""); err != nil {
		t.Fatalf("EstablishSC(SCBK-D): %v", err)
	}

	// Encrypted SCS_17 commands & SCS_18 replies
	if _, err := cli.SendCommand(CmdOUT, EncodeOUTPayload(0, 2, 10), false); err != nil {
		t.Fatalf("OUT under SC: %v", err)
	}
	led := LEDState{Reader: 0, LEDNumber: 0, TempCtrl: 2, TempOnCount: 5, TempOffCount: 5, TempOnColor: LEDColorGreen, TempTimer: 10, PermCtrl: 1, PermOnColor: LEDColorBlue}
	if _, err := cli.SendCommand(CmdLED, EncodeLEDPayload(led), false); err != nil {
		t.Fatalf("LED under SC: %v", err)
	}
	if _, err := cli.SendCommand(CmdBUZ, EncodeBUZPayload(0, 2, 3, 2, 4), false); err != nil {
		t.Fatalf("BUZ under SC: %v", err)
	}
	if _, err := cli.SendCommand(CmdTEXT, EncodeTEXTPayload(0, 1, 0, 1, 1, "WELCOME"), false); err != nil {
		t.Fatalf("TEXT under SC: %v", err)
	}
	// BIOREAD returns NAK(0x07) over SC
	if _, err := cli.SendCommand(CmdBIOREAD, []byte{0, 1, 1, 50}, false); err == nil || !strings.Contains(err.Error(), "0x07") {
		t.Fatalf("expected NAK 0x07 for BIOREAD, got %v", err)
	}

	// KEYSET provisioning (redacted in logs!)
	newKey := "112233445566778899AABBCCDDEEFF00"
	if err := cli.SendKeyset(newKey); err != nil {
		t.Fatalf("SendKeyset: %v", err)
	}
	// Ensure key never appears in plaintext logs
	for _, l := range append(sh.snapshot(), ch.snapshot()...) {
		if strings.Contains(strings.ToUpper(l.RawHex), newKey) || strings.Contains(strings.ToUpper(l.Summary), newKey) {
			t.Fatalf("KEYSET secret leaked in logs: %+v", l)
		}
		for _, f := range l.Fields {
			if strings.Contains(strings.ToUpper(f.Raw), newKey) || strings.Contains(strings.ToUpper(f.Value), newKey) {
				t.Fatalf("KEYSET secret leaked in log field: %+v", f)
			}
		}
	}

	// Re-handshake: SCBK-D must now fail (install mode exited), newKey must succeed!
	if err := cli.EstablishSC(true, ""); err == nil {
		t.Fatal("expected SCBK-D handshake to fail after KEYSET")
	}
	if err := cli.EstablishSC(false, newKey); err != nil {
		t.Fatalf("expected custom SCBK handshake to succeed after KEYSET: %v", err)
	}

	// Check PD state updated by OUT/LED/BUZ/TEXT
	snap := srv.SnapshotMap()
	pds := snap["pdState"].(map[string]any)
	if disp := pds["display"].(TextState); disp.Text != "WELCOME" {
		t.Fatalf("display text = %q, want WELCOME", disp.Text)
	}
	if outs := pds["outputs"].([]int); outs[0] != 1 {
		t.Fatalf("output[0] = %d, want 1", outs[0])
	}

	// Fault injection: force NAK 0x09 on LSTAT (Remaining=1)
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{{
		ID: "f1", Enabled: true, Op: "LSTAT", Target: "*", Action: core.FaultErrorCode, ErrorCode: "0x09", ProbPct: 100, Remaining: 1,
	}}
	srv.ApplyGovernance(gov)
	if _, err := cli.SendCommand(CmdLSTAT, nil, false); err == nil || !strings.Contains(err.Error(), "0x09") {
		t.Fatalf("expected fault-injected NAK 0x09 on LSTAT, got %v", err)
	}
	// Next LSTAT succeeds because Remaining hit 0
	if _, err := cli.SendCommand(CmdLSTAT, nil, false); err != nil {
		t.Fatalf("expected second LSTAT to succeed: %v", err)
	}

	// TX/RX Fields audit across both sides
	assertAllTXRXFields(t, "osdp server", sh.snapshot())
	assertAllTXRXFields(t, "osdp client", ch.snapshot())

	// Also test legacy 8-bit checksum & COMSET in a quick second check
	s2, c2 := newPipePair()
	sh2 := &captureHost{dir: t.TempDir()}
	ch2 := &captureHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	cli2 := NewClient(ch2)
	srv2.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return s2, nil }
	cli2.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return c2, nil }
	sc2 := DefaultServerConfig()
	sc2.PortName = "VCOM3"
	sc2.UseCRC = false
	cc2 := DefaultClientConfig()
	cc2.PortName = "VCOM4"
	cc2.UseCRC = false
	if err := srv2.Start(sc2); err != nil {
		t.Fatal(err)
	}
	if err := cli2.Start(cc2); err != nil {
		_ = srv2.Stop()
		t.Fatal(err)
	}
	if rep, err := cli2.SendCommand(CmdCOMSET, EncodeCOMSETPayload(5, 19200), false); err != nil || rep.MsgID != ReplyCOM {
		t.Fatalf("COMSET checksum mode failed: rep=%+v err=%v", rep, err)
	}
	if rep, err := cli2.SendCommand(CmdPoll, nil, false); err != nil || rep.MsgID != ReplyACK {
		t.Fatalf("POLL after COMSET failed: rep=%+v err=%v", rep, err)
	}
	mustStopUnder2s(t, "osdp client2", cli2.Stop)
	mustStopUnder2s(t, "osdp server2", srv2.Stop)
	assertAllTXRXFields(t, "osdp server2", sh2.snapshot())
	assertAllTXRXFields(t, "osdp client2", ch2.snapshot())

	// Verify KEYSET hex parser doesn't accept SCBK-D
	if IsUsableSCBK(SCBKDefault()) {
		t.Fatal("SCBK-D must not be treated as usable custom SCBK")
	}
	// Verify DeriveSCBK output length / non-zero determinism
	var mk [16]byte
	_, _ = hex.Decode(mk[:], []byte("00112233445566778899AABBCCDDEEFF"))
	d1 := DeriveSCBK(mk, ComputeCUID(DefaultPDID()))
	if IsAllZeroKey(d1) {
		t.Fatal("DeriveSCBK returned all zeros")
	}

	// Verify SnapshotMap JSON encodes arrays (no raw []byte base64 strings)
	jb, err := json.Marshal(snap["pdState"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jb), `"inputs":[1,0,1,0]`) || !strings.Contains(string(jb), `"outputs":[1,1]`) {
		t.Fatalf("expected JSON integer arrays for inputs/outputs, got: %s", string(jb))
	}
}

func TestBadCRCNAKSeqRepeatAndBilingualFields(t *testing.T) {
	defer core.SetLanguage(core.LangZhCN)

	sEnd, cEnd := newPipePair()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return sEnd, nil }
	scfg := DefaultServerConfig()
	scfg.PortName = "VCOM5"
	scfg.PDAddress = 1
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopUnder2s(t, "osdp server badcrc", srv.Stop)
	defer cEnd.Close()

	// Send corrupted CRC POLL -> expect NAK(0x01)
	badWire, _ := EncodePacket(true, false, 1, 1, true, 0, nil, CmdPoll, nil)
	badWire[len(badWire)-1] ^= 0xFF
	if _, err := cEnd.Write(badWire); err != nil {
		t.Fatal(err)
	}
	sr := core.NewSerialFrameReader(cEnd)
	defer sr.Close()
	stopCh := make(chan struct{})
	repWire, err := sr.ReadFrame(stopCh, time.Second, ExtractFrame)
	if err != nil {
		t.Fatalf("reading NAK(0x01): %v", err)
	}
	rep, err := DecodePacket(repWire)
	if err != nil || rep.MsgID != ReplyNAK || len(rep.Payload) != 1 || rep.Payload[0] != NAKMsgChk {
		t.Fatalf("expected NAK(0x01), got %+v err=%v", rep, err)
	}

	// Send valid POLL SQN=1 twice -> second should return identical cached wire bytes
	goodWire, _ := EncodePacket(true, false, 1, 1, true, 0, nil, CmdPoll, nil)
	_, _ = cEnd.Write(goodWire)
	r1, err := sr.ReadFrame(stopCh, time.Second, ExtractFrame)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cEnd.Write(goodWire)
	r2, err := sr.ReadFrame(stopCh, time.Second, ExtractFrame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r1, r2) {
		t.Fatalf("seq repeat reply mismatch: %X vs %X", r1, r2)
	}

	// Bilingual English field check
	core.SetLanguage(core.LangEnUS)
	desc := DescribePacketFields(r1, nil, false, true)
	if len(desc.Fields) == 0 || desc.Summary != "ACK" {
		t.Fatalf("en-US describe unexpected: %+v", desc)
	}
	_ = ch
	assertAllTXRXFields(t, "osdp server badcrc", sh.snapshot())
}
