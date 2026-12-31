package rtp

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"time"
)

func TestRTPPacketRoundTrip(t *testing.T) {
	orig := &Packet{
		Version:        2,
		Padding:        true,
		Extension:      true,
		Marker:         true,
		PayloadType:    PTH264,
		SequenceNumber: 0x1234,
		Timestamp:      0x89ABCDEF,
		SSRC:           0xCAFEBABE,
		CSRC:           []uint32{0x11111111, 0x22222222},
		Ext: &HeaderExtension{
			Profile: 0xBEDE,
			Data:    []byte{0x10, 0xAA, 0x20, 0xBB},
		},
		Payload: []byte{0x65, 0x88, 0x84, 0x21, 0xFF}, // 5 B -> auto-pad to 4 B boundary
	}
	wire, err := orig.Encode()
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if len(wire)%4 != 0 {
		t.Fatalf("expected 4-byte aligned padded packet, got %d bytes", len(wire))
	}
	got, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket failed: %v", err)
	}
	if got.Version != 2 || !got.Padding || !got.Extension || !got.Marker || got.PayloadType != PTH264 {
		t.Fatalf("header flags mismatch: %+v", got)
	}
	if got.SequenceNumber != orig.SequenceNumber || got.Timestamp != orig.Timestamp || got.SSRC != orig.SSRC {
		t.Fatalf("numeric header mismatch: %+v", got)
	}
	if len(got.CSRC) != 2 || got.CSRC[0] != 0x11111111 || got.CSRC[1] != 0x22222222 {
		t.Fatalf("CSRC mismatch: %+v", got.CSRC)
	}
	if got.Ext == nil || got.Ext.Profile != 0xBEDE || !bytes.Equal(got.Ext.Data, orig.Ext.Data) {
		t.Fatalf("extension mismatch: %+v", got.Ext)
	}
	if !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatalf("payload mismatch: got %x want %x", got.Payload, orig.Payload)
	}
	if got.PaddingLen != 3 {
		t.Fatalf("expected PaddingLen=3 (base 33 B -> 36 B), got %d", got.PaddingLen)
	}

	// Reserved PT 72..76 check
	if !IsReservedPT(72) || !IsReservedPT(73) || IsReservedPT(96) {
		t.Fatalf("IsReservedPT wrong")
	}

	// Invalid version and truncated CSRC/padding
	badVer := append([]byte(nil), wire...)
	badVer[0] = (1 << 6)
	if _, err := ParsePacket(badVer); err == nil {
		t.Fatalf("expected error on version 1")
	}
	if _, err := ParsePacket(wire[:8]); err == nil {
		t.Fatalf("expected error on short packet")
	}
}

func TestSeqTrackerWraparoundLossAndJitter(t *testing.T) {
	tr := NewSeqTracker(0x11223344, ClockRateVideo)
	t0 := time.Unix(1700000000, 0)

	// Probation consumes seq 65534 -> 65535 validates and sets baseSeq=65535.
	acc, _ := tr.Update(65534, 1000, t0, 100)
	if acc {
		t.Fatalf("first packet must be in probation")
	}
	acc, _ = tr.Update(65535, 4000, t0.Add(33*time.Millisecond), 100)
	if !acc {
		t.Fatalf("second consecutive packet should pass probation")
	}
	// Wrap around to 0, drop 1, receive 2, receive 3 (gap=1).
	acc, gap := tr.Update(0, 7000, t0.Add(66*time.Millisecond), 100)
	if !acc || gap != 0 {
		t.Fatalf("wrap pkt 0 unexpected: acc=%v gap=%d", acc, gap)
	}
	acc, gap = tr.Update(2, 13000, t0.Add(140*time.Millisecond), 100) // +7ms jitter
	if !acc || gap != 1 {
		t.Fatalf("gap pkt 2 unexpected: acc=%v gap=%d", acc, gap)
	}
	acc, gap = tr.Update(3, 16000, t0.Add(165*time.Millisecond), 100)
	if !acc || gap != 0 {
		t.Fatalf("pkt 3 unexpected: acc=%v gap=%d", acc, gap)
	}
	// Late/reordered pkt 1 within MaxMisorder=100.
	acc, _ = tr.Update(1, 10000, t0.Add(170*time.Millisecond), 100)
	if !acc {
		t.Fatalf("reordered pkt 1 should be accepted")
	}

	rb := tr.MakeReportBlock(t0.Add(200 * time.Millisecond))
	// Extended max = 65536 + 3 = 65539; expected = 65539 - 65535 + 1 = 5; received = 5 => lost = 0.
	if rb.ExtendedHighestSeq != 65539 {
		t.Fatalf("expected extMax=65539, got %d", rb.ExtendedHighestSeq)
	}
	if rb.CumulativeLost != 0 || rb.FractionLost != 0 {
		t.Fatalf("expected 0 loss after reordered pkt arrived, got cum=%d frac=%d", rb.CumulativeLost, rb.FractionLost)
	}
	if rb.Jitter == 0 {
		t.Fatalf("expected non-zero interarrival jitter")
	}

	// Test real loss fraction (skip 4, 5; receive 6).
	tr.Update(6, 25000, t0.Add(260*time.Millisecond), 100)
	rb2 := tr.MakeReportBlock(t0.Add(300 * time.Millisecond))
	if rb2.CumulativeLost != 2 {
		t.Fatalf("expected cumLost=2, got %d", rb2.CumulativeLost)
	}
	// expectedInterval=3, receivedInterval=1, lostInterval=2 => floor(2*256/3) = 170
	if rb2.FractionLost != 170 {
		t.Fatalf("expected fractionLost=170, got %d", rb2.FractionLost)
	}

	// 24-bit signed clamping
	if ClampCumLost24(9_000_000) != 0x7FFFFF {
		t.Fatalf("positive clamp failed")
	}
	if ClampCumLost24(-9_000_000) != -0x800000 {
		t.Fatalf("negative clamp failed")
	}
}

func TestRTCPCompoundRoundTripAndSDESPad(t *testing.T) {
	// Verify RFC 3550 Figure 2 RTT math: A=0xB7108000, LSR=0xB7052000, DLSR=0x00054000 => 6.125s.
	ntpRef := (uint64(0x0000B710) << 32) | (uint64(0x8000) << 16)
	tRecv := NTPToTime(ntpRef)
	rtt, ok := ComputeRTT(tRecv, 0xB7052000, 0x00054000)
	if !ok || math.Abs(rtt.Seconds()-6.125) > 0.001 {
		t.Fatalf("RTT mismatch: got %v (ok=%v), want 6.125s", rtt, ok)
	}

	// Verify NTP epoch offset (1900 -> 1970 = 2208988800).
	if NTPEpochOffset != 2208988800 {
		t.Fatalf("unexpected NTP epoch offset: %d", NTPEpochOffset)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 500_000_000, time.UTC)
	rt := NTPToTime(TimeToNTP(now))
	if math.Abs(rt.Sub(now).Seconds()) > 0.001 {
		t.Fatalf("NTP roundtrip drift: %v vs %v", rt, now)
	}

	// SDES chunk whose body BEFORE END is already a multiple of 4 bytes:
	// 4B SSRC + (1B type + 1B len + 2B "ab") = 8B => MUST append 4 zero bytes (pad=4)!
	sdesExact := &SourceDescription{
		Chunks: []SDESChunk{
			{
				Source: 0x01020304,
				Items:  []SDESItem{{Type: SDESCName, Text: "ab"}},
			},
		},
	}
	sb, err := sdesExact.Marshal()
	if err != nil {
		t.Fatalf("SDES marshal failed: %v", err)
	}
	// 4B hdr + 4B SSRC + 4B item + 4B pad = 16B
	if len(sb) != 16 {
		t.Fatalf("expected SDES length 16 (with mandatory 4-byte END+pad when aligned), got %d: %x", len(sb), sb)
	}
	for i := 12; i < 16; i++ {
		if sb[i] != 0x00 {
			t.Fatalf("expected zero pad byte at %d, got 0x%02X", i, sb[i])
		}
	}

	// Full compound SR + SDES + BYE + APP (with negative cumulative lost to verify 24-bit sign extension!)
	sr := &SenderReport{
		SSRC:        0xAABBCCDD,
		NTPTime:     TimeToNTP(now),
		RTPTime:     90000,
		PacketCount: 42,
		OctetCount:  12345,
		Reports: []ReportBlock{
			{
				SSRC:               0x11223344,
				FractionLost:       128,
				CumulativeLost:     -5,
				ExtendedHighestSeq: 65540,
				Jitter:             180,
				LSR:                0x12345678,
				DLSR:               0x00010000,
			},
		},
	}
	bye := &Goodbye{Sources: []uint32{0xAABBCCDD}, Reason: "done"}
	app := &AppDefined{Subtype: 3, Source: 0xAABBCCDD, Name: [4]byte{'P', 'S', 'I', 'M'}, Data: []byte{1, 2, 3, 4}}
	compound, err := MarshalCompound(sr, sdesExact, bye, app)
	if err != nil {
		t.Fatalf("MarshalCompound failed: %v", err)
	}
	pkts, err := ParseCompound(compound)
	if err != nil {
		t.Fatalf("ParseCompound failed: %v", err)
	}
	if len(pkts) != 4 {
		t.Fatalf("expected 4 RTCP packets, got %d", len(pkts))
	}
	gotSR := pkts[0].(*SenderReport)
	if gotSR.SSRC != sr.SSRC || gotSR.PacketCount != 42 || gotSR.OctetCount != 12345 {
		t.Fatalf("SR mismatch: %+v", gotSR)
	}
	if gotSR.Reports[0].CumulativeLost != -5 || gotSR.Reports[0].FractionLost != 128 {
		t.Fatalf("SR report block mismatch: %+v", gotSR.Reports[0])
	}
	gotSDES := pkts[1].(*SourceDescription)
	if gotSDES.Chunks[0].PadBytes != 4 || gotSDES.Chunks[0].Items[0].Text != "ab" {
		t.Fatalf("SDES mismatch: %+v", gotSDES.Chunks[0])
	}
	gotBYE := pkts[2].(*Goodbye)
	if len(gotBYE.Sources) != 1 || gotBYE.Reason != "done" {
		t.Fatalf("BYE mismatch: %+v", gotBYE)
	}
	gotAPP := pkts[3].(*AppDefined)
	if gotAPP.Subtype != 3 || string(gotAPP.Name[:]) != "PSIM" || !bytes.Equal(gotAPP.Data, app.Data) {
		t.Fatalf("APP mismatch: %+v", gotAPP)
	}

	// Empty RR compound with valid check
	rr := &ReceiverReport{SSRC: 0x10203040}
	rrRaw, err := MarshalCompound(rr, sdesExact)
	if err != nil {
		t.Fatalf("RR compound marshal failed: %v", err)
	}
	if _, err := ParseCompound(rrRaw); err != nil {
		t.Fatalf("RR compound parse failed: %v", err)
	}

	// Compound starting with SDES must fail.
	if _, err := MarshalCompound(sdesExact); err == nil {
		t.Fatalf("expected MarshalCompound to reject SDES as first packet")
	}
	if _, err := ParseCompound(sb); err == nil {
		t.Fatalf("expected ParseCompound to reject SDES as first packet")
	}

	// First packet with P=1 must fail.
	srP := append([]byte(nil), rrRaw...)
	srP[0] |= 0x20
	if _, err := ParseCompound(srP); err == nil {
		t.Fatalf("expected ParseCompound to reject P=1 on first packet")
	}
}

func TestSDPRoundTripAndControlResolution(t *testing.T) {
	sps := []byte{0x67, 0x42, 0xC0, 0x0B, 0xDA, 0x01}
	pps := []byte{0x68, 0xCE, 0x3C, 0x80}
	sd := &SessionDescription{
		Version: 0,
		Origin: Origin{
			Username: "-", SessionID: "100", SessionVersion: "100",
			NetType: "IN", AddrType: "IP4", Address: "127.0.0.1",
		},
		Name:       "ProtoSim Live",
		Connection: &Connection{NetType: "IN", AddrType: "IP4", Address: "0.0.0.0"},
		Timing:     Timing{Start: "0", Stop: "0"},
		Attributes: []Attribute{
			{Key: "control", Value: "*"},
			{Key: "range", Value: "npt=0-"},
		},
		Media: []*MediaDescription{
			BuildH264VideoMedia(96, "trackID=1", 15, 256, 1, sps, pps),
			BuildG711AudioMedia(PTPCMU, "trackID=2", 20),
		},
	}
	raw := sd.Marshal()
	parsed, err := ParseSDP(raw)
	if err != nil {
		t.Fatalf("ParseSDP failed: %v", err)
	}
	if len(parsed.Media) != 2 {
		t.Fatalf("expected 2 tracks, got %d", len(parsed.Media))
	}
	v := parsed.Media[0]
	enc, clk, _, ok := v.RTPMap(96)
	if !ok || enc != "H264" || clk != 90000 {
		t.Fatalf("rtpmap mismatch: %v %v %v", enc, clk, ok)
	}
	fm := v.FMTP(96)
	if fm["packetization-mode"] != "1" || fm["profile-level-id"] != "42C00B" {
		t.Fatalf("fmtp mismatch: %+v", fm)
	}
	sets := v.SpropParameterSets(96)
	if len(sets) != 2 || !bytes.Equal(sets[0], sps) || !bytes.Equal(sets[1], pps) {
		t.Fatalf("sprop mismatch: %+v", sets)
	}
	if ResolveControlURL("rtsp://127.0.0.1:8554/live/", "trackID=1") != "rtsp://127.0.0.1:8554/live/trackID=1" {
		t.Fatalf("relative control URL with trailing slash failed")
	}
	if ResolveControlURL("rtsp://127.0.0.1:8554/live/", "rtsp://other:554/a") != "rtsp://other:554/a" {
		t.Fatalf("absolute control URL failed")
	}
	if ResolveControlURL("rtsp://127.0.0.1:8554/live/", "*") != "rtsp://127.0.0.1:8554/live/" {
		t.Fatalf("wildcard control URL failed")
	}
}

func TestH264AnnexBRBSPSTAPFUAAndDrop(t *testing.T) {
	rbsp := []byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x03, 0xAA}
	ebsp := RBSPToEBSP(rbsp)
	if bytes.Contains(ebsp, []byte{0x00, 0x00, 0x01}) || bytes.Contains(ebsp, []byte{0x00, 0x00, 0x00}) {
		t.Fatalf("EBSP still contains start-code sequence: %x", ebsp)
	}
	round := EBSPToRBSP(ebsp)
	if !bytes.Equal(round, rbsp) {
		t.Fatalf("EBSP->RBSP mismatch: got %x want %x", round, rbsp)
	}

	sps := []byte{0x67, 0x42, 0xC0, 0x0B, 0xDA}
	pps := []byte{0x68, 0xCE, 0x3C, 0x80}
	idr := make([]byte, 2600)
	idr[0] = 0x65
	for i := 1; i < len(idr); i++ {
		idr[i] = byte(i)
	}
	pframe := []byte{0x41, 0x9A, 0x22, 0x33}

	// Annex-B Join & Split roundtrip
	stream := JoinAnnexB(sps, pps, idr, pframe)
	split := SplitAnnexB(stream)
	if len(split) != 4 || !bytes.Equal(split[2], idr) {
		t.Fatalf("SplitAnnexB mismatch: got %d units", len(split))
	}

	// mode=1 packetization: [SPS, PPS, IDR] => STAP-A + 3 FU-A packets
	pkts, err := PacketizeH264([][]byte{sps, pps, idr}, 1200, 1, true)
	if err != nil {
		t.Fatalf("PacketizeH264 failed: %v", err)
	}
	if pkts[0].Data[0]&0x1F != NALSTAPA || pkts[0].Marker {
		t.Fatalf("expected STAP-A first with M=0, got type=%d M=%v", pkts[0].Data[0]&0x1F, pkts[0].Marker)
	}
	for i := 1; i < len(pkts); i++ {
		p := pkts[i]
		if p.Data[0]&0x1F != NALFUA {
			t.Fatalf("expected FU-A at %d", i)
		}
		se := p.Data[1] & 0xC0
		if se == 0xC0 {
			t.Fatalf("forbidden S=1 && E=1 in FU-A")
		}
		if i == len(pkts)-1 && !p.Marker {
			t.Fatalf("expected Marker=1 on final FU-A")
		}
		if i < len(pkts)-1 && p.Marker {
			t.Fatalf("unexpected Marker=1 before final FU-A")
		}
	}

	// Depacketize all cleanly
	dep := NewH264Depacketizer()
	var out [][]byte
	seq := uint16(65535)
	for _, p := range pkts {
		nalus, _, err := dep.Push(seq, p.Data)
		if err != nil {
			t.Fatalf("Push seq=%d failed: %v", seq, err)
		}
		out = append(out, nalus...)
		seq++
	}
	if len(out) != 3 || !bytes.Equal(out[0], sps) || !bytes.Equal(out[1], pps) || !bytes.Equal(out[2], idr) {
		t.Fatalf("reconstructed NALUs mismatch: got %d", len(out))
	}

	// Drop middle FU-A fragment => MUST discard tail fragment and emit 0 NALUs for that IDR.
	dep2 := NewH264Depacketizer()
	if _, _, err := dep2.Push(10, pkts[1].Data); err != nil {
		t.Fatalf("push S=1 failed: %v", err)
	}
	// Skip pkts[2] (seq 11) and feed pkts[3] (seq 12, E=1)
	nalus, dropped, err := dep2.Push(12, pkts[3].Data)
	if err != nil || !dropped || len(nalus) != 0 {
		t.Fatalf("expected dropped tail fragment after gap: nalus=%d dropped=%v err=%v", len(nalus), dropped, err)
	}
	if dep2.Stats().FUAsDropped != 1 {
		t.Fatalf("expected FUAsDropped=1, got %d", dep2.Stats().FUAsDropped)
	}

	// Illegal S=1 && E=1 MUST be rejected
	badSE := []byte{0x7C, 0xC5, 0xAA}
	if _, _, err := dep2.Push(20, badSE); err == nil {
		t.Fatalf("expected error on illegal S=1 && E=1")
	}
	if dep2.Stats().InvalidSE != 1 {
		t.Fatalf("expected InvalidSE=1, got %d", dep2.Stats().InvalidSE)
	}

	// Single NAL mode=0 rejects oversized NALU
	if _, err := PacketizeH264([][]byte{idr}, 1200, 0, true); err == nil {
		t.Fatalf("expected mode=0 error on oversized NALU")
	}
}

func TestG711PCMUPCMAToneAndWAV(t *testing.T) {
	toneU := NewToneGenerator(440, PTPCMU)
	frameU := toneU.NextFrame(160)
	if len(frameU) != 160 {
		t.Fatalf("expected 160B PCMU frame, got %d", len(frameU))
	}
	pcmU := DecodePCMU(frameU)
	reEncU := EncodePCMU(pcmU)
	if !bytes.Equal(frameU, reEncU) {
		t.Fatalf("PCMU idempotency failed")
	}

	toneA := NewToneGenerator(1000, PTPCMA)
	frameA := toneA.NextFrame(160)
	if len(frameA) != 160 {
		t.Fatalf("expected 160B PCMA frame, got %d", len(frameA))
	}
	pcmA := DecodePCMA(frameA)
	reEncA := EncodePCMA(pcmA)
	if !bytes.Equal(frameA, reEncA) {
		t.Fatalf("PCMA idempotency failed")
	}

	wav := BuildWAV(pcmU, 8000)
	if string(wav[0:4]) != "RIFF" || string(wav[8:12]) != "WAVE" {
		t.Fatalf("invalid WAV header")
	}
	dataSize := binary.LittleEndian.Uint32(wav[40:44])
	if int(dataSize) != len(pcmU)*2 {
		t.Fatalf("unexpected WAV data size: %d", dataSize)
	}
}
