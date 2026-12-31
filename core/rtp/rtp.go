// Package rtp implements RFC 3550 RTP/RTCP, RFC 8866 SDP, RFC 6184 H.264
// packetization/depacketization, and RFC 3551 G.711 PCMU/PCMA media codecs
// using only the Go standard library.
package rtp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"protosim/core"
)

// RFC 3550 §5 & Appendix A.1 constants.
const (
	Version       uint8  = 2
	HeaderSize    int    = 12
	MaxCSRCCount  int    = 15
	SeqMod        uint32 = 65536
	MinSequential int    = 2
	MaxDropout    uint16 = 3000
	MaxMisorder   uint16 = 100

	PTPCMU uint8 = 0
	PTPCMA uint8 = 8
	PTJPEG uint8 = 26
	PTH264 uint8 = 96

	ClockRateAudio uint32 = 8000
	ClockRateVideo uint32 = 90000
)

// IsReservedPT reports whether pt falls in RFC 3551 reserved range 72..76
// (72/73 collide with RTCP SR=200/RR=201 when Marker bit is 1).
func IsReservedPT(pt uint8) bool {
	return pt >= 72 && pt <= 76
}

// HeaderExtension represents an RFC 3550 §5.3.1 RTP header extension.
type HeaderExtension struct {
	Profile uint16
	Data    []byte // length must be a multiple of 4 bytes
}

// Packet represents a decoded or outgoing RFC 3550 §5.1 RTP packet.
type Packet struct {
	Version        uint8
	Padding        bool
	Extension      bool
	Marker         bool
	PayloadType    uint8
	SequenceNumber uint16
	Timestamp      uint32
	SSRC           uint32
	CSRC           []uint32
	Ext            *HeaderExtension
	Payload        []byte
	PaddingLen     uint8 // explicit padding bytes (including count byte) when Padding=true
}

// Encode serializes p into wire format (network byte order / big-endian).
func (p *Packet) Encode() ([]byte, error) {
	if p == nil {
		return nil, errors.New(core.Tr("RTP 包为空", "RTP packet is nil"))
	}
	ver := p.Version
	if ver == 0 {
		ver = Version
	}
	if ver != Version {
		return nil, fmt.Errorf(core.Tr("非法 RTP 版本: %d", "Invalid RTP version: %d"), ver)
	}
	if p.PayloadType > 127 {
		return nil, fmt.Errorf(core.Tr("非法 RTP PayloadType: %d (须为 0..127)", "Invalid RTP PayloadType: %d (must be 0..127)"), p.PayloadType)
	}
	if len(p.CSRC) > MaxCSRCCount {
		return nil, fmt.Errorf(core.Tr("RTP CSRC 数量超限: %d (最大 15)", "RTP CSRC count exceeds limit: %d (max 15)"), len(p.CSRC))
	}
	hasExt := p.Extension || p.Ext != nil
	var extLen int
	if hasExt {
		if p.Ext == nil {
			return nil, errors.New(core.Tr("RTP Extension=1 但扩展头为空", "RTP Extension=1 but Ext is nil"))
		}
		if len(p.Ext.Data)%4 != 0 {
			return nil, fmt.Errorf(core.Tr("RTP 扩展头长度 %d 不是 4 字节倍数", "RTP extension data length %d is not a multiple of 4"), len(p.Ext.Data))
		}
		if len(p.Ext.Data)/4 > 0xFFFF {
			return nil, errors.New(core.Tr("RTP 扩展头长度超过 uint16 字数上限", "RTP extension length exceeds uint16 word limit"))
		}
		extLen = 4 + len(p.Ext.Data)
	}

	baseLen := HeaderSize + len(p.CSRC)*4 + extLen + len(p.Payload)
	var padLen uint8
	if p.Padding {
		if p.PaddingLen > 0 {
			padLen = p.PaddingLen
		} else {
			rem := baseLen & 3
			padLen = uint8(4 - rem)
		}
	}

	buf := make([]byte, baseLen+int(padLen))
	b0 := (ver << 6) | uint8(len(p.CSRC)&0x0F)
	if p.Padding {
		b0 |= 0x20
	}
	if hasExt {
		b0 |= 0x10
	}
	buf[0] = b0
	b1 := p.PayloadType & 0x7F
	if p.Marker {
		b1 |= 0x80
	}
	buf[1] = b1
	binary.BigEndian.PutUint16(buf[2:4], p.SequenceNumber)
	binary.BigEndian.PutUint32(buf[4:8], p.Timestamp)
	binary.BigEndian.PutUint32(buf[8:12], p.SSRC)

	off := HeaderSize
	for _, csrc := range p.CSRC {
		binary.BigEndian.PutUint32(buf[off:off+4], csrc)
		off += 4
	}
	if hasExt {
		binary.BigEndian.PutUint16(buf[off:off+2], p.Ext.Profile)
		binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(len(p.Ext.Data)/4))
		off += 4
		copy(buf[off:], p.Ext.Data)
		off += len(p.Ext.Data)
	}
	copy(buf[off:], p.Payload)
	off += len(p.Payload)
	if p.Padding {
		buf[len(buf)-1] = padLen
	}
	return buf, nil
}

// ParsePacket decodes a wire-format RFC 3550 §5.1 RTP packet.
func ParsePacket(raw []byte) (*Packet, error) {
	if len(raw) < HeaderSize {
		return nil, fmt.Errorf(core.Tr("RTP 包长度不足: %d B (最少 12 B)", "RTP packet too short: %d B (minimum 12 B)"), len(raw))
	}
	ver := raw[0] >> 6
	if ver != Version {
		return nil, fmt.Errorf(core.Tr("不支持的 RTP 版本: %d (仅支持 V=2)", "Unsupported RTP version: %d (expected V=2)"), ver)
	}
	pad := (raw[0] & 0x20) != 0
	ext := (raw[0] & 0x10) != 0
	cc := int(raw[0] & 0x0F)
	marker := (raw[1] & 0x80) != 0
	pt := raw[1] & 0x7F

	hdrLen := HeaderSize + cc*4
	if len(raw) < hdrLen {
		return nil, fmt.Errorf(core.Tr("RTP 包 CSRC 截断: 需要 %d B 实际 %d B", "RTP packet truncated in CSRC list: need %d B, got %d B"), hdrLen, len(raw))
	}

	p := &Packet{
		Version:        ver,
		Padding:        pad,
		Extension:      ext,
		Marker:         marker,
		PayloadType:    pt,
		SequenceNumber: binary.BigEndian.Uint16(raw[2:4]),
		Timestamp:      binary.BigEndian.Uint32(raw[4:8]),
		SSRC:           binary.BigEndian.Uint32(raw[8:12]),
	}
	if cc > 0 {
		p.CSRC = make([]uint32, cc)
		for i := 0; i < cc; i++ {
			off := HeaderSize + i*4
			p.CSRC[i] = binary.BigEndian.Uint32(raw[off : off+4])
		}
	}
	if ext {
		if len(raw) < hdrLen+4 {
			return nil, errors.New(core.Tr("RTP 扩展头被截断", "RTP header extension truncated"))
		}
		profile := binary.BigEndian.Uint16(raw[hdrLen : hdrLen+2])
		words := int(binary.BigEndian.Uint16(raw[hdrLen+2 : hdrLen+4]))
		extBytes := words * 4
		if len(raw) < hdrLen+4+extBytes {
			return nil, fmt.Errorf(core.Tr("RTP 扩展数据被截断: 需要 %d B", "RTP extension data truncated: need %d B"), extBytes)
		}
		data := make([]byte, extBytes)
		copy(data, raw[hdrLen+4:hdrLen+4+extBytes])
		p.Ext = &HeaderExtension{Profile: profile, Data: data}
		hdrLen += 4 + extBytes
	}

	end := len(raw)
	if pad {
		if end <= hdrLen {
			return nil, errors.New(core.Tr("RTP Padding=1 但无填充字节", "RTP Padding=1 but no padding bytes present"))
		}
		padLen := raw[end-1]
		if padLen == 0 || int(padLen) > end-hdrLen {
			return nil, fmt.Errorf(core.Tr("非法 RTP 填充长度: %d (可用 %d B)", "Invalid RTP padding length: %d (available %d B)"), padLen, end-hdrLen)
		}
		p.PaddingLen = padLen
		end -= int(padLen)
	}
	if end > hdrLen {
		p.Payload = make([]byte, end-hdrLen)
		copy(p.Payload, raw[hdrLen:end])
	}
	return p, nil
}

// TrackerStats is a read-only snapshot of an RTP source's reception quality.
type TrackerStats struct {
	SSRC           uint32  `json:"ssrc"`
	ClockRate      uint32  `json:"clockRate"`
	Initialized    bool    `json:"initialized"`
	BaseSeq        uint32  `json:"baseSeq"`
	MaxSeq         uint16  `json:"maxSeq"`
	Cycles         uint32  `json:"cycles"`
	ExtendedMaxSeq uint32  `json:"extendedMaxSeq"`
	Received       uint32  `json:"received"`
	Expected       uint32  `json:"expected"`
	CumulativeLost int32   `json:"cumulativeLost"`
	FractionLost   uint8   `json:"fractionLost"`
	LossPct        float64 `json:"lossPct"`
	JitterTicks    uint32  `json:"jitterTicks"`
	JitterMs       float64 `json:"jitterMs"`
	Bytes          uint64  `json:"bytes"`
	Reordered      uint64  `json:"reordered"`
	LSR            uint32  `json:"lsr"`
	Restarts       uint64  `json:"restarts"`
}

// SeqTracker tracks a single SSRC using RFC 3550 Appendix A.1 (sequence
// validation & 16-bit wraparound), A.3 (cumulative/fraction loss), and A.8
// (interarrival jitter). It is safe for concurrent use.
type SeqTracker struct {
	mu sync.Mutex

	ssrc      uint32
	clockRate uint32

	initialized   bool
	probation     int
	baseSeq       uint32
	maxSeq        uint16
	cycles        uint32
	badSeq        uint32
	received      uint32
	expectedPrior uint32
	receivedPrior uint32
	bytes         uint64
	reordered     uint64
	restarts      uint64

	hasTransit   bool
	arrivalEpoch time.Time
	transit      int64
	jitter       float64

	lastSRNTPMiddle uint32
	lastSRRecvTime  time.Time
}

// NewSeqTracker creates a tracker for the given SSRC and RTP clock rate (e.g. 90000 or 8000).
func NewSeqTracker(ssrc, clockRate uint32) *SeqTracker {
	return &SeqTracker{
		ssrc:      ssrc,
		clockRate: clockRate,
		probation: MinSequential,
		badSeq:    SeqMod + 1,
	}
}

func (t *SeqTracker) initSeqLocked(seq uint16) {
	t.baseSeq = uint32(seq)
	t.maxSeq = seq
	t.badSeq = SeqMod + 1
	t.cycles = 0
	t.received = 0
	t.receivedPrior = 0
	t.expectedPrior = 0
}

func (t *SeqTracker) updateJitterLocked(rtpTS uint32, arrival time.Time) {
	if t.clockRate == 0 || arrival.IsZero() {
		return
	}
	if !t.hasTransit {
		t.arrivalEpoch = arrival
		t.transit = 0 - int64(rtpTS)
		t.hasTransit = true
		return
	}
	elapsed := arrival.Sub(t.arrivalEpoch)
	sec := int64(elapsed / time.Second)
	rem := int64(elapsed % time.Second)
	ri := sec*int64(t.clockRate) + (rem*int64(t.clockRate))/1_000_000_000
	transit := ri - int64(rtpTS)
	// Use 32-bit wraparound difference so initial random RTP timestamps near 0xFFFFFFFF never spike.
	d := int64(int32(uint32(transit) - uint32(t.transit)))
	t.transit = transit
	t.jitter += (math.Abs(float64(d)) - t.jitter) / 16.0
}

// Update processes an incoming RTP packet and returns whether it passed RFC 3550
// Appendix A.1 validation and the detected forward sequence gap (0 if consecutive).
func (t *SeqTracker) Update(seq uint16, rtpTS uint32, arrival time.Time, payloadLen int) (accepted bool, gap uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.probation > 0 {
		if !t.initialized {
			t.initialized = true
			t.initSeqLocked(seq)
			t.probation = MinSequential - 1
			t.updateJitterLocked(rtpTS, arrival)
			if t.probation == 0 {
				t.received++
				t.bytes += uint64(payloadLen)
				return true, 0
			}
			return false, 0
		}
		if seq == uint16(t.maxSeq+1) {
			t.probation--
			t.maxSeq = seq
			t.updateJitterLocked(rtpTS, arrival)
			if t.probation == 0 {
				t.initSeqLocked(seq)
				t.received++
				t.bytes += uint64(payloadLen)
				return true, 0
			}
			return false, 0
		}
		t.probation = MinSequential - 1
		t.maxSeq = seq
		t.updateJitterLocked(rtpTS, arrival)
		return false, 0
	}

	udelta := seq - t.maxSeq
	if udelta < MaxDropout {
		if seq < t.maxSeq {
			t.cycles += SeqMod
		}
		if udelta > 1 {
			gap = uint32(udelta - 1)
		}
		t.maxSeq = seq
	} else if udelta <= uint16(SeqMod-uint32(MaxMisorder)) {
		if uint32(seq) == t.badSeq {
			t.initSeqLocked(seq)
			t.restarts++
		} else {
			t.badSeq = (uint32(seq) + 1) & 0xFFFF
			return false, 0
		}
	} else {
		// Duplicate or reordered packet within MaxMisorder window.
		t.reordered++
	}

	t.received++
	if payloadLen > 0 {
		t.bytes += uint64(payloadLen)
	}
	t.updateJitterLocked(rtpTS, arrival)
	return true, gap
}

// RecordSR updates LSR and receipt timestamp when an RTCP Sender Report is received.
func (t *SeqTracker) RecordSR(ntpTime uint64, recvTime time.Time) {
	t.mu.Lock()
	t.lastSRNTPMiddle = NTPMiddle32(ntpTime)
	t.lastSRRecvTime = recvTime
	t.mu.Unlock()
}

// MakeReportBlock computes an RFC 3550 §6.4.1 / Appendix A.3 Report Block and
// advances the interval counters (expectedPrior / receivedPrior).
func (t *SeqTracker) MakeReportBlock(now time.Time) ReportBlock {
	t.mu.Lock()
	defer t.mu.Unlock()

	rb := ReportBlock{SSRC: t.ssrc}
	if !t.initialized || t.probation > 0 || t.received == 0 {
		return rb
	}
	extMax := t.cycles + uint32(t.maxSeq)
	expected := extMax - t.baseSeq + 1

	expectedInterval := int64(expected) - int64(t.expectedPrior)
	t.expectedPrior = expected
	receivedInterval := int64(t.received) - int64(t.receivedPrior)
	t.receivedPrior = t.received
	lostInterval := expectedInterval - receivedInterval

	var frac uint8
	if expectedInterval > 0 && lostInterval > 0 {
		v := (uint64(lostInterval) << 8) / uint64(expectedInterval)
		if v > 255 {
			v = 255
		}
		frac = uint8(v)
	}

	cumLost := ClampCumLost24(int64(expected) - int64(t.received))
	var dlsr uint32
	if t.lastSRNTPMiddle != 0 && !t.lastSRRecvTime.IsZero() && now.After(t.lastSRRecvTime) {
		delaySec := now.Sub(t.lastSRRecvTime).Seconds()
		dlsr = uint32(delaySec * 65536.0)
	}

	rb.FractionLost = frac
	rb.CumulativeLost = cumLost
	rb.ExtendedHighestSeq = extMax
	rb.Jitter = uint32(t.jitter)
	rb.LSR = t.lastSRNTPMiddle
	rb.DLSR = dlsr
	return rb
}

// PeekStats returns a non-mutating snapshot of tracking metrics suitable for UI polling.
func (t *SeqTracker) PeekStats() TrackerStats {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := TrackerStats{
		SSRC:        t.ssrc,
		ClockRate:   t.clockRate,
		Initialized: t.initialized && t.probation == 0,
		BaseSeq:     t.baseSeq,
		MaxSeq:      t.maxSeq,
		Cycles:      t.cycles,
		Received:    t.received,
		JitterTicks: uint32(t.jitter),
		Bytes:       t.bytes,
		Reordered:   t.reordered,
		LSR:         t.lastSRNTPMiddle,
		Restarts:    t.restarts,
	}
	if t.clockRate > 0 {
		st.JitterMs = t.jitter * 1000.0 / float64(t.clockRate)
	}
	if st.Initialized && t.received > 0 {
		st.ExtendedMaxSeq = t.cycles + uint32(t.maxSeq)
		st.Expected = st.ExtendedMaxSeq - t.baseSeq + 1
		st.CumulativeLost = ClampCumLost24(int64(st.Expected) - int64(t.received))
		expectedInterval := int64(st.Expected) - int64(t.expectedPrior)
		receivedInterval := int64(t.received) - int64(t.receivedPrior)
		lostInterval := expectedInterval - receivedInterval
		if expectedInterval > 0 && lostInterval > 0 {
			v := (uint64(lostInterval) << 8) / uint64(expectedInterval)
			if v > 255 {
				v = 255
			}
			st.FractionLost = uint8(v)
			st.LossPct = float64(lostInterval) * 100.0 / float64(expectedInterval)
		}
	}
	return st
}

// ClampCumLost24 clamps a packet loss count to signed 24-bit range [-8388608, 8388607]
// per RFC 3550 Appendix A.3.
func ClampCumLost24(v int64) int32 {
	if v > 0x7FFFFF {
		return 0x7FFFFF
	}
	if v < -0x800000 {
		return -0x800000
	}
	return int32(v)
}
