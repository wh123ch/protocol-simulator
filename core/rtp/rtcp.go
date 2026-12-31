package rtp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"protosim/core"
)

// RFC 3550 §6 & §12 RTCP packet type constants.
const (
	RTCPTypeSR   uint8 = 200
	RTCPTypeRR   uint8 = 201
	RTCPTypeSDES uint8 = 202
	RTCPTypeBYE  uint8 = 203
	RTCPTypeAPP  uint8 = 204

	// RFC 3550 Appendix A.2 validation mask for the first 16 bits of a compound RTCP packet:
	// version=2, padding=0, PT=200 (SR) or 201 (RR).
	RTCPValidMask  uint16 = 0xE0FE
	RTCPValidValue uint16 = 0x80C8

	// NTPEpochOffset is seconds between 1900-01-01 and 1970-01-01 UTC (25567 * 86400).
	NTPEpochOffset uint64 = 2208988800
)

// RFC 3550 §12.2 SDES item types.
const (
	SDESEnd   uint8 = 0
	SDESCName uint8 = 1
	SDESName  uint8 = 2
	SDESEmail uint8 = 3
	SDESPhone uint8 = 4
	SDESLoc   uint8 = 5
	SDESTool  uint8 = 6
	SDESNote  uint8 = 7
	SDESPriv  uint8 = 8
)

// TimeToNTP converts a Go time.Time into an RFC 3550 §4 64-bit NTP timestamp.
func TimeToNTP(t time.Time) uint64 {
	sec := uint32(uint64(t.Unix()) + NTPEpochOffset)
	frac := uint32((uint64(t.Nanosecond()) << 32) / 1_000_000_000)
	return (uint64(sec) << 32) | uint64(frac)
}

// NTPToTime converts a 64-bit NTP timestamp back to UTC time.Time (epoch 1900).
func NTPToTime(ntp uint64) time.Time {
	sec := int64(ntp>>32) - int64(NTPEpochOffset)
	nsec := (int64(uint32(ntp)) * 1_000_000_000) >> 32
	return time.Unix(sec, nsec).UTC()
}

// NTPMiddle32 extracts the middle 32 bits of a 64-bit NTP timestamp (used as LSR).
func NTPMiddle32(ntp uint64) uint32 {
	return uint32(ntp >> 16)
}

// ComputeRTT computes RTT from arrival time, LSR, and DLSR (in 1/65536 s units)
// per RFC 3550 §6.4.1 / Figure 2.
func ComputeRTT(recvTime time.Time, lsr, dlsr uint32) (time.Duration, bool) {
	if lsr == 0 {
		return 0, false
	}
	a := NTPMiddle32(TimeToNTP(recvTime))
	diff := a - lsr - dlsr
	// Reject wraparound negative values (RTT >= 32768 s is invalid).
	if diff&0x80000000 != 0 {
		return 0, false
	}
	return time.Duration(float64(diff) / 65536.0 * float64(time.Second)), true
}

// RTCPPacket is implemented by all RFC 3550 RTCP packet types.
type RTCPPacket interface {
	Type() uint8
	Marshal() ([]byte, error)
}

// ReportBlock is an RFC 3550 §6.4.1 24-byte reception report block.
type ReportBlock struct {
	SSRC               uint32 `json:"ssrc"`
	FractionLost       uint8  `json:"fractionLost"`
	CumulativeLost     int32  `json:"cumulativeLost"` // signed 24-bit clamped
	ExtendedHighestSeq uint32 `json:"extendedHighestSeq"`
	Jitter             uint32 `json:"jitter"`
	LSR                uint32 `json:"lsr"`
	DLSR               uint32 `json:"dlsr"`
}

func marshalReportBlock(dst []byte, rb ReportBlock) {
	binary.BigEndian.PutUint32(dst[0:4], rb.SSRC)
	dst[4] = rb.FractionLost
	cl := uint32(ClampCumLost24(int64(rb.CumulativeLost))) & 0x00FFFFFF
	dst[5] = byte(cl >> 16)
	dst[6] = byte(cl >> 8)
	dst[7] = byte(cl)
	binary.BigEndian.PutUint32(dst[8:12], rb.ExtendedHighestSeq)
	binary.BigEndian.PutUint32(dst[12:16], rb.Jitter)
	binary.BigEndian.PutUint32(dst[16:20], rb.LSR)
	binary.BigEndian.PutUint32(dst[20:24], rb.DLSR)
}

func parseReportBlock(src []byte) ReportBlock {
	u := int32(src[5])<<16 | int32(src[6])<<8 | int32(src[7])
	if u&0x00800000 != 0 {
		u |= ^0x00FFFFFF
	}
	return ReportBlock{
		SSRC:               binary.BigEndian.Uint32(src[0:4]),
		FractionLost:       src[4],
		CumulativeLost:     u,
		ExtendedHighestSeq: binary.BigEndian.Uint32(src[8:12]),
		Jitter:             binary.BigEndian.Uint32(src[12:16]),
		LSR:                binary.BigEndian.Uint32(src[16:20]),
		DLSR:               binary.BigEndian.Uint32(src[20:24]),
	}
}

func putRTCPHeader(dst []byte, pad bool, count uint8, pt uint8, totalLen int) {
	b0 := (Version << 6) | (count & 0x1F)
	if pad {
		b0 |= 0x20
	}
	dst[0] = b0
	dst[1] = pt
	binary.BigEndian.PutUint16(dst[2:4], uint16(totalLen/4-1))
}

// SenderReport is RFC 3550 §6.4.1 RTCP SR (PT=200).
type SenderReport struct {
	SSRC        uint32
	NTPTime     uint64
	RTPTime     uint32
	PacketCount uint32
	OctetCount  uint32 // payload bytes only (no RTP header/padding)
	Reports     []ReportBlock
}

func (sr *SenderReport) Type() uint8 { return RTCPTypeSR }

func (sr *SenderReport) Marshal() ([]byte, error) {
	if len(sr.Reports) > 31 {
		return nil, fmt.Errorf(core.Tr("RTCP SR Report Block 数量超限: %d (最大 31)", "RTCP SR report block count exceeds 31: %d"), len(sr.Reports))
	}
	total := 28 + len(sr.Reports)*24
	buf := make([]byte, total)
	putRTCPHeader(buf, false, uint8(len(sr.Reports)), RTCPTypeSR, total)
	binary.BigEndian.PutUint32(buf[4:8], sr.SSRC)
	binary.BigEndian.PutUint64(buf[8:16], sr.NTPTime)
	binary.BigEndian.PutUint32(buf[16:20], sr.RTPTime)
	binary.BigEndian.PutUint32(buf[20:24], sr.PacketCount)
	binary.BigEndian.PutUint32(buf[24:28], sr.OctetCount)
	for i, rb := range sr.Reports {
		marshalReportBlock(buf[28+i*24:28+(i+1)*24], rb)
	}
	return buf, nil
}

// ReceiverReport is RFC 3550 §6.4.2 RTCP RR (PT=201).
type ReceiverReport struct {
	SSRC    uint32
	Reports []ReportBlock
}

func (rr *ReceiverReport) Type() uint8 { return RTCPTypeRR }

func (rr *ReceiverReport) Marshal() ([]byte, error) {
	if len(rr.Reports) > 31 {
		return nil, fmt.Errorf(core.Tr("RTCP RR Report Block 数量超限: %d (最大 31)", "RTCP RR report block count exceeds 31: %d"), len(rr.Reports))
	}
	total := 8 + len(rr.Reports)*24
	buf := make([]byte, total)
	putRTCPHeader(buf, false, uint8(len(rr.Reports)), RTCPTypeRR, total)
	binary.BigEndian.PutUint32(buf[4:8], rr.SSRC)
	for i, rb := range rr.Reports {
		marshalReportBlock(buf[8+i*24:8+(i+1)*24], rb)
	}
	return buf, nil
}

// SDESItem represents one item in an SDES chunk.
type SDESItem struct {
	Type   uint8
	Text   string
	Prefix string // used only when Type == SDESPriv (8)
}

// SDESChunk represents one SSRC/CSRC chunk inside an RTCP SDES packet.
type SDESChunk struct {
	Source   uint32
	Items    []SDESItem
	PadBytes int // populated during parsing (1..4 bytes including END=0)
}

// SourceDescription is RFC 3550 §6.5 RTCP SDES (PT=202).
type SourceDescription struct {
	Chunks []SDESChunk
}

func (s *SourceDescription) Type() uint8 { return RTCPTypeSDES }

func (s *SourceDescription) Marshal() ([]byte, error) {
	if len(s.Chunks) > 31 {
		return nil, fmt.Errorf(core.Tr("RTCP SDES chunk 数量超限: %d (最大 31)", "RTCP SDES chunk count exceeds 31: %d"), len(s.Chunks))
	}
	buf := make([]byte, 4, 64)
	for _, ch := range s.Chunks {
		chunk := make([]byte, 4, 32)
		binary.BigEndian.PutUint32(chunk[0:4], ch.Source)
		for _, it := range ch.Items {
			if it.Type == SDESEnd {
				continue
			}
			if it.Type == SDESPriv {
				pref := []byte(it.Prefix)
				txt := []byte(it.Text)
				if len(pref) > 255 || 1+len(pref)+len(txt) > 255 {
					return nil, errors.New(core.Tr("RTCP SDES PRIV 项超过 255 字节", "RTCP SDES PRIV item exceeds 255 bytes"))
				}
				chunk = append(chunk, it.Type, byte(1+len(pref)+len(txt)), byte(len(pref)))
				chunk = append(chunk, pref...)
				chunk = append(chunk, txt...)
				continue
			}
			txt := []byte(it.Text)
			if len(txt) > 255 {
				return nil, fmt.Errorf(core.Tr("RTCP SDES 项长度 %d 超过 255 字节", "RTCP SDES item length %d exceeds 255 bytes"), len(txt))
			}
			chunk = append(chunk, it.Type, byte(len(txt)))
			chunk = append(chunk, txt...)
		}
		// RFC 3550 Appendix A.4: ALWAYS append END=0 plus zeros up to next 32-bit boundary.
		// Even when len(chunk) is already a multiple of 4, pad = 4 - (len & 3) = 4 zero bytes.
		pad := 4 - (len(chunk) & 3)
		for i := 0; i < pad; i++ {
			chunk = append(chunk, 0x00)
		}
		buf = append(buf, chunk...)
	}
	putRTCPHeader(buf, false, uint8(len(s.Chunks)), RTCPTypeSDES, len(buf))
	return buf, nil
}

// Goodbye is RFC 3550 §6.6 RTCP BYE (PT=203).
type Goodbye struct {
	Sources []uint32
	Reason  string
}

func (g *Goodbye) Type() uint8 { return RTCPTypeBYE }

func (g *Goodbye) Marshal() ([]byte, error) {
	if len(g.Sources) > 31 {
		return nil, fmt.Errorf(core.Tr("RTCP BYE SSRC 数量超限: %d (最大 31)", "RTCP BYE SSRC count exceeds 31: %d"), len(g.Sources))
	}
	buf := make([]byte, 4+len(g.Sources)*4)
	for i, src := range g.Sources {
		binary.BigEndian.PutUint32(buf[4+i*4:8+i*4], src)
	}
	if g.Reason != "" {
		rb := []byte(g.Reason)
		if len(rb) > 255 {
			rb = rb[:255]
		}
		buf = append(buf, byte(len(rb)))
		buf = append(buf, rb...)
		if rem := len(buf) & 3; rem != 0 {
			for i := 0; i < 4-rem; i++ {
				buf = append(buf, 0x00)
			}
		}
	}
	putRTCPHeader(buf, false, uint8(len(g.Sources)), RTCPTypeBYE, len(buf))
	return buf, nil
}

// AppDefined is RFC 3550 §6.7 RTCP APP (PT=204).
type AppDefined struct {
	Subtype uint8
	Source  uint32
	Name    [4]byte
	Data    []byte // must be a multiple of 4 bytes
}

func (a *AppDefined) Type() uint8 { return RTCPTypeAPP }

func (a *AppDefined) Marshal() ([]byte, error) {
	if a.Subtype > 31 {
		return nil, fmt.Errorf(core.Tr("RTCP APP subtype 超限: %d (最大 31)", "RTCP APP subtype exceeds 31: %d"), a.Subtype)
	}
	if len(a.Data)%4 != 0 {
		return nil, fmt.Errorf(core.Tr("RTCP APP 数据长度 %d 不是 4 字节倍数", "RTCP APP data length %d is not a multiple of 4"), len(a.Data))
	}
	total := 12 + len(a.Data)
	buf := make([]byte, total)
	putRTCPHeader(buf, false, a.Subtype, RTCPTypeAPP, total)
	binary.BigEndian.PutUint32(buf[4:8], a.Source)
	copy(buf[8:12], a.Name[:])
	copy(buf[12:], a.Data)
	return buf, nil
}

// RawRTCPPacket preserves unknown/extension RTCP packets (e.g. PT 205/206/207).
type RawRTCPPacket struct {
	Subtype uint8
	PT      uint8
	Payload []byte
}

func (r *RawRTCPPacket) Type() uint8 { return r.PT }

func (r *RawRTCPPacket) Marshal() ([]byte, error) {
	if len(r.Payload)%4 != 0 {
		return nil, errors.New(core.Tr("原始 RTCP 载荷不是 4 字节倍数", "Raw RTCP payload is not a multiple of 4"))
	}
	total := 4 + len(r.Payload)
	buf := make([]byte, total)
	putRTCPHeader(buf, false, r.Subtype, r.PT, total)
	copy(buf[4:], r.Payload)
	return buf, nil
}

// MarshalCompound encodes an RFC 3550 §6.1 compound RTCP packet.
// The first sub-packet MUST be SR (200) or RR (201).
func MarshalCompound(pkts ...RTCPPacket) ([]byte, error) {
	if len(pkts) == 0 {
		return nil, errors.New(core.Tr("RTCP 复合包不能为空", "RTCP compound packet cannot be empty"))
	}
	ft := pkts[0].Type()
	if ft != RTCPTypeSR && ft != RTCPTypeRR {
		return nil, fmt.Errorf(core.Tr("RTCP 复合包首包必须为 SR(200) 或 RR(201)，收到 PT=%d", "First packet in RTCP compound must be SR(200) or RR(201), got PT=%d"), ft)
	}
	var out []byte
	for _, p := range pkts {
		b, err := p.Marshal()
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

// ParseCompound decodes and strictly validates an RFC 3550 §6.1 / Appendix A.2
// compound RTCP packet.
func ParseCompound(raw []byte) ([]RTCPPacket, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf(core.Tr("RTCP 包长度不足: %d B", "RTCP packet too short: %d B"), len(raw))
	}
	if len(raw)%4 != 0 {
		return nil, fmt.Errorf(core.Tr("RTCP 复合包长度 %d 未按 4 字节对齐", "RTCP compound packet length %d is not 32-bit aligned"), len(raw))
	}
	first16 := binary.BigEndian.Uint16(raw[:2])
	if (first16 & RTCPValidMask) != RTCPValidValue {
		return nil, fmt.Errorf(core.Tr("RTCP 首包校验失败 (0x%04X): 首包必须为 V=2, P=0 且 PT=SR(200) 或 RR(201)", "Invalid first RTCP packet (0x%04X): must be V=2, P=0, PT=SR(200) or RR(201)"), first16)
	}

	var out []RTCPPacket
	off := 0
	for off < len(raw) {
		if off+4 > len(raw) {
			return nil, errors.New(core.Tr("RTCP 子包头截断", "RTCP sub-packet header truncated"))
		}
		b0 := raw[off]
		ver := b0 >> 6
		if ver != Version {
			return nil, fmt.Errorf(core.Tr("RTCP 子包版本非法: %d", "Invalid RTCP sub-packet version: %d"), ver)
		}
		pad := (b0 & 0x20) != 0
		count := b0 & 0x1F
		pt := raw[off+1]
		lengthWords := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		pktLen := (lengthWords + 1) * 4
		if off+pktLen > len(raw) {
			return nil, fmt.Errorf(core.Tr("RTCP 子包(PT=%d)长度越界: %d B", "RTCP sub-packet (PT=%d) length exceeds buffer: %d B"), pt, pktLen)
		}

		bodyEnd := off + pktLen
		if pad {
			if bodyEnd != len(raw) {
				return nil, errors.New(core.Tr("RTCP 复合包仅最后一个子包允许设置 P=1", "Only the last sub-packet in an RTCP compound may set P=1"))
			}
			padCount := int(raw[bodyEnd-1])
			if padCount == 0 || padCount%4 != 0 || padCount > pktLen-4 {
				return nil, fmt.Errorf(core.Tr("非法 RTCP 填充字节数: %d", "Invalid RTCP padding count: %d"), padCount)
			}
			bodyEnd -= padCount
		}

		body := raw[off+4 : bodyEnd]
		pkt, err := parseRTCPBody(pt, count, body)
		if err != nil {
			return nil, err
		}
		out = append(out, pkt)
		off += pktLen
	}
	if off != len(raw) {
		return nil, errors.New(core.Tr("RTCP 复合包末尾存在未解析字节", "Trailing unparsed bytes in RTCP compound packet"))
	}
	return out, nil
}

func parseRTCPBody(pt, count uint8, body []byte) (RTCPPacket, error) {
	switch pt {
	case RTCPTypeSR:
		need := 24 + int(count)*24
		if len(body) < need {
			return nil, fmt.Errorf(core.Tr("RTCP SR 长度不足: 需要 %d B 实际 %d B", "RTCP SR body too short: need %d B, got %d B"), need, len(body))
		}
		sr := &SenderReport{
			SSRC:        binary.BigEndian.Uint32(body[0:4]),
			NTPTime:     binary.BigEndian.Uint64(body[4:12]),
			RTPTime:     binary.BigEndian.Uint32(body[12:16]),
			PacketCount: binary.BigEndian.Uint32(body[16:20]),
			OctetCount:  binary.BigEndian.Uint32(body[20:24]),
			Reports:     make([]ReportBlock, count),
		}
		for i := 0; i < int(count); i++ {
			sr.Reports[i] = parseReportBlock(body[24+i*24 : 24+(i+1)*24])
		}
		return sr, nil

	case RTCPTypeRR:
		need := 4 + int(count)*24
		if len(body) < need {
			return nil, fmt.Errorf(core.Tr("RTCP RR 长度不足: 需要 %d B 实际 %d B", "RTCP RR body too short: need %d B, got %d B"), need, len(body))
		}
		rr := &ReceiverReport{
			SSRC:    binary.BigEndian.Uint32(body[0:4]),
			Reports: make([]ReportBlock, count),
		}
		for i := 0; i < int(count); i++ {
			rr.Reports[i] = parseReportBlock(body[4+i*24 : 4+(i+1)*24])
		}
		return rr, nil

	case RTCPTypeSDES:
		sd := &SourceDescription{Chunks: make([]SDESChunk, 0, count)}
		pos := 0
		for i := 0; i < int(count); i++ {
			if pos+4 > len(body) {
				return nil, errors.New(core.Tr("RTCP SDES chunk 截断", "RTCP SDES chunk truncated"))
			}
			chStart := pos
			ch := SDESChunk{Source: binary.BigEndian.Uint32(body[pos : pos+4])}
			pos += 4
			for {
				if pos >= len(body) {
					return nil, errors.New(core.Tr("RTCP SDES chunk 缺少 END(0) 终止符", "RTCP SDES chunk missing END(0) terminator"))
				}
				itType := body[pos]
				pos++
				if itType == SDESEnd {
					endPos := pos
					// Skip remaining zero pad bytes to 4-byte boundary (RFC 3550 Appendix A.4).
					for (pos-chStart)&3 != 0 {
						if pos >= len(body) {
							return nil, errors.New(core.Tr("RTCP SDES 填充截断", "RTCP SDES padding truncated"))
						}
						pos++
					}
					ch.PadBytes = pos - (endPos - 1)
					break
				}
				if pos >= len(body) {
					return nil, errors.New(core.Tr("RTCP SDES item 缺少长度字段", "RTCP SDES item missing length byte"))
				}
				itLen := int(body[pos])
				pos++
				if pos+itLen > len(body) {
					return nil, errors.New(core.Tr("RTCP SDES item 数据越界", "RTCP SDES item exceeds chunk boundary"))
				}
				data := body[pos : pos+itLen]
				pos += itLen
				if itType == SDESPriv {
					if itLen < 1 {
						return nil, errors.New(core.Tr("RTCP SDES PRIV 缺少前缀长度", "RTCP SDES PRIV missing prefix length"))
					}
					pLen := int(data[0])
					if 1+pLen > itLen {
						return nil, errors.New(core.Tr("RTCP SDES PRIV 前缀越界", "RTCP SDES PRIV prefix exceeds item length"))
					}
					ch.Items = append(ch.Items, SDESItem{
						Type:   itType,
						Prefix: string(data[1 : 1+pLen]),
						Text:   string(data[1+pLen:]),
					})
				} else {
					ch.Items = append(ch.Items, SDESItem{
						Type: itType,
						Text: string(data),
					})
				}
			}
			sd.Chunks = append(sd.Chunks, ch)
		}
		return sd, nil

	case RTCPTypeBYE:
		need := int(count) * 4
		if len(body) < need {
			return nil, errors.New(core.Tr("RTCP BYE SSRC 列表截断", "RTCP BYE SSRC list truncated"))
		}
		bye := &Goodbye{Sources: make([]uint32, count)}
		for i := 0; i < int(count); i++ {
			bye.Sources[i] = binary.BigEndian.Uint32(body[i*4 : (i+1)*4])
		}
		pos := need
		if pos < len(body) {
			rLen := int(body[pos])
			pos++
			if pos+rLen > len(body) {
				return nil, errors.New(core.Tr("RTCP BYE 原因字符串越界", "RTCP BYE reason exceeds packet length"))
			}
			bye.Reason = string(body[pos : pos+rLen])
		}
		return bye, nil

	case RTCPTypeAPP:
		if len(body) < 8 {
			return nil, errors.New(core.Tr("RTCP APP 长度不足", "RTCP APP body too short"))
		}
		app := &AppDefined{
			Subtype: count,
			Source:  binary.BigEndian.Uint32(body[0:4]),
		}
		copy(app.Name[:], body[4:8])
		if len(body) > 8 {
			app.Data = append([]byte(nil), body[8:]...)
		}
		return app, nil

	default:
		return &RawRTCPPacket{
			Subtype: count,
			PT:      pt,
			Payload: append([]byte(nil), body...),
		}, nil
	}
}
