package sv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

// ChannelSample holds one decoded or synthesized PhsMeas1 channel sample.
type ChannelSample struct {
	Raw     int32  `json:"raw"`     // Raw int32 value (1mA/LSB for I, 10mV/LSB for V)
	Quality uint32 `json:"quality"` // Raw IEC 61850 Quality bitfield
}

// ASDU represents a single IEC 61850-9-2LE ASDU element inside savPdu.seqASDU.
type ASDU struct {
	SvID        string
	HasDatSet   bool
	DatSet      string
	SmpCnt      uint16
	ConfRev     uint32
	HasRefrTm   bool
	RefrTm      time.Time
	RefrTmTQ    uint8 // TimeQuality byte (8th byte of UtcTime)
	HasSmpSynch bool
	SmpSynch    uint8 // 0=none, 1=local, 2=global
	HasSmpRate  bool
	SmpRate     uint16
	SeqData     []byte // 64-byte PhsMeas1 (or raw bytes if non-standard length)
	HasSmpMod   bool
	SmpMod      uint16
	HasGmidData bool
	GmidData    [8]byte
}

// SavPdu represents the decoded ASN.1 BER savPdu (APPLICATION 0, tag 0x60).
type SavPdu struct {
	NoASDU      uint16
	HasSecurity bool
	SecurityRaw []byte
	ASDUs       []ASDU
}

// Frame represents a decoded SV PDU (8-byte SV header + savPdu).
type Frame struct {
	APPID     uint16
	Length    uint16 // Total SV header + savPdu length
	Reserved1 uint16 // bit 15 = Simulated (S)
	Reserved2 uint16
	SavPdu    SavPdu
	RawPDU    []byte // Exact trimmed SV PDU slice (Length bytes)
}

// EthSVFrame wraps an SV Frame with Ethernet II + optional 802.1Q VLAN metadata.
type EthSVFrame struct {
	Eth   core.EthFrame
	Frame Frame
}

// Simulated reports whether Reserved1 bit 15 (S bit) is set.
func (f Frame) Simulated() bool {
	return f.Reserved1&Reserve1SimulatedBit != 0
}

// EncodePhsMeas1 packs 8 ChannelSample entries into a 64-byte big-endian PhsMeas1 blob.
func EncodePhsMeas1(ch [ChannelCount]ChannelSample) []byte {
	out := make([]byte, PhsMeas1Size)
	for i := 0; i < ChannelCount; i++ {
		off := i * 8
		binary.BigEndian.PutUint32(out[off:off+4], uint32(ch[i].Raw))
		binary.BigEndian.PutUint32(out[off+4:off+8], ch[i].Quality)
	}
	return out
}

// DecodePhsMeas1 unpacks a 64-byte big-endian PhsMeas1 payload into 8 ChannelSample entries.
func DecodePhsMeas1(data []byte) ([ChannelCount]ChannelSample, error) {
	var out [ChannelCount]ChannelSample
	if len(data) != PhsMeas1Size {
		return out, fmt.Errorf(core.Tr("PhsMeas1 seqData 长度应为 64 字节，实际 %d 字节", "PhsMeas1 seqData length must be 64 bytes, got %d"), len(data))
	}
	for i := 0; i < ChannelCount; i++ {
		off := i * 8
		out[i].Raw = int32(binary.BigEndian.Uint32(data[off : off+4]))
		out[i].Quality = binary.BigEndian.Uint32(data[off+4 : off+8])
	}
	return out, nil
}

// RawToEng converts a raw PhsMeas1 int32 value to Amps (for Ia..In) or Volts (for Va..Vn).
func RawToEng(chIdx int, raw int32) float64 {
	if IsCurrentChannel(chIdx) {
		return float64(raw) * (CurrentScaleMaPerLSB / 1000.0)
	}
	return float64(raw) * (VoltageScaleMvPerLSB / 1000.0)
}

// EngToRaw converts Amps/Volts to saturated PhsMeas1 int32 (1mA/LSB or 10mV/LSB).
func EngToRaw(chIdx int, val float64) int32 {
	var scaled float64
	if IsCurrentChannel(chIdx) {
		scaled = val * (1000.0 / CurrentScaleMaPerLSB)
	} else {
		scaled = val * (1000.0 / VoltageScaleMvPerLSB)
	}
	// Round to nearest integer without importing math unnecessarily? Let's use manual half-away-from-zero.
	if scaled >= 0 {
		scaled += 0.5
	} else {
		scaled -= 0.5
	}
	const maxI32 = 2147483647.0
	const minI32 = -2147483648.0
	if scaled > maxI32 {
		return 2147483647
	}
	if scaled < minI32 {
		return -2147483648
	}
	return int32(scaled)
}

// EncodeUtcTime encodes a Go time.Time into an 8-byte IEC 61850 UtcTime.
func EncodeUtcTime(t time.Time, tq uint8) [8]byte {
	var out [8]byte
	u := t.UTC()
	sec := uint32(u.Unix())
	frac := uint32((uint64(u.Nanosecond()) << 24) / 1000000000)
	binary.BigEndian.PutUint32(out[0:4], sec)
	out[4] = byte(frac >> 16)
	out[5] = byte(frac >> 8)
	out[6] = byte(frac)
	out[7] = tq
	return out
}

// DecodeUtcTime decodes an 8-byte IEC 61850 UtcTime.
func DecodeUtcTime(b []byte) (time.Time, uint8, error) {
	if len(b) != 8 {
		return time.Time{}, 0, fmt.Errorf(core.Tr("UtcTime 长度应为 8 字节，实际 %d", "UtcTime must be 8 bytes, got %d"), len(b))
	}
	sec := int64(binary.BigEndian.Uint32(b[0:4]))
	frac := (uint64(b[4]) << 16) | (uint64(b[5]) << 8) | uint64(b[6])
	nsec := int64((frac * 1000000000) >> 24)
	return time.Unix(sec, nsec).UTC(), b[7], nil
}

// berEncodeLen encodes a definite ASN.1 BER length.
func berEncodeLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n <= 0xFF {
		return []byte{0x81, byte(n)}
	}
	if n <= 0xFFFF {
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

// berDecodeLen decodes a definite ASN.1 BER length at pos within data[0:limit].
func berDecodeLen(data []byte, pos, limit int) (length int, next int, err error) {
	if pos >= limit || limit > len(data) {
		return 0, 0, errors.New(core.Tr("BER 长度越界", "BER length out of bounds"))
	}
	b := data[pos]
	pos++
	if b&0x80 == 0 {
		return int(b), pos, nil
	}
	numBytes := int(b & 0x7F)
	if numBytes == 0 || numBytes > 4 {
		return 0, 0, fmt.Errorf(core.Tr("不支持的 BER 长度字节数: %d", "Unsupported BER length octets: %d"), numBytes)
	}
	if pos+numBytes > limit {
		return 0, 0, errors.New(core.Tr("BER 长格式长度截断", "Truncated BER long-form length"))
	}
	for i := 0; i < numBytes; i++ {
		length = (length << 8) | int(data[pos+i])
	}
	pos += numBytes
	if length < 0 || pos+length > limit {
		return 0, 0, fmt.Errorf(core.Tr("BER 值长度 (%d) 超出报文边界", "BER value length (%d) exceeds buffer"), length)
	}
	return length, pos, nil
}

func appendTLV(dst []byte, tag byte, val []byte) []byte {
	dst = append(dst, tag)
	dst = append(dst, berEncodeLen(len(val))...)
	return append(dst, val...)
}

func encodeMinUint(v uint32) []byte {
	switch {
	case v <= 0xFF:
		return []byte{byte(v)}
	case v <= 0xFFFF:
		return []byte{byte(v >> 8), byte(v)}
	case v <= 0xFFFFFF:
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
}

func decodeUintBE(b []byte) uint32 {
	var v uint32
	for _, x := range b {
		v = (v << 8) | uint32(x)
	}
	return v
}

// EncodeASDU encodes a single ASDU SEQUENCE (0x30).
func EncodeASDU(a ASDU) []byte {
	body := make([]byte, 0, 112)
	body = appendTLV(body, TagSVID, []byte(a.SvID))
	if a.HasDatSet && a.DatSet != "" {
		body = appendTLV(body, TagDatSet, []byte(a.DatSet))
	}
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], a.SmpCnt)
	body = appendTLV(body, TagSmpCnt, b2[:])

	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], a.ConfRev)
	body = appendTLV(body, TagConfRev, b4[:])

	if a.HasRefrTm {
		ut := EncodeUtcTime(a.RefrTm, a.RefrTmTQ)
		body = appendTLV(body, TagRefrTm, ut[:])
	}
	if a.HasSmpSynch {
		body = appendTLV(body, TagSmpSynch, []byte{a.SmpSynch})
	}
	if a.HasSmpRate {
		binary.BigEndian.PutUint16(b2[:], a.SmpRate)
		body = appendTLV(body, TagSmpRate, b2[:])
	}
	body = appendTLV(body, TagSeqData, a.SeqData)
	if a.HasSmpMod {
		// Matches libiec61850 sv_publisher.c (2-byte big-endian) and Wireshark dissect_ber_integer.
		binary.BigEndian.PutUint16(b2[:], a.SmpMod)
		body = appendTLV(body, TagSmpMod, b2[:])
	}
	if a.HasGmidData {
		body = appendTLV(body, TagGmidData, a.GmidData[:])
	}
	return appendTLV(nil, TagASDU, body)
}

// EncodeSavPdu encodes savPdu (0x60).
func EncodeSavPdu(p SavPdu) ([]byte, error) {
	if len(p.ASDUs) == 0 {
		return nil, errors.New(core.Tr("savPdu 至少需要 1 个 ASDU", "savPdu requires at least 1 ASDU"))
	}
	noASDU := p.NoASDU
	if noASDU == 0 {
		noASDU = uint16(len(p.ASDUs))
	}
	seqBody := make([]byte, 0, len(p.ASDUs)*120)
	for _, a := range p.ASDUs {
		seqBody = append(seqBody, EncodeASDU(a)...)
	}
	inner := make([]byte, 0, len(seqBody)+16)
	inner = appendTLV(inner, TagNoASDU, encodeMinUint(uint32(noASDU)))
	if p.HasSecurity {
		inner = appendTLV(inner, TagSecurity, p.SecurityRaw)
	}
	inner = appendTLV(inner, TagSeqASDU, seqBody)
	return appendTLV(nil, TagSavPdu, inner), nil
}

// EncodeSVPDU encodes the 8-byte SV header plus ASN.1 BER savPdu.
func EncodeSVPDU(appID, reserved1, reserved2 uint16, p SavPdu) ([]byte, error) {
	sav, err := EncodeSavPdu(p)
	if err != nil {
		return nil, err
	}
	totalLen := SVHeaderLen + len(sav)
	if totalLen > 65535 {
		return nil, fmt.Errorf(core.Tr("SV PDU 长度超出 uint16 上限: %d", "SV PDU length exceeds uint16 limit: %d"), totalLen)
	}
	out := make([]byte, totalLen)
	binary.BigEndian.PutUint16(out[0:2], appID)
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], reserved1)
	binary.BigEndian.PutUint16(out[6:8], reserved2)
	copy(out[SVHeaderLen:], sav)
	return out, nil
}

// EncodeEthSVFrame builds an Ethernet II (or 802.1Q VLAN tagged) SV frame.
func EncodeEthSVFrame(dst, src [6]byte, useVLAN bool, vlanPrio uint8, vlanID uint16, appID, res1, res2 uint16, p SavPdu) ([]byte, []byte, error) {
	pdu, err := EncodeSVPDU(appID, res1, res2, p)
	if err != nil {
		return nil, nil, err
	}
	var eth []byte
	if useVLAN {
		eth = core.EncodeEthVLANFrame(dst, src, vlanPrio, vlanID, EtherTypeSV, pdu)
	} else {
		eth = core.EncodeEthFrame(dst, src, EtherTypeSV, pdu)
	}
	return eth, pdu, nil
}

// DecodeSVPDU parses the 8-byte SV header, strips trailing Ethernet padding using Length,
// and decodes the ASN.1 BER savPdu and all contained ASDUs.
func DecodeSVPDU(payload []byte) (Frame, error) {
	if len(payload) < SVHeaderLen {
		return Frame{}, fmt.Errorf(core.Tr("SV 报文头不足 8 字节 (实际 %d)", "SV header shorter than 8 bytes (got %d)"), len(payload))
	}
	f := Frame{
		APPID:     binary.BigEndian.Uint16(payload[0:2]),
		Length:    binary.BigEndian.Uint16(payload[2:4]),
		Reserved1: binary.BigEndian.Uint16(payload[4:6]),
		Reserved2: binary.BigEndian.Uint16(payload[6:8]),
	}
	if int(f.Length) < SVHeaderLen {
		return f, fmt.Errorf(core.Tr("SV Length 字段非法: %d (<8)", "Invalid SV Length field: %d (<8)"), f.Length)
	}
	if len(payload) < int(f.Length) {
		return f, fmt.Errorf(core.Tr("SV PDU 截断: 声明 %d 字节，实际 %d 字节", "Truncated SV PDU: declared %d bytes, got %d"), f.Length, len(payload))
	}
	// Strip any trailing Ethernet padding beyond SVHeader.Length.
	trimmed := payload[:int(f.Length)]
	f.RawPDU = append([]byte(nil), trimmed...)
	apdu := trimmed[SVHeaderLen:]
	sav, err := DecodeSavPdu(apdu)
	if err != nil {
		return f, err
	}
	f.SavPdu = sav
	return f, nil
}

// DecodeSavPdu parses an ASN.1 BER savPdu (tag 0x60).
func DecodeSavPdu(apdu []byte) (SavPdu, error) {
	if len(apdu) < 2 {
		return SavPdu{}, errors.New(core.Tr("savPdu 过短", "savPdu too short"))
	}
	if apdu[0] != TagSavPdu {
		return SavPdu{}, fmt.Errorf(core.Tr("无效 savPdu 标签: 0x%02X (期望 0x60)", "Invalid savPdu tag: 0x%02X (expected 0x60)"), apdu[0])
	}
	savLen, pos, err := berDecodeLen(apdu, 1, len(apdu))
	if err != nil {
		return SavPdu{}, err
	}
	savEnd := pos + savLen
	var p SavPdu
	seenNoASDU := false
	seenSeqASDU := false

	for pos < savEnd {
		tag := apdu[pos]
		pos++
		elLen, valPos, err := berDecodeLen(apdu, pos, savEnd)
		if err != nil {
			return p, fmt.Errorf(core.Tr("savPdu 标签 0x%02X 长度无效: %w", "Invalid BER length for savPdu tag 0x%02X: %w"), tag, err)
		}
		val := apdu[valPos : valPos+elLen]
		pos = valPos + elLen

		switch tag {
		case TagNoASDU:
			if len(val) == 0 || len(val) > 4 {
				return p, fmt.Errorf(core.Tr("noASDU 长度非法: %d", "Invalid noASDU length: %d"), len(val))
			}
			p.NoASDU = uint16(decodeUintBE(val))
			seenNoASDU = true
		case TagSecurity:
			p.HasSecurity = true
			p.SecurityRaw = append([]byte(nil), val...)
		case TagSeqASDU:
			asdus, err := decodeSeqASDU(val)
			if err != nil {
				return p, err
			}
			p.ASDUs = asdus
			seenSeqASDU = true
		}
	}
	if !seenNoASDU || !seenSeqASDU {
		return p, errors.New(core.Tr("savPdu 缺少必填字段 noASDU(0x80) 或 seqASDU(0xA2)", "savPdu missing mandatory noASDU(0x80) or seqASDU(0xA2)"))
	}
	if len(p.ASDUs) == 0 {
		return p, errors.New(core.Tr("seqASDU 为空", "seqASDU is empty"))
	}
	return p, nil
}

func decodeSeqASDU(buf []byte) ([]ASDU, error) {
	pos := 0
	var out []ASDU
	for pos < len(buf) {
		tag := buf[pos]
		pos++
		elLen, valPos, err := berDecodeLen(buf, pos, len(buf))
		if err != nil {
			return nil, fmt.Errorf(core.Tr("seqASDU 项长度无效: %w", "Invalid BER length inside seqASDU: %w"), err)
		}
		val := buf[valPos : valPos+elLen]
		pos = valPos + elLen
		if tag != TagASDU {
			continue
		}
		a, err := decodeASDU(val)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func decodeASDU(buf []byte) (ASDU, error) {
	var a ASDU
	pos := 0
	seenSmpCnt := false
	seenConfRev := false
	seenSeqData := false
	seenSvID := false

	for pos < len(buf) {
		tag := buf[pos]
		pos++
		elLen, valPos, err := berDecodeLen(buf, pos, len(buf))
		if err != nil {
			return a, fmt.Errorf(core.Tr("ASDU 标签 0x%02X 长度无效: %w", "Invalid BER length for ASDU tag 0x%02X: %w"), tag, err)
		}
		val := buf[valPos : valPos+elLen]
		pos = valPos + elLen

		switch tag {
		case TagSVID:
			a.SvID = string(val)
			seenSvID = true
		case TagDatSet:
			a.HasDatSet = true
			a.DatSet = string(val)
		case TagSmpCnt:
			if len(val) == 0 || len(val) > 4 {
				return a, fmt.Errorf(core.Tr("smpCnt 长度非法: %d", "Invalid smpCnt length: %d"), len(val))
			}
			a.SmpCnt = uint16(decodeUintBE(val))
			seenSmpCnt = true
		case TagConfRev:
			if len(val) == 0 || len(val) > 4 {
				return a, fmt.Errorf(core.Tr("confRev 长度非法: %d", "Invalid confRev length: %d"), len(val))
			}
			a.ConfRev = decodeUintBE(val)
			seenConfRev = true
		case TagRefrTm:
			t, tq, terr := DecodeUtcTime(val)
			if terr != nil {
				return a, terr
			}
			a.HasRefrTm = true
			a.RefrTm = t
			a.RefrTmTQ = tq
		case TagSmpSynch:
			if len(val) > 0 {
				a.HasSmpSynch = true
				a.SmpSynch = val[len(val)-1]
			}
		case TagSmpRate:
			if len(val) > 0 && len(val) <= 4 {
				a.HasSmpRate = true
				a.SmpRate = uint16(decodeUintBE(val))
			}
		case TagSeqData:
			a.SeqData = append([]byte(nil), val...)
			seenSeqData = true
		case TagSmpMod:
			if len(val) > 0 && len(val) <= 4 {
				a.HasSmpMod = true
				a.SmpMod = uint16(decodeUintBE(val))
			}
		case TagGmidData:
			if len(val) == 8 {
				a.HasGmidData = true
				copy(a.GmidData[:], val)
			}
		}
	}
	if !seenSvID || !seenSmpCnt || !seenConfRev || !seenSeqData {
		return a, errors.New(core.Tr("ASDU 缺少必填字段 (svID/smpCnt/confRev/seqData)", "ASDU missing mandatory field (svID/smpCnt/confRev/seqData)"))
	}
	return a, nil
}

// DecodeEthSVFrame parses an Ethernet II frame (optionally with 802.1Q VLAN),
// validates EtherType 0x88BA, and decodes the SV PDU (stripping padding by Length).
func DecodeEthSVFrame(raw []byte) (EthSVFrame, error) {
	eth, err := core.DecodeEthFrame(raw)
	if err != nil {
		return EthSVFrame{}, err
	}
	if eth.EtherType != EtherTypeSV {
		return EthSVFrame{Eth: eth}, fmt.Errorf(core.Tr("非 SV EtherType: 0x%04X (期望 0x88BA)", "Not SV EtherType: 0x%04X (expected 0x88BA)"), eth.EtherType)
	}
	f, err := DecodeSVPDU(eth.Payload)
	if err != nil {
		return EthSVFrame{Eth: eth}, err
	}
	return EthSVFrame{Eth: eth, Frame: f}, nil
}

// SmpSynchLabel returns a localized label for smpSynch.
func SmpSynchLabel(v uint8) string {
	switch v {
	case SmpSynchNone:
		return core.Tr("0 (未同步/none)", "0 (none)")
	case SmpSynchLocal:
		return core.Tr("1 (本地同步/local)", "1 (local)")
	case SmpSynchGlobal:
		return core.Tr("2 (全局同步/global)", "2 (global)")
	default:
		return fmt.Sprintf("%d (domain)", v)
	}
}

// QualityFlagsText decodes an IEC 61850 Quality uint32 into human-readable flags.
func QualityFlagsText(q uint32) string {
	var parts []string
	switch q & QualValidityMask {
	case QualValidityGood:
		if q == 0 {
			return "Good (0x0000)"
		}
		parts = append(parts, "good")
	case QualValidityInvalidBW:
		parts = append(parts, "invalid(bw)")
	case QualValidityInvalid:
		parts = append(parts, "invalid")
	case QualValidityQuestionable:
		parts = append(parts, "questionable")
	}
	checks := []struct {
		bit  uint32
		name string
	}{
		{QualOverflow, "overflow"},
		{QualOutOfRange, "outOfRange"},
		{QualBadReference, "badRef"},
		{QualOscillatory, "oscillatory"},
		{QualFailure, "failure"},
		{QualOldData, "oldData"},
		{QualInconsistent, "inconsistent"},
		{QualInaccurate, "inaccurate"},
		{QualSourceSubstituted, "substituted"},
		{QualTest, "test"},
		{QualOperatorBlocked, "opBlocked"},
		{QualDerived, "derived"},
	}
	for _, c := range checks {
		if q&c.bit != 0 {
			parts = append(parts, c.name)
		}
	}
	return fmt.Sprintf("%s (0x%08X)", strings.Join(parts, "|"), q)
}
