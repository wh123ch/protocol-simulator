package mms

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"protosim/core"
)

const (
	DefaultPort     = 102
	TPKTVersion     = 0x03
	TPKTHeaderSize  = 4
	MaxTPKTPacket   = 65535
	DefaultTPDUSize = 1024 // exponent 0x0A
	MinTPDUSize     = 128  // exponent 0x07
	MaxTPDUSize     = 8192 // exponent 0x0D
)

// COTP TPDU codes (ISO 8073 / X.224).
const (
	COTPCodeCR byte = 0xE0 // Connect Request
	COTPCodeCC byte = 0xD0 // Connect Confirm
	COTPCodeDR byte = 0x80 // Disconnect Request
	COTPCodeDC byte = 0xC0 // Disconnect Confirm
	COTPCodeDT byte = 0xF0 // Data Transfer
)

// ISO Session SPDU codes (ISO 8327 / X.225).
const (
	SPDUData       byte = 0x01 // Give Tokens + Data Transfer (01 00 01 00)
	SPDUFinish     byte = 0x09 // FN
	SPDUDisconnect byte = 0x0A // DN
	SPDUConnect    byte = 0x0D // CN
	SPDUAccept     byte = 0x0E // AC
	SPDUAbort      byte = 0x19 // AB
)

// ACSE APDU tags (ISO 8650 / X.227).
const (
	ACSEAARQ byte = 0x60
	ACSEAARE byte = 0x61
	ACSERLRQ byte = 0x62
	ACSERLRE byte = 0x63
	ACSEABRT byte = 0x64
)

// Standard OID BER content bytes (cross-checked against pres.asn, acse.asn, and libiec61850).
var (
	oidACSEBytes     = []byte{0x52, 0x01, 0x00, 0x01}       // 2.2.1.0.1
	oidMMSAbsBytes   = []byte{0x28, 0xCA, 0x22, 0x02, 0x01} // 1.0.9506.2.1
	oidMMSAppCtx     = []byte{0x28, 0xCA, 0x22, 0x02, 0x03} // 1.0.9506.2.3
	oidBERBytes      = []byte{0x51, 0x01}                   // 2.1.1
	oidAuthPassBytes = []byte{0x52, 0x03, 0x01}             // 2.2.3.1
)

// OSIParams configures transport/session/presentation/ACSE selectors and titles.
type OSIParams struct {
	CallingTSAP    []byte
	CalledTSAP     []byte
	CallingSSEL    []byte
	CalledSSEL     []byte
	CallingPSEL    []byte
	CalledPSEL     []byte
	CallingAPTitle string
	CallingAEQual  int
	CalledAPTitle  string
	CalledAEQual   int
	TPDUSize       int
	AuthEnabled    bool
	AuthPassword   string
}

func DefaultOSIParams() OSIParams {
	return OSIParams{
		CallingTSAP:    []byte{0x00, 0x01},
		CalledTSAP:     []byte{0x00, 0x01},
		CallingSSEL:    []byte{0x00, 0x01},
		CalledSSEL:     []byte{0x00, 0x01},
		CallingPSEL:    []byte{0x00, 0x00, 0x00, 0x01},
		CalledPSEL:     []byte{0x00, 0x00, 0x00, 0x01},
		CallingAPTitle: "1.1.1.999.1",
		CallingAEQual:  12,
		CalledAPTitle:  "1.1.1.999.1",
		CalledAEQual:   12,
		TPDUSize:       DefaultTPDUSize,
	}
}

// --- TPKT (RFC 1006) ---

// EncodeTPKT prepends the 4-byte RFC 1006 TPKT header.
func EncodeTPKT(cotpPayload []byte) ([]byte, error) {
	total := TPKTHeaderSize + len(cotpPayload)
	if total > MaxTPKTPacket {
		return nil, fmt.Errorf(core.Tr("TPKT 报文超长: %d", "TPKT packet too large: %d"), total)
	}
	out := make([]byte, total)
	out[0] = TPKTVersion
	out[1] = 0x00
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], cotpPayload)
	return out, nil
}

// ReadTPKT reads a complete TPKT packet, handling TCP fragmentation/coalescing.
// Returns (cotpPayload, fullRawTPKT, err).
func ReadTPKT(r io.Reader) ([]byte, []byte, error) {
	var hdr [TPKTHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err
	}
	if hdr[0] != TPKTVersion {
		return nil, hdr[:], fmt.Errorf(core.Tr("TPKT 版本错误: 0x%02X (期望 0x03)", "Invalid TPKT version: 0x%02X (expected 0x03)"), hdr[0])
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < 7 {
		return nil, hdr[:], fmt.Errorf(core.Tr("TPKT 长度非法: %d", "Invalid TPKT length: %d"), total)
	}
	raw := make([]byte, total)
	copy(raw[:4], hdr[:])
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		return nil, nil, err
	}
	return raw[4:], raw, nil
}

// --- COTP (ISO 8073 Class 0) ---

// TPDUSizeToCode converts byte size (128..8192) to ISO 8073 exponent code (7..13).
func TPDUSizeToCode(size int) byte {
	if size < MinTPDUSize {
		size = MinTPDUSize
	}
	if size > MaxTPDUSize {
		size = MaxTPDUSize
	}
	code := byte(7)
	for (1<<code)*2 <= size && code < 13 {
		code++
	}
	return code
}

// COTPPacket represents a decoded COTP TPDU.
type COTPPacket struct {
	Code       byte
	DstRef     uint16
	SrcRef     uint16
	Class      byte
	TPDUSize   int
	CallingSel []byte
	CalledSel  []byte
	EOT        bool
	Reason     byte
	Payload    []byte
}

func EncodeCOTPConnect(code byte, dstRef, srcRef uint16, tpduSize int, callingTSAP, calledTSAP []byte) ([]byte, error) {
	var opts []byte
	opts = append(opts, 0xC0, 0x01, TPDUSizeToCode(tpduSize))
	if len(callingTSAP) > 0 {
		opts = append(opts, 0xC1, byte(len(callingTSAP)))
		opts = append(opts, callingTSAP...)
	}
	if len(calledTSAP) > 0 {
		opts = append(opts, 0xC2, byte(len(calledTSAP)))
		opts = append(opts, calledTSAP...)
	}
	li := 6 + len(opts)
	if li > 254 {
		return nil, fmt.Errorf(core.Tr("COTP 头超长: %d", "COTP header too long: %d"), li)
	}
	cotp := make([]byte, 0, 1+li)
	cotp = append(cotp, byte(li), code)
	var refs [4]byte
	binary.BigEndian.PutUint16(refs[0:2], dstRef)
	binary.BigEndian.PutUint16(refs[2:4], srcRef)
	cotp = append(cotp, refs[:]...)
	cotp = append(cotp, 0x00) // Class 0
	cotp = append(cotp, opts...)
	return EncodeTPKT(cotp)
}

func EncodeCOTPDisconnect(dstRef, srcRef uint16, reason byte) ([]byte, error) {
	cotp := make([]byte, 7)
	cotp[0] = 6
	cotp[1] = COTPCodeDR
	binary.BigEndian.PutUint16(cotp[2:4], dstRef)
	binary.BigEndian.PutUint16(cotp[4:6], srcRef)
	cotp[6] = reason
	return EncodeTPKT(cotp)
}

// EncodeCOTPDataFrames segments payload into one or more TPKT+COTP DT frames respecting tpduSize.
func EncodeCOTPDataFrames(payload []byte, tpduSize int) ([][]byte, error) {
	if tpduSize < MinTPDUSize {
		tpduSize = DefaultTPDUSize
	}
	maxChunk := tpduSize - 3 // 3-byte COTP DT header
	if len(payload) == 0 {
		pkt, err := EncodeTPKT([]byte{0x02, COTPCodeDT, 0x80})
		return [][]byte{pkt}, err
	}
	var frames [][]byte
	for off := 0; off < len(payload); off += maxChunk {
		end := off + maxChunk
		eot := byte(0x00)
		if end >= len(payload) {
			end = len(payload)
			eot = 0x80
		}
		cotp := make([]byte, 3+(end-off))
		cotp[0] = 0x02
		cotp[1] = COTPCodeDT
		cotp[2] = eot
		copy(cotp[3:], payload[off:end])
		pkt, err := EncodeTPKT(cotp)
		if err != nil {
			return nil, err
		}
		frames = append(frames, pkt)
	}
	return frames, nil
}

// ParseCOTP decodes a single COTP TPDU (without TPKT header).
func ParseCOTP(cotp []byte) (COTPPacket, error) {
	if len(cotp) < 2 {
		return COTPPacket{}, errors.New(core.Tr("COTP 长度不足", "COTP too short"))
	}
	li := int(cotp[0])
	if 1+li > len(cotp) {
		return COTPPacket{}, fmt.Errorf(core.Tr("COTP LI 越界: li=%d len=%d", "COTP LI out of bounds: li=%d len=%d"), li, len(cotp))
	}
	code := cotp[1] & 0xF0
	if cotp[1] == COTPCodeDR || cotp[1] == COTPCodeDC {
		code = cotp[1]
	}
	pkt := COTPPacket{Code: code}

	switch code {
	case COTPCodeDT:
		if li < 2 || len(cotp) < 3 {
			return pkt, errors.New(core.Tr("COTP DT 头长度非法", "Invalid COTP DT header length"))
		}
		pkt.EOT = (cotp[2] & 0x80) != 0
		pkt.Payload = cotp[3:]
		return pkt, nil

	case COTPCodeCR, COTPCodeCC:
		if li < 6 {
			return pkt, errors.New(core.Tr("COTP CR/CC 头长度不足", "COTP CR/CC header too short"))
		}
		pkt.DstRef = binary.BigEndian.Uint16(cotp[2:4])
		pkt.SrcRef = binary.BigEndian.Uint16(cotp[4:6])
		pkt.Class = cotp[6]
		pkt.TPDUSize = DefaultTPDUSize
		pos := 7
		end := 1 + li
		for pos+2 <= end {
			opt := cotp[pos]
			olen := int(cotp[pos+1])
			pos += 2
			if pos+olen > end {
				return pkt, errors.New(core.Tr("COTP 选项越界", "COTP option out of bounds"))
			}
			val := cotp[pos : pos+olen]
			pos += olen
			switch opt {
			case 0xC0:
				if olen == 1 && val[0] >= 7 && val[0] <= 13 {
					pkt.TPDUSize = 1 << val[0]
				}
			case 0xC1:
				pkt.CallingSel = append([]byte(nil), val...)
			case 0xC2:
				pkt.CalledSel = append([]byte(nil), val...)
			}
		}
		return pkt, nil

	case COTPCodeDR, COTPCodeDC:
		if li >= 6 {
			pkt.DstRef = binary.BigEndian.Uint16(cotp[2:4])
			pkt.SrcRef = binary.BigEndian.Uint16(cotp[4:6])
			pkt.Reason = cotp[6]
		}
		return pkt, nil

	default:
		return pkt, fmt.Errorf(core.Tr("未知 COTP TPDU 类型: 0x%02X", "Unknown COTP TPDU type: 0x%02X"), cotp[1])
	}
}

// --- ISO Session (ISO 8327 / X.225) ---

func encodeSPDULen(n int) []byte {
	if n <= 254 {
		return []byte{byte(n)}
	}
	return []byte{0xFF, byte(n >> 8), byte(n)}
}

func decodeSPDULen(b []byte) (length int, consumed int, err error) {
	if len(b) < 1 {
		return 0, 0, errors.New(core.Tr("Session 缺少长度字节", "Session missing length byte"))
	}
	if b[0] != 0xFF {
		return int(b[0]), 1, nil
	}
	if len(b) < 3 {
		return 0, 0, errors.New(core.Tr("Session 扩展长度越界", "Session extended length out of bounds"))
	}
	return int(binary.BigEndian.Uint16(b[1:3])), 3, nil
}

func EncodeSessionCN(callingSSEL, calledSSEL, userData []byte) []byte {
	var body bytes.Buffer
	// PGI 5: Connect/Accept Item (PI 19 Options=0, PI 22 Version=2)
	body.Write([]byte{5, 6, 0x13, 1, 0, 0x16, 1, 2})
	// PI 20: Session User Requirements = 0x0002 (duplex)
	body.Write([]byte{0x14, 2, 0x00, 0x02})
	// PI 51: Calling Session Selector
	if len(callingSSEL) > 0 {
		body.WriteByte(0x33)
		body.WriteByte(byte(len(callingSSEL)))
		body.Write(callingSSEL)
	}
	// PI 52: Called Session Selector
	if len(calledSSEL) > 0 {
		body.WriteByte(0x34)
		body.WriteByte(byte(len(calledSSEL)))
		body.Write(calledSSEL)
	}
	// PGI 193 (0xC1): User Data
	body.WriteByte(0xC1)
	body.Write(encodeSPDULen(len(userData)))
	body.Write(userData)

	b := body.Bytes()
	out := make([]byte, 0, 4+len(b))
	out = append(out, SPDUConnect)
	out = append(out, encodeSPDULen(len(b))...)
	out = append(out, b...)
	return out
}

func EncodeSessionAC(calledSSEL, userData []byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{5, 6, 0x13, 1, 0, 0x16, 1, 2})
	body.Write([]byte{0x14, 2, 0x00, 0x02})
	if len(calledSSEL) > 0 {
		body.WriteByte(0x34)
		body.WriteByte(byte(len(calledSSEL)))
		body.Write(calledSSEL)
	}
	body.WriteByte(0xC1)
	body.Write(encodeSPDULen(len(userData)))
	body.Write(userData)

	b := body.Bytes()
	out := make([]byte, 0, 4+len(b))
	out = append(out, SPDUAccept)
	out = append(out, encodeSPDULen(len(b))...)
	out = append(out, b...)
	return out
}

func EncodeSessionDT(userData []byte) []byte {
	out := make([]byte, 4+len(userData))
	out[0] = 0x01
	out[1] = 0x00
	out[2] = 0x01
	out[3] = 0x00
	copy(out[4:], userData)
	return out
}

func EncodeSessionSimple(spduCode byte, userData []byte) []byte {
	var body bytes.Buffer
	if spduCode == SPDUAbort {
		body.Write([]byte{17, 1, 11}) // transport-disconnect
	}
	body.WriteByte(0xC1)
	body.Write(encodeSPDULen(len(userData)))
	body.Write(userData)

	b := body.Bytes()
	out := make([]byte, 0, 4+len(b))
	out = append(out, spduCode)
	out = append(out, encodeSPDULen(len(b))...)
	out = append(out, b...)
	return out
}

type SessionSPDU struct {
	Code        byte
	CallingSSEL []byte
	CalledSSEL  []byte
	UserData    []byte
}

func ParseSession(data []byte) (SessionSPDU, error) {
	if len(data) < 2 {
		return SessionSPDU{}, errors.New(core.Tr("Session SPDU 长度不足", "Session SPDU too short"))
	}
	code := data[0]
	if code == SPDUData {
		if len(data) >= 4 && data[1] == 0x00 && data[2] == 0x01 && data[3] == 0x00 {
			return SessionSPDU{Code: SPDUData, UserData: data[4:]}, nil
		}
		return SessionSPDU{}, errors.New(core.Tr("Session DT 前缀非法", "Invalid Session DT prefix"))
	}

	spduLen, n, err := decodeSPDULen(data[1:])
	if err != nil {
		return SessionSPDU{}, err
	}
	pos := 1 + n
	end := pos + spduLen
	if end > len(data) {
		return SessionSPDU{}, fmt.Errorf(core.Tr("Session SPDU 长度越界: need=%d len=%d", "Session SPDU length out of bounds: need=%d len=%d"), end, len(data))
	}

	res := SessionSPDU{Code: code}
	for pos < end {
		pi := data[pos]
		pos++
		plen, pn, err := decodeSPDULen(data[pos:end])
		if err != nil {
			return res, err
		}
		pos += pn
		if pos+plen > end {
			return res, errors.New(core.Tr("Session 参数越界", "Session parameter out of bounds"))
		}
		val := data[pos : pos+plen]
		pos += plen
		switch pi {
		case 0x33:
			res.CallingSSEL = append([]byte(nil), val...)
		case 0x34:
			res.CalledSSEL = append([]byte(nil), val...)
		case 0xC1, 0xC2:
			res.UserData = val
		}
	}
	return res, nil
}

// --- ISO Presentation (ISO 8823 / X.226) ---

func encodePresUserData(contextID uint8, payload []byte) []byte {
	pdv := EncodeSeq(
		EncodeUniversal(TagInteger, false, EncodeUint(uint64(contextID))),
		EncodeContext(0, true, payload),
	)
	return EncodeApplication(1, true, pdv) // tag 0x61 (fully-encoded-data)
}

func encodePresContextItem(ctxID uint8, abstractOID, transferOID []byte) []byte {
	return EncodeSeq(
		EncodeUniversal(TagInteger, false, EncodeUint(uint64(ctxID))),
		EncodeUniversal(TagOID, false, abstractOID),
		EncodeSeq(EncodeUniversal(TagOID, false, transferOID)),
	)
}

func encodePresAcceptResult() []byte {
	return EncodeSeq(
		EncodeContext(0, false, []byte{0x00}), // acceptance
		EncodeContext(1, false, oidBERBytes),
	)
}

func EncodePresCP(callingPSEL, calledPSEL []byte, acseCtxID, mmsCtxID uint8, acsePayload []byte) []byte {
	modeSel := EncodeContext(0, true, EncodeContext(0, false, []byte{0x01}))
	ctxList := EncodeContext(4, true, EncodeConcat(
		encodePresContextItem(acseCtxID, oidACSEBytes, oidBERBytes),
		encodePresContextItem(mmsCtxID, oidMMSAbsBytes, oidBERBytes),
	))
	var normalParts [][]byte
	if len(callingPSEL) > 0 {
		normalParts = append(normalParts, EncodeContext(1, false, callingPSEL))
	}
	if len(calledPSEL) > 0 {
		normalParts = append(normalParts, EncodeContext(2, false, calledPSEL))
	}
	normalParts = append(normalParts, ctxList)
	normalParts = append(normalParts, encodePresUserData(acseCtxID, acsePayload))
	return EncodeSet(modeSel, EncodeContext(2, true, EncodeConcat(normalParts...)))
}

func EncodePresCPA(respondingPSEL []byte, acseCtxID uint8, acsePayload []byte) []byte {
	modeSel := EncodeContext(0, true, EncodeContext(0, false, []byte{0x01}))
	resList := EncodeContext(5, true, EncodeConcat(
		encodePresAcceptResult(),
		encodePresAcceptResult(),
	))
	var normalParts [][]byte
	if len(respondingPSEL) > 0 {
		normalParts = append(normalParts, EncodeContext(3, false, respondingPSEL))
	}
	normalParts = append(normalParts, resList)
	normalParts = append(normalParts, encodePresUserData(acseCtxID, acsePayload))
	return EncodeSet(modeSel, EncodeContext(2, true, EncodeConcat(normalParts...)))
}

func EncodePresData(contextID uint8, payload []byte) []byte {
	return encodePresUserData(contextID, payload)
}

type PresConnectInfo struct {
	CallingPSEL []byte
	CalledPSEL  []byte
	ACSECtxID   uint8
	MMSCtxID    uint8
	UserData    []byte
}

func ParsePresConnect(data []byte) (PresConnectInfo, error) {
	info := PresConnectInfo{ACSECtxID: 1, MMSCtxID: 3}
	root, _, err := DecodeTLV(data)
	if err != nil {
		return info, err
	}
	if !root.Match(ClassUniversal, TagSet) {
		return info, fmt.Errorf(core.Tr("Presentation CP/CPA 标签错误: 0x%X", "Invalid Presentation CP/CPA tag: 0x%X"), root.TagBytes)
	}
	items, err := DecodeAllTLVs(root.Value)
	if err != nil {
		return info, err
	}
	for _, it := range items {
		if !it.Match(ClassContext, 2) {
			continue
		}
		params, err := DecodeAllTLVs(it.Value)
		if err != nil {
			return info, err
		}
		for _, p := range params {
			switch {
			case p.Match(ClassContext, 1):
				info.CallingPSEL = append([]byte(nil), p.Value...)
			case p.Match(ClassContext, 2), p.Match(ClassContext, 3):
				info.CalledPSEL = append([]byte(nil), p.Value...)
			case p.Match(ClassContext, 4):
				entries, err := DecodeAllTLVs(p.Value)
				if err != nil {
					return info, err
				}
				for _, entry := range entries {
					if !entry.Match(ClassUniversal, TagSequence) {
						continue
					}
					fields, err := DecodeAllTLVs(entry.Value)
					if err != nil {
						return info, err
					}
					var cid uint8
					var isACSE, isMMS bool
					for _, f := range fields {
						if f.Match(ClassUniversal, TagInteger) {
							cid = uint8(DecodeUint(f.Value))
						} else if f.Match(ClassUniversal, TagOID) {
							if bytes.Equal(f.Value, oidACSEBytes) {
								isACSE = true
							} else if bytes.Equal(f.Value, oidMMSAbsBytes) {
								isMMS = true
							}
						}
					}
					if isACSE && cid != 0 {
						info.ACSECtxID = cid
					}
					if isMMS && cid != 0 {
						info.MMSCtxID = cid
					}
				}
			case p.Match(ClassApplication, 1): // 0x61
				_, ud, err := parsePresUserDataTLV(p)
				if err != nil {
					return info, err
				}
				info.UserData = ud
			}
		}
	}
	if len(info.UserData) == 0 {
		return info, errors.New(core.Tr("Presentation CP/CPA 缺少 User-Data", "Presentation CP/CPA missing User-Data"))
	}
	return info, nil
}

func ParsePresData(data []byte) (contextID uint8, payload []byte, err error) {
	tlv, _, err := DecodeTLV(data)
	if err != nil {
		return 0, nil, err
	}
	return parsePresUserDataTLV(tlv)
}

func parsePresUserDataTLV(tlv TLV) (uint8, []byte, error) {
	if !tlv.Match(ClassApplication, 1) {
		return 0, nil, errors.New(core.Tr("Presentation User-Data 标签错误 (期望 0x61)", "Invalid Presentation User-Data tag (expected 0x61)"))
	}
	seq, _, err := DecodeTLV(tlv.Value)
	if err != nil || !seq.Match(ClassUniversal, TagSequence) {
		return 0, nil, errors.New(core.Tr("Presentation PDV-list 格式错误", "Invalid Presentation PDV-list format"))
	}
	fields, err := DecodeAllTLVs(seq.Value)
	if err != nil {
		return 0, nil, err
	}
	var cid uint8
	var payload []byte
	for _, f := range fields {
		if f.Match(ClassUniversal, TagInteger) {
			cid = uint8(DecodeUint(f.Value))
		} else if f.Match(ClassContext, 0) {
			payload = f.Value
		}
	}
	if payload == nil {
		return 0, nil, errors.New(core.Tr("Presentation 缺少 single-ASN1-type 负载", "Presentation missing single-ASN1-type payload"))
	}
	return cid, payload, nil
}

// --- ACSE (ISO 8650 / X.227) ---

func encodeACSEUserInfo(indirectRef uint8, mmsPayload []byte) []byte {
	ext := EncodeUniversal(TagExternal, true, EncodeConcat(
		EncodeUniversal(TagInteger, false, EncodeUint(uint64(indirectRef))),
		EncodeContext(0, true, mmsPayload),
	))
	return EncodeContext(30, true, ext) // 0xBE
}

func EncodeAARQ(p OSIParams, mmsCtxID uint8, mmsInitiate []byte) []byte {
	var parts [][]byte
	// [1] application-context-name = 1.0.9506.2.3
	parts = append(parts, EncodeContext(1, true, EncodeUniversal(TagOID, false, oidMMSAppCtx)))
	// Called AP-title / AE-qualifier
	if p.CalledAPTitle != "" {
		if oidBytes, err := EncodeOID(p.CalledAPTitle); err == nil {
			parts = append(parts, EncodeContext(2, true, EncodeUniversal(TagOID, false, oidBytes)))
			parts = append(parts, EncodeContext(3, true, EncodeUniversal(TagInteger, false, EncodeInt(int64(p.CalledAEQual)))))
		}
	}
	// Calling AP-title / AE-qualifier
	if p.CallingAPTitle != "" {
		if oidBytes, err := EncodeOID(p.CallingAPTitle); err == nil {
			parts = append(parts, EncodeContext(6, true, EncodeUniversal(TagOID, false, oidBytes)))
			parts = append(parts, EncodeContext(7, true, EncodeUniversal(TagInteger, false, EncodeInt(int64(p.CallingAEQual)))))
		}
	}
	// Optional Password Authentication
	if p.AuthEnabled {
		parts = append(parts, EncodeContext(10, false, []byte{0x04, 0x80})) // sender-acse-requirements: authentication(0)
		parts = append(parts, EncodeContext(11, false, oidAuthPassBytes))   // mechanism-name: password
		parts = append(parts, EncodeContext(12, true, EncodeContext(0, false, []byte(p.AuthPassword))))
	}
	parts = append(parts, encodeACSEUserInfo(mmsCtxID, mmsInitiate))
	return EncodeApplication(0, true, EncodeConcat(parts...)) // 0x60
}

func EncodeAARE(result uint8, diag uint8, mmsCtxID uint8, mmsInitRsp []byte) []byte {
	parts := [][]byte{
		EncodeContext(1, true, EncodeUniversal(TagOID, false, oidMMSAppCtx)),
		EncodeContext(2, true, EncodeUniversal(TagInteger, false, []byte{result})),
		EncodeContext(3, true, EncodeContext(1, true, EncodeUniversal(TagInteger, false, []byte{diag}))),
		encodeACSEUserInfo(mmsCtxID, mmsInitRsp),
	}
	return EncodeApplication(1, true, EncodeConcat(parts...)) // 0x61
}

func EncodeRLRQ() []byte {
	return EncodeApplication(2, true, EncodeContext(0, false, []byte{0x00})) // reason: normal(0)
}

func EncodeRLRE() []byte {
	return EncodeApplication(3, true, nil)
}

func EncodeABRT(isProvider bool) []byte {
	src := byte(0)
	if isProvider {
		src = 1
	}
	return EncodeApplication(4, true, EncodeContext(0, false, []byte{src}))
}

type ACSEMessage struct {
	Tag          byte // 0x60..0x64
	Result       uint8
	HasAuth      bool
	AuthMechOID  []byte
	Password     string
	IndirectRef  uint8
	MMSUserData  []byte
}

func ParseACSE(data []byte) (ACSEMessage, error) {
	tlv, _, err := DecodeTLV(data)
	if err != nil {
		return ACSEMessage{}, err
	}
	if tlv.Class != ClassApplication {
		return ACSEMessage{}, fmt.Errorf(core.Tr("ACSE 标签类别错误: 0x%X", "Invalid ACSE tag class: 0x%X"), tlv.TagBytes)
	}
	msg := ACSEMessage{Tag: tlv.TagBytes[0]}
	fields, err := DecodeAllTLVs(tlv.Value)
	if err != nil {
		return msg, err
	}
	for _, f := range fields {
		switch {
		case msg.Tag == ACSEAARE && f.Match(ClassContext, 2):
			inner, _, err := DecodeTLV(f.Value)
			if err == nil {
				msg.Result = uint8(DecodeUint(inner.Value))
			}
		case msg.Tag == ACSEAARQ && f.Match(ClassContext, 11):
			msg.HasAuth = true
			msg.AuthMechOID = append([]byte(nil), f.Value...)
		case msg.Tag == ACSEAARQ && f.Match(ClassContext, 12):
			inner, _, err := DecodeTLV(f.Value)
			if err == nil && inner.Match(ClassContext, 0) {
				msg.Password = string(inner.Value)
			}
		case f.Match(ClassContext, 30): // 0xBE user-information
			ext, _, err := DecodeTLV(f.Value)
			if err != nil || !ext.Match(ClassUniversal, TagExternal) {
				return msg, errors.New(core.Tr("ACSE user-information EXTERNAL 格式错误", "Invalid ACSE user-information EXTERNAL format"))
			}
			extFields, err := DecodeAllTLVs(ext.Value)
			if err != nil {
				return msg, err
			}
			for _, ef := range extFields {
				if ef.Match(ClassUniversal, TagInteger) {
					msg.IndirectRef = uint8(DecodeUint(ef.Value))
				} else if ef.Match(ClassContext, 0) {
					msg.MMSUserData = ef.Value
				}
			}
		}
	}
	return msg, nil
}
