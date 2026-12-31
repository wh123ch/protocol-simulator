package rdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

// TPKT / X.224 TPDU constants (RFC 1006 & ITU-T X.224).
const (
	TPKTVersion byte = 0x03

	X224TypeCR byte = 0xE0 // Connection Request
	X224TypeCC byte = 0xD0 // Connection Confirm
	X224TypeDR byte = 0x80 // Disconnect Request
	X224TypeDT byte = 0xF0 // Data TPDU
	X224EOT    byte = 0x80
)

// RDP Security Negotiation types (MS-RDPBCGR 2.2.1.1 / 2.2.1.2).
const (
	NegTypeReq             byte = 0x01
	NegTypeRsp             byte = 0x02
	NegTypeFailure         byte = 0x03
	NegTypeCorrelationInfo byte = 0x06

	CorrelationInfoLen = 36
)

// Protocol masks (MS-RDPBCGR 2.2.1.1.1 / 2.2.1.2.1).
const (
	ProtocolRDP      uint32 = 0x00000000
	ProtocolSSL      uint32 = 0x00000001
	ProtocolHybrid   uint32 = 0x00000002
	ProtocolRDSTLS   uint32 = 0x00000004
	ProtocolHybridEx uint32 = 0x00000008
	ProtocolRDSAAD   uint32 = 0x00000010
)

// RDP_NEG_REQ flags (MS-RDPBCGR 2.2.1.1.1).
const (
	NegReqRestrictedAdmin    byte = 0x01
	NegReqRedirectedAuth     byte = 0x02
	NegReqCorrelationPresent byte = 0x08
)

// RDP_NEG_RSP flags (MS-RDPBCGR 2.2.1.2.1).
const (
	NegRspExtendedClientData byte = 0x01
	NegRspDynvcGfx           byte = 0x02
	NegRspReserved           byte = 0x04
	NegRspRestrictedAdmin    byte = 0x08
	NegRspRedirectedAuth     byte = 0x10
)

// RDP_NEG_FAILURE codes (MS-RDPBCGR 2.2.1.2.2).
const (
	NegFailSSLRequired            uint32 = 0x00000001
	NegFailSSLNotAllowed          uint32 = 0x00000002
	NegFailSSLCertNotOnServer     uint32 = 0x00000003
	NegFailInconsistentFlags      uint32 = 0x00000004
	NegFailHybridRequired         uint32 = 0x00000005
	NegFailSSLWithUserAuthReq     uint32 = 0x00000006
)

// FrameKind identifies whether a wire frame uses TPKT (Slow-Path) or Fast-Path framing.
type FrameKind int

const (
	FrameTPKT FrameKind = iota + 1
	FrameFastPath
)

const (
	MaxTPKTLength     = 65535
	MaxFastPathLength = 16383
)

// ReadFrame reads a single multiplexed TPKT (firstByte == 0x03) or Fast-Path
// ((firstByte & 0x03) == 0x00) frame from r.
func ReadFrame(r io.Reader) (FrameKind, []byte, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, nil, err
	}
	b0 := first[0]
	if b0 == TPKTVersion {
		var hdr [3]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		totalLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		if totalLen < 4 || totalLen > MaxTPKTLength {
			return 0, nil, fmt.Errorf(core.Tr("无效的 TPKT 帧长度: %d", "Invalid TPKT frame length: %d"), totalLen)
		}
		frame := make([]byte, totalLen)
		frame[0] = b0
		copy(frame[1:4], hdr[:])
		if totalLen > 4 {
			if _, err := io.ReadFull(r, frame[4:]); err != nil {
				return 0, nil, err
			}
		}
		return FrameTPKT, frame, nil
	}
	if b0&0x03 == 0x00 {
		var len1 [1]byte
		if _, err := io.ReadFull(r, len1[:]); err != nil {
			return 0, nil, err
		}
		if len1[0]&0x80 != 0 {
			var len2 [1]byte
			if _, err := io.ReadFull(r, len2[:]); err != nil {
				return 0, nil, err
			}
			totalLen := (int(len1[0]&0x7F) << 8) | int(len2[0])
			if totalLen < 3 || totalLen > MaxFastPathLength {
				return 0, nil, fmt.Errorf(core.Tr("无效的 Fast-Path 帧长度: %d", "Invalid Fast-Path frame length: %d"), totalLen)
			}
			frame := make([]byte, totalLen)
			frame[0] = b0
			frame[1] = len1[0]
			frame[2] = len2[0]
			if totalLen > 3 {
				if _, err := io.ReadFull(r, frame[3:]); err != nil {
					return 0, nil, err
				}
			}
			return FrameFastPath, frame, nil
		}
		totalLen := int(len1[0])
		if totalLen < 2 {
			return 0, nil, fmt.Errorf(core.Tr("无效的 Fast-Path 帧长度: %d", "Invalid Fast-Path frame length: %d"), totalLen)
		}
		frame := make([]byte, totalLen)
		frame[0] = b0
		frame[1] = len1[0]
		if totalLen > 2 {
			if _, err := io.ReadFull(r, frame[2:]); err != nil {
				return 0, nil, err
			}
		}
		return FrameFastPath, frame, nil
	}
	return 0, nil, fmt.Errorf(core.Tr("未知 RDP 帧首字节: 0x%02X", "Unknown RDP frame header byte: 0x%02X"), b0)
}

// WrapTPKT wraps an X.224 TPDU payload in a 4-byte TPKT header.
func WrapTPKT(x224 []byte) []byte {
	total := 4 + len(x224)
	out := make([]byte, total)
	out[0] = TPKTVersion
	out[1] = 0x00
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], x224)
	return out
}

// WrapTPKTData wraps an MCS payload in TPKT + X.224 Data TPDU (02 F0 80).
func WrapTPKTData(mcs []byte) []byte {
	total := 7 + len(mcs)
	out := make([]byte, total)
	out[0] = TPKTVersion
	out[1] = 0x00
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	out[4] = 0x02
	out[5] = X224TypeDT
	out[6] = X224EOT
	copy(out[7:], mcs)
	return out
}

// UnwrapTPKTData extracts the MCS payload from a TPKT + X.224 Data TPDU frame.
func UnwrapTPKTData(frame []byte) ([]byte, error) {
	if len(frame) < 7 {
		return nil, errors.New(core.Tr("TPKT Data 帧过短", "TPKT Data frame too short"))
	}
	if frame[0] != TPKTVersion {
		return nil, fmt.Errorf(core.Tr("TPKT 版本无效: 0x%02X", "Invalid TPKT version: 0x%02X"), frame[0])
	}
	total := int(binary.BigEndian.Uint16(frame[2:4]))
	if total < 7 || total > len(frame) {
		return nil, fmt.Errorf(core.Tr("TPKT 长度越界: %d (实收 %d)", "TPKT length out of range: %d (got %d)"), total, len(frame))
	}
	li := int(frame[4])
	if li < 2 || 5+li > total {
		return nil, fmt.Errorf(core.Tr("X.224 长度指示无效: %d", "Invalid X.224 length indicator: %d"), li)
	}
	if frame[5] != X224TypeDT {
		return nil, fmt.Errorf(core.Tr("期望 X.224 DT (0xF0)，实收 0x%02X", "Expected X.224 DT (0xF0), got 0x%02X"), frame[5])
	}
	return frame[5+li : total], nil
}

// X224CR describes a decoded Stage 1 Connection Request frame.
type X224CR struct {
	TPKTLen            uint16
	LI                 byte
	DstRef             uint16
	SrcRef             uint16
	ClassOption        byte
	Cookie             string
	HasNegReq          bool
	NegFlags           byte
	NegLen             uint16
	RequestedProtocols uint32
	HasCorrelationInfo bool
	CorrelationID      [16]byte
	CorrelationFlags   byte
	CorrelationLen     uint16
}

// X224CC describes a decoded Stage 1 Connection Confirm frame.
type X224CC struct {
	TPKTLen          uint16
	LI               byte
	DstRef           uint16
	SrcRef           uint16
	ClassOption      byte
	HasNeg           bool
	NegType          byte
	NegFlags         byte
	NegLen           uint16
	SelectedProtocol uint32
	FailureCode      uint32
}

// BuildX224CR encodes a Stage 1 TPKT + X.224 CR + optional Cookie + RDP_NEG_REQ (+ optional RDP_CORRELATION_INFO).
func BuildX224CR(cookie string, reqFlags byte, requestedProtocols uint32, correlationID *[16]byte) []byte {
	var body bytes.Buffer
	body.WriteByte(X224TypeCR)
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0000)) // dstRef
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0000)) // srcRef
	body.WriteByte(0x00)                                      // classOption

	if c := strings.TrimSpace(cookie); c != "" {
		c = strings.ReplaceAll(c, "\r", "")
		c = strings.ReplaceAll(c, "\n", "")
		if !strings.HasPrefix(strings.ToLower(c), "cookie:") {
			body.WriteString("Cookie: mstshash=")
		}
		body.WriteString(c)
		body.WriteString("\r\n")
	}

	flags := reqFlags
	if correlationID != nil {
		flags |= NegReqCorrelationPresent
	}
	body.WriteByte(NegTypeReq)
	body.WriteByte(flags)
	_ = binary.Write(&body, binary.LittleEndian, uint16(8))
	_ = binary.Write(&body, binary.LittleEndian, requestedProtocols)

	if flags&NegReqCorrelationPresent != 0 {
		body.WriteByte(NegTypeCorrelationInfo)
		body.WriteByte(0x00)
		_ = binary.Write(&body, binary.LittleEndian, uint16(CorrelationInfoLen))
		var cid [16]byte
		if correlationID != nil {
			cid = *correlationID
		}
		body.Write(cid[:])
		var reserved [16]byte
		body.Write(reserved[:])
	}

	x224 := make([]byte, 1+body.Len())
	x224[0] = byte(body.Len())
	copy(x224[1:], body.Bytes())
	return WrapTPKT(x224)
}

// ParseX224CR parses a Stage 1 TPKT + X.224 Connection Request frame.
// When CORRELATION_INFO_PRESENT (0x08) is set, it validates and skips the trailing 36-byte extension.
func ParseX224CR(frame []byte) (*X224CR, error) {
	if len(frame) < 11 {
		return nil, errors.New(core.Tr("X.224 CR 帧过短", "X.224 CR frame too short"))
	}
	if frame[0] != TPKTVersion {
		return nil, fmt.Errorf(core.Tr("TPKT 版本无效: 0x%02X", "Invalid TPKT version: 0x%02X"), frame[0])
	}
	tpktLen := binary.BigEndian.Uint16(frame[2:4])
	if int(tpktLen) > len(frame) || int(tpktLen) < 11 {
		return nil, fmt.Errorf(core.Tr("TPKT CR 长度无效: %d", "Invalid TPKT CR length: %d"), tpktLen)
	}
	li := frame[4]
	if int(li) < 6 || 5+int(li) > int(tpktLen) {
		return nil, fmt.Errorf(core.Tr("X.224 CR LI 无效: %d", "Invalid X.224 CR LI: %d"), li)
	}
	if frame[5] != X224TypeCR {
		return nil, fmt.Errorf(core.Tr("期望 X.224 CR (0xE0)，实收 0x%02X", "Expected X.224 CR (0xE0), got 0x%02X"), frame[5])
	}
	cr := &X224CR{
		TPKTLen:     tpktLen,
		LI:          li,
		DstRef:      binary.BigEndian.Uint16(frame[6:8]),
		SrcRef:      binary.BigEndian.Uint16(frame[8:10]),
		ClassOption: frame[10],
	}

	rest := frame[11 : 5+int(li)]
	// Optional Cookie / routingToken terminated by CRLF.
	if len(rest) > 0 && (rest[0] != NegTypeReq) {
		if idx := bytes.Index(rest, []byte("\r\n")); idx >= 0 {
			cr.Cookie = string(rest[:idx])
			rest = rest[idx+2:]
		} else {
			return nil, errors.New(core.Tr("X.224 CR Cookie/RoutingToken 缺少 CRLF 结束符", "X.224 CR Cookie/RoutingToken missing CRLF terminator"))
		}
	}

	if len(rest) == 0 {
		// Classic client without RDP_NEG_REQ -> PROTOCOL_RDP (0).
		return cr, nil
	}
	if len(rest) < 8 || rest[0] != NegTypeReq {
		return nil, fmt.Errorf(core.Tr("X.224 CR RDP_NEG_REQ 无效 (len=%d, type=0x%02X)", "Invalid X.224 CR RDP_NEG_REQ (len=%d, type=0x%02X)"), len(rest), rest[0])
	}
	cr.HasNegReq = true
	cr.NegFlags = rest[1]
	cr.NegLen = binary.LittleEndian.Uint16(rest[2:4])
	if cr.NegLen != 8 {
		return nil, fmt.Errorf(core.Tr("RDP_NEG_REQ length 必须为 8，实收 %d", "RDP_NEG_REQ length must be 8, got %d"), cr.NegLen)
	}
	cr.RequestedProtocols = binary.LittleEndian.Uint32(rest[4:8])
	rest = rest[8:]

	if cr.NegFlags&NegReqCorrelationPresent != 0 {
		if len(rest) < CorrelationInfoLen {
			return nil, fmt.Errorf(core.Tr("置位 CORRELATION_INFO_PRESENT 但剩余字节不足 36B (%dB)", "CORRELATION_INFO_PRESENT set but fewer than 36 bytes remain (%dB)"), len(rest))
		}
		if rest[0] != NegTypeCorrelationInfo {
			return nil, fmt.Errorf(core.Tr("RDP_CORRELATION_INFO type 无效: 0x%02X", "Invalid RDP_CORRELATION_INFO type: 0x%02X"), rest[0])
		}
		corrLen := binary.LittleEndian.Uint16(rest[2:4])
		if corrLen != CorrelationInfoLen {
			return nil, fmt.Errorf(core.Tr("RDP_CORRELATION_INFO length 必须为 36，实收 %d", "RDP_CORRELATION_INFO length must be 36, got %d"), corrLen)
		}
		cr.HasCorrelationInfo = true
		cr.CorrelationFlags = rest[1]
		cr.CorrelationLen = corrLen
		copy(cr.CorrelationID[:], rest[4:20])
	}
	return cr, nil
}

// BuildX224CC encodes a Stage 1 TPKT + X.224 CC + RDP_NEG_RSP (19 bytes total).
func BuildX224CC(dstRef, srcRef uint16, flags byte, selectedProtocol uint32) []byte {
	var body [14]byte
	body[0] = X224TypeCC
	binary.BigEndian.PutUint16(body[1:3], dstRef)
	binary.BigEndian.PutUint16(body[3:5], srcRef)
	body[5] = 0x00
	body[6] = NegTypeRsp
	body[7] = flags
	binary.LittleEndian.PutUint16(body[8:10], 8)
	binary.LittleEndian.PutUint32(body[10:14], selectedProtocol)

	x224 := make([]byte, 15)
	x224[0] = 14
	copy(x224[1:], body[:])
	return WrapTPKT(x224)
}

// BuildX224CCFailure encodes a Stage 1 TPKT + X.224 CC + RDP_NEG_FAILURE (19 bytes total).
func BuildX224CCFailure(dstRef, srcRef uint16, failureCode uint32) []byte {
	var body [14]byte
	body[0] = X224TypeCC
	binary.BigEndian.PutUint16(body[1:3], dstRef)
	binary.BigEndian.PutUint16(body[3:5], srcRef)
	body[5] = 0x00
	body[6] = NegTypeFailure
	body[7] = 0x00 // MUST be 0 per MS-RDPBCGR 2.2.1.2.2
	binary.LittleEndian.PutUint16(body[8:10], 8)
	binary.LittleEndian.PutUint32(body[10:14], failureCode)

	x224 := make([]byte, 15)
	x224[0] = 14
	copy(x224[1:], body[:])
	return WrapTPKT(x224)
}

// ParseX224CC parses a Stage 1 TPKT + X.224 Connection Confirm frame.
func ParseX224CC(frame []byte) (*X224CC, error) {
	if len(frame) < 11 {
		return nil, errors.New(core.Tr("X.224 CC 帧过短", "X.224 CC frame too short"))
	}
	if frame[0] != TPKTVersion {
		return nil, fmt.Errorf(core.Tr("TPKT 版本无效: 0x%02X", "Invalid TPKT version: 0x%02X"), frame[0])
	}
	tpktLen := binary.BigEndian.Uint16(frame[2:4])
	if int(tpktLen) > len(frame) || int(tpktLen) < 11 {
		return nil, fmt.Errorf(core.Tr("TPKT CC 长度无效: %d", "Invalid TPKT CC length: %d"), tpktLen)
	}
	li := frame[4]
	if int(li) < 6 || 5+int(li) > int(tpktLen) {
		return nil, fmt.Errorf(core.Tr("X.224 CC LI 无效: %d", "Invalid X.224 CC LI: %d"), li)
	}
	if frame[5] != X224TypeCC {
		return nil, fmt.Errorf(core.Tr("期望 X.224 CC (0xD0)，实收 0x%02X", "Expected X.224 CC (0xD0), got 0x%02X"), frame[5])
	}
	cc := &X224CC{
		TPKTLen:     tpktLen,
		LI:          li,
		DstRef:      binary.BigEndian.Uint16(frame[6:8]),
		SrcRef:      binary.BigEndian.Uint16(frame[8:10]),
		ClassOption: frame[10],
	}
	rest := frame[11 : 5+int(li)]
	if len(rest) == 0 {
		return cc, nil
	}
	if len(rest) < 8 {
		return nil, fmt.Errorf(core.Tr("X.224 CC 协商块过短: %dB", "X.224 CC negotiation block too short: %dB"), len(rest))
	}
	cc.HasNeg = true
	cc.NegType = rest[0]
	cc.NegFlags = rest[1]
	cc.NegLen = binary.LittleEndian.Uint16(rest[2:4])
	val := binary.LittleEndian.Uint32(rest[4:8])
	switch cc.NegType {
	case NegTypeRsp:
		cc.SelectedProtocol = val
	case NegTypeFailure:
		cc.FailureCode = val
	default:
		return nil, fmt.Errorf(core.Tr("未知 X.224 CC 协商类型: 0x%02X", "Unknown X.224 CC negotiation type: 0x%02X"), cc.NegType)
	}
	return cc, nil
}

// ProtocolFlagsString renders a protocol bitmask as human-readable names.
func ProtocolFlagsString(mask uint32) string {
	if mask == ProtocolRDP {
		return "PROTOCOL_RDP (0x00)"
	}
	var parts []string
	if mask&ProtocolSSL != 0 {
		parts = append(parts, "PROTOCOL_SSL")
	}
	if mask&ProtocolHybrid != 0 {
		parts = append(parts, "PROTOCOL_HYBRID")
	}
	if mask&ProtocolRDSTLS != 0 {
		parts = append(parts, "PROTOCOL_RDSTLS")
	}
	if mask&ProtocolHybridEx != 0 {
		parts = append(parts, "PROTOCOL_HYBRID_EX")
	}
	if mask&ProtocolRDSAAD != 0 {
		parts = append(parts, "PROTOCOL_RDSAAD")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%08X", mask)
	}
	return strings.Join(parts, "|")
}

// NegReqFlagsString renders RDP_NEG_REQ flags.
func NegReqFlagsString(flags byte) string {
	if flags == 0 {
		return "NONE"
	}
	var parts []string
	if flags&NegReqRestrictedAdmin != 0 {
		parts = append(parts, "RESTRICTED_ADMIN")
	}
	if flags&NegReqRedirectedAuth != 0 {
		parts = append(parts, "REDIRECTED_AUTH")
	}
	if flags&NegReqCorrelationPresent != 0 {
		parts = append(parts, "CORRELATION_INFO_PRESENT")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%02X", flags)
	}
	return strings.Join(parts, "|")
}

// NegRspFlagsString renders RDP_NEG_RSP flags.
func NegRspFlagsString(flags byte) string {
	if flags == 0 {
		return "NONE"
	}
	var parts []string
	if flags&NegRspExtendedClientData != 0 {
		parts = append(parts, "EXTENDED_CLIENT_DATA_SUPPORTED")
	}
	if flags&NegRspDynvcGfx != 0 {
		parts = append(parts, "DYNVC_GFX_PROTOCOL_SUPPORTED")
	}
	if flags&NegRspRestrictedAdmin != 0 {
		parts = append(parts, "RESTRICTED_ADMIN_SUPPORTED")
	}
	if flags&NegRspRedirectedAuth != 0 {
		parts = append(parts, "REDIRECTED_AUTH_SUPPORTED")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%02X", flags)
	}
	return strings.Join(parts, "|")
}

// NegFailureCodeString returns the constant name and bilingual explanation for RDP_NEG_FAILURE.
func NegFailureCodeString(code uint32) string {
	switch code {
	case NegFailSSLRequired:
		return core.Tr("SSL_REQUIRED_BY_SERVER (服务端要求 TLS/PROTOCOL_SSL)", "SSL_REQUIRED_BY_SERVER (server requires TLS/PROTOCOL_SSL)")
	case NegFailSSLNotAllowed:
		return core.Tr("SSL_NOT_ALLOWED_BY_SERVER (服务端不允许 TLS)", "SSL_NOT_ALLOWED_BY_SERVER (server disallows TLS)")
	case NegFailSSLCertNotOnServer:
		return core.Tr("SSL_CERT_NOT_ON_SERVER (服务端无 TLS 证书)", "SSL_CERT_NOT_ON_SERVER (no TLS certificate on server)")
	case NegFailInconsistentFlags:
		return core.Tr("INCONSISTENT_FLAGS (协商标志不一致)", "INCONSISTENT_FLAGS (inconsistent negotiation flags)")
	case NegFailHybridRequired:
		return core.Tr("HYBRID_REQUIRED_BY_SERVER (服务端要求 NLA/CredSSP，本模拟器仅支持 TLS)", "HYBRID_REQUIRED_BY_SERVER (server requires NLA/CredSSP; TLS only)")
	case NegFailSSLWithUserAuthReq:
		return core.Tr("SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER (客户端强求 NLA/CredSSP 而未允许 PROTOCOL_SSL)", "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER (client requires NLA/CredSSP without PROTOCOL_SSL)")
	default:
		return fmt.Sprintf("UNKNOWN (0x%08X)", code)
	}
}
