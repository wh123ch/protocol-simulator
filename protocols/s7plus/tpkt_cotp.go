package s7plus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"protosim/core"
)

// RFC 1006 TPKT & ISO 8073 COTP constants (independent implementation for S7commPlus;
// does not modify protocols/s7/ or protocols/mms/).
const (
	TPKTVersion = 0x03
	TPKTHeader  = 4
	MaxTPKTLen  = 65535

	COTPCR byte = 0xE0 // Connection Request
	COTPCC byte = 0xD0 // Connection Confirm
	COTPDR byte = 0x80 // Disconnect Request
	COTPDC byte = 0xC0 // Disconnect Confirm
	COTPDT byte = 0xF0 // Data Transfer

	COTPParamTPDUSize byte = 0xC0
	COTPParamSrcTSAP  byte = 0xC1
	COTPParamDstTSAP  byte = 0xC2

	COTPDiscNormal      byte = 0x00
	COTPDiscRejected    byte = 0x01
	COTPDiscInvalidTSAP byte = 0x03
)

// Default S7commPlus TSAP strings verified from packet captures.
const (
	DefaultDstTSAPHMI = "SIMATIC-ROOT-HMI"
	DefaultDstTSAPES  = "SIMATIC-ROOT-ES"
)

// DefaultSrcTSAPBytes matches s7-1200-hmi.pcap / S7-1511_db2_var1_HMI.pcap (06 20).
var DefaultSrcTSAPBytes = []byte{0x06, 0x20}

// COTPPacket represents a decoded ISO 8073 COTP TPDU.
type COTPPacket struct {
	Type     byte
	SrcRef   uint16
	DstRef   uint16
	ClassOpt byte
	Reason   byte
	TPDUSize byte // exponent: 0x09=512, 0x0A=1024, 0x0B=2048
	SrcTSAP  []byte
	DstTSAP  []byte
	EOT      bool
	TPDUNr   byte
	Data     []byte
}

// BuildTPKT wraps a COTP TPDU in a 4-byte RFC 1006 TPKT header.
func BuildTPKT(cotp []byte) []byte {
	total := TPKTHeader + len(cotp)
	out := make([]byte, total)
	out[0] = TPKTVersion
	out[1] = 0x00
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], cotp)
	return out
}

// ReadTPKT reads exactly one TPKT frame from r and returns (fullFrame, cotpPayload, err).
func ReadTPKT(r io.Reader) ([]byte, []byte, error) {
	hdr := make([]byte, TPKTHeader)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, nil, err
	}
	if hdr[0] != TPKTVersion {
		return hdr, nil, fmt.Errorf(core.Tr("非法 TPKT 版本: 0x%02X (期望 0x03)", "Invalid TPKT version: 0x%02X (expected 0x03)"), hdr[0])
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if totalLen < TPKTHeader+2 || totalLen > MaxTPKTLen {
		return hdr, nil, fmt.Errorf(core.Tr("非法 TPKT 长度: %d", "Invalid TPKT length: %d"), totalLen)
	}
	full := make([]byte, totalLen)
	copy(full[:4], hdr)
	if _, err := io.ReadFull(r, full[4:]); err != nil {
		return full[:4], nil, err
	}
	return full, full[4:], nil
}

// ParseCOTP decodes a COTP TPDU payload (without TPKT header).
func ParseCOTP(payload []byte) (COTPPacket, error) {
	if len(payload) < 2 {
		return COTPPacket{}, errors.New(core.Tr("COTP 报文过短", "COTP packet too short"))
	}
	li := int(payload[0])
	if li+1 > len(payload) {
		return COTPPacket{}, fmt.Errorf(core.Tr("COTP 长度指示越界: LI=%d, 实际=%d", "COTP length indicator out of bounds: LI=%d, actual=%d"), li, len(payload))
	}
	p := COTPPacket{Type: payload[1]}
	switch p.Type {
	case COTPCR, COTPCC:
		if li < 6 {
			return COTPPacket{}, fmt.Errorf(core.Tr("COTP CR/CC 头部过短: LI=%d", "COTP CR/CC header too short: LI=%d"), li)
		}
		p.DstRef = binary.BigEndian.Uint16(payload[2:4])
		p.SrcRef = binary.BigEndian.Uint16(payload[4:6])
		p.ClassOpt = payload[6]
		pos := 7
		end := li + 1
		for pos+2 <= end {
			code := payload[pos]
			plen := int(payload[pos+1])
			pos += 2
			if pos+plen > end {
				return COTPPacket{}, fmt.Errorf(core.Tr("COTP 参数 0x%02X 长度越界", "COTP parameter 0x%02X length out of bounds"), code)
			}
			val := payload[pos : pos+plen]
			switch code {
			case COTPParamTPDUSize:
				if plen >= 1 {
					p.TPDUSize = val[0]
				}
			case COTPParamSrcTSAP:
				p.SrcTSAP = append([]byte(nil), val...)
			case COTPParamDstTSAP:
				p.DstTSAP = append([]byte(nil), val...)
			}
			pos += plen
		}
	case COTPDR, COTPDC:
		if li < 5 {
			return COTPPacket{}, fmt.Errorf(core.Tr("COTP DR/DC 头部过短: LI=%d", "COTP DR/DC header too short: LI=%d"), li)
		}
		p.DstRef = binary.BigEndian.Uint16(payload[2:4])
		p.SrcRef = binary.BigEndian.Uint16(payload[4:6])
		if p.Type == COTPDR && li >= 6 {
			p.Reason = payload[6]
		}
	case COTPDT:
		if li < 2 {
			return COTPPacket{}, fmt.Errorf(core.Tr("COTP DT 头部过短: LI=%d", "COTP DT header too short: LI=%d"), li)
		}
		nr := payload[2]
		p.EOT = (nr & 0x80) != 0
		p.TPDUNr = nr & 0x7F
		p.Data = append([]byte(nil), payload[li+1:]...)
	default:
		// Keep type so caller can log unsupported COTP frame with fields.
	}
	return p, nil
}

// EncodeCOTPCR builds a COTP Connection Request TPDU.
func EncodeCOTPCR(srcRef uint16, srcTSAP, dstTSAP []byte, tpduSizeExp byte) []byte {
	if tpduSizeExp == 0 {
		tpduSizeExp = 0x0A
	}
	var buf bytes.Buffer
	buf.WriteByte(0) // LI placeholder
	buf.WriteByte(COTPCR)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0)) // DstRef = 0
	_ = binary.Write(&buf, binary.BigEndian, srcRef)
	buf.WriteByte(0x00) // Class 0
	if len(srcTSAP) > 0 {
		buf.WriteByte(COTPParamSrcTSAP)
		buf.WriteByte(byte(len(srcTSAP)))
		buf.Write(srcTSAP)
	}
	if len(dstTSAP) > 0 {
		buf.WriteByte(COTPParamDstTSAP)
		buf.WriteByte(byte(len(dstTSAP)))
		buf.Write(dstTSAP)
	}
	buf.WriteByte(COTPParamTPDUSize)
	buf.WriteByte(1)
	buf.WriteByte(tpduSizeExp)
	out := buf.Bytes()
	out[0] = byte(len(out) - 1)
	return out
}

// EncodeCOTPCC builds a COTP Connection Confirm TPDU echoing TSAPs (matches real S7-1200/1511 captures).
func EncodeCOTPCC(dstRef, srcRef uint16, srcTSAP, dstTSAP []byte, tpduSizeExp byte) []byte {
	if tpduSizeExp == 0 {
		tpduSizeExp = 0x0A
	}
	var buf bytes.Buffer
	buf.WriteByte(0) // LI placeholder
	buf.WriteByte(COTPCC)
	_ = binary.Write(&buf, binary.BigEndian, dstRef)
	_ = binary.Write(&buf, binary.BigEndian, srcRef)
	buf.WriteByte(0x00) // Class 0
	buf.WriteByte(COTPParamTPDUSize)
	buf.WriteByte(1)
	buf.WriteByte(tpduSizeExp)
	if len(srcTSAP) > 0 {
		buf.WriteByte(COTPParamSrcTSAP)
		buf.WriteByte(byte(len(srcTSAP)))
		buf.Write(srcTSAP)
	}
	if len(dstTSAP) > 0 {
		buf.WriteByte(COTPParamDstTSAP)
		buf.WriteByte(byte(len(dstTSAP)))
		buf.Write(dstTSAP)
	}
	out := buf.Bytes()
	out[0] = byte(len(out) - 1)
	return out
}

// EncodeCOTPDR builds a COTP Disconnect Request TPDU.
func EncodeCOTPDR(dstRef, srcRef uint16, reason byte) []byte {
	out := make([]byte, 7)
	out[0] = 6
	out[1] = COTPDR
	binary.BigEndian.PutUint16(out[2:4], dstRef)
	binary.BigEndian.PutUint16(out[4:6], srcRef)
	out[6] = reason
	return out
}

// EncodeCOTPDC builds a COTP Disconnect Confirm TPDU.
func EncodeCOTPDC(dstRef, srcRef uint16) []byte {
	out := make([]byte, 6)
	out[0] = 5
	out[1] = COTPDC
	binary.BigEndian.PutUint16(out[2:4], dstRef)
	binary.BigEndian.PutUint16(out[4:6], srcRef)
	return out
}

// EncodeCOTPDT builds a single COTP Data Transfer TPDU.
func EncodeCOTPDT(data []byte, eot bool) []byte {
	out := make([]byte, 3+len(data))
	out[0] = 0x02
	out[1] = COTPDT
	if eot {
		out[2] = 0x80
	} else {
		out[2] = 0x00
	}
	copy(out[3:], data)
	return out
}

// BuildTPKTDT wraps an S7commPlus payload into a single TPKT+COTP DT frame.
func BuildTPKTDT(s7p []byte) []byte {
	return BuildTPKT(EncodeCOTPDT(s7p, true))
}

// BuildTPKTDTFragments splits large payloads across multiple TPKT+COTP DT frames respecting maxTPDU.
func BuildTPKTDTFragments(s7p []byte, tpduSizeExp byte) [][]byte {
	maxPayload := tpduSizeFromExp(tpduSizeExp) - 3
	if maxPayload < 256 {
		maxPayload = 1021
	}
	if len(s7p) <= maxPayload {
		return [][]byte{BuildTPKTDT(s7p)}
	}
	var out [][]byte
	for off := 0; off < len(s7p); off += maxPayload {
		end := off + maxPayload
		eot := end >= len(s7p)
		if end > len(s7p) {
			end = len(s7p)
		}
		out = append(out, BuildTPKT(EncodeCOTPDT(s7p[off:end], eot)))
	}
	return out
}

func tpduSizeFromExp(exp byte) int {
	if exp < 7 || exp > 13 {
		return 1024
	}
	return 1 << exp
}

// FormatTSAP formats TSAP bytes as printable ASCII when valid, otherwise uppercase hex.
func FormatTSAP(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	printable := true
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			printable = false
			break
		}
	}
	if printable && len(b) >= 4 {
		return string(b)
	}
	return core.FormatHexBytes(b)
}

// ParseTSAPInput parses either an ASCII TSAP string (like "SIMATIC-ROOT-HMI")
// or a hex string prefixed with "0x" / containing hex pairs separated by spaces.
func ParseTSAPInput(s string, fallback []byte) []byte {
	if len(s) == 0 {
		return append([]byte(nil), fallback...)
	}
	// If prefixed with 0x or contains space-separated hex bytes of length 2, parse as hex.
	if len(s) >= 2 && (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		if raw, err := core.ParseHexString(s); err == nil && len(raw) > 0 {
			return raw
		}
	}
	looksHex := true
	hexParts := 0
	for i := 0; i < len(s); {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		j := i
		for j < len(s) && s[j] != ' ' {
			j++
		}
		tok := s[i:j]
		if len(tok) > 0 {
			hexParts++
			if len(tok) != 2 {
				looksHex = false
				break
			}
			for _, ch := range tok {
				if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
					looksHex = false
					break
				}
			}
		}
		i = j
	}
	if looksHex && hexParts >= 1 {
		if raw, err := core.ParseHexString(s); err == nil && len(raw) > 0 {
			return raw
		}
	}
	return []byte(s)
}

// COTPTypeName returns a readable name for a COTP TPDU type byte.
func COTPTypeName(t byte) string {
	switch t {
	case COTPCR:
		return "CR (Connect Request)"
	case COTPCC:
		return "CC (Connect Confirm)"
	case COTPDR:
		return "DR (Disconnect Request)"
	case COTPDC:
		return "DC (Disconnect Confirm)"
	case COTPDT:
		return "DT (Data Transfer)"
	default:
		return fmt.Sprintf("COTP(0x%02X)", t)
	}
}

// WriteAll writes all bytes to conn (helper for multi-fragment sends).
func WriteAll(conn net.Conn, frames [][]byte) error {
	for _, f := range frames {
		if _, err := conn.Write(f); err != nil {
			return err
		}
	}
	return nil
}
