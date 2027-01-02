package osdp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// CRC16OSDP computes SIA OSDP v2.2 CRC-16-CCITT (polynomial 0x1021, init 0x1D0F,
// non-reflected, xorout 0x0000), matching libosdp's crc16_itu_t(0x1D0F, buf, len).
// Standard check vector: CRC16OSDP([]byte("123456789")) == 0xE5CC.
func CRC16OSDP(data []byte) uint16 {
	var crc uint16 = 0x1D0F
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if (crc & 0x8000) != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Checksum8 computes the legacy OSDP 8-bit two's-complement checksum:
// (~(sum & 0xFF) + 1) & 0xFF, matching osdp_phy.c osdp_compute_checksum().
func Checksum8(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return ^sum + 1
}

// Packet represents a decoded OSDP wire packet (post-framing, pre-SC decrypt).
type Packet struct {
	HasMark  bool
	IsReply  bool
	Address  uint8 // 7-bit address (0..126 or 0x7F broadcast)
	SQN      uint8 // 0..3
	UseCRC   bool
	HasSCB   bool
	SCBLen   uint8
	SCBType  byte
	SCBData  []byte
	MsgID    byte // command or reply ID
	Payload  []byte
	MAC      []byte // 4 bytes if SCS_15..SCS_18
	CheckOK  bool
	CheckGot uint16
	CheckExp uint16
	Raw      []byte // original wire bytes including optional 0xFF mark
	BodyRaw  []byte // SOM..end before MAC+CHK (or SOM..end before CHK)
}

// EncodePacket encodes a plain or SC-handshake packet.
// For active Secure Channel packets (SCS_15..18), use SecureChannel.WrapPacket instead.
func EncodePacket(hasMark, isReply bool, addr, sqn byte, useCRC bool, scbType byte, scbData []byte, msgID byte, payload []byte) ([]byte, error) {
	scbLen := 0
	hasSCB := scbType != 0
	if hasSCB {
		scbLen = 2 + len(scbData)
		if scbLen > 255 {
			return nil, fmt.Errorf("SCB length %d exceeds 255", scbLen)
		}
	}
	chkLen := 1
	if useCRC {
		chkLen = 2
	}
	totalLen := 5 + scbLen + 1 + len(payload) + chkLen
	if totalLen > MaxPacketLen {
		return nil, fmt.Errorf("OSDP packet length %d exceeds %d", totalLen, MaxPacketLen)
	}
	prefix := 0
	if hasMark {
		prefix = 1
	}
	out := make([]byte, prefix+totalLen)
	pos := 0
	if hasMark {
		out[pos] = PacketMark
		pos++
	}
	somPos := pos
	out[pos] = PacketSOM
	pos++
	a := addr & AddrMask
	if isReply {
		a |= AddrReplyFlag
	}
	out[pos] = a
	pos++
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(totalLen))
	pos += 2
	ctrl := sqn & CtrlSQNMask
	if useCRC {
		ctrl |= CtrlCRCFlag
	}
	if hasSCB {
		ctrl |= CtrlSCBFlag
	}
	out[pos] = ctrl
	pos++
	if hasSCB {
		out[pos] = byte(scbLen)
		out[pos+1] = scbType
		copy(out[pos+2:], scbData)
		pos += scbLen
	}
	out[pos] = msgID
	pos++
	copy(out[pos:], payload)
	pos += len(payload)
	if useCRC {
		crc := CRC16OSDP(out[somPos:pos])
		binary.LittleEndian.PutUint16(out[pos:pos+2], crc)
	} else {
		out[pos] = Checksum8(out[somPos:pos])
	}
	return out, nil
}

// ExtractFrame extracts the next OSDP packet from a streaming byte buffer.
// Handles optional 0xFF mark byte, noise resync, fragmented reads, and coalesced frames.
// Returns (frame, drop). When drop > 0 and len(frame) == 0, caller drops noise bytes and continues.
func ExtractFrame(buf []byte) (frame []byte, drop int) {
	if len(buf) == 0 {
		return nil, 0
	}
	// Scan for SOM (0x53), preserving immediately preceding 0xFF mark byte if present.
	somIdx := -1
	for i := 0; i < len(buf); i++ {
		if buf[i] == PacketSOM {
			somIdx = i
			break
		}
	}
	if somIdx < 0 {
		// Retain a single trailing 0xFF mark byte in case next chunk starts with 0x53.
		if buf[len(buf)-1] == PacketMark {
			return nil, len(buf) - 1
		}
		return nil, len(buf)
	}
	startIdx := somIdx
	if somIdx > 0 && buf[somIdx-1] == PacketMark {
		startIdx = somIdx - 1
	}
	if startIdx > 0 {
		return nil, startIdx
	}
	// Now buf[somOff] == 0x53 where somOff is 0 or 1.
	somOff := somIdx - startIdx
	if len(buf)-somOff < 5 {
		return nil, 0
	}
	pktLen := int(binary.LittleEndian.Uint16(buf[somOff+2 : somOff+4]))
	ctrl := buf[somOff+4]
	chkLen := 1
	if (ctrl & CtrlCRCFlag) != 0 {
		chkLen = 2
	}
	minLen := 5 + 1 + chkLen
	if pktLen < minLen || pktLen > MaxPacketLen {
		// False SOM (e.g. inside noise): skip past this SOM and resync.
		return nil, somOff + 1
	}
	fullLen := somOff + pktLen
	if len(buf) < fullLen {
		return nil, 0
	}
	out := make([]byte, fullLen)
	copy(out, buf[:fullLen])
	return out, fullLen
}

// DecodePacket parses a framed OSDP wire packet and verifies CRC-16 or 8-bit checksum.
// Note: even when CheckOK is false, structured header fields are populated so callers
// can log detailed diagnostics and respond with NAK(0x01) if appropriate.
func DecodePacket(raw []byte) (Packet, error) {
	p := Packet{Raw: append([]byte(nil), raw...)}
	if len(raw) == 0 {
		return p, errors.New("empty OSDP packet")
	}
	pos := 0
	if raw[0] == PacketMark {
		p.HasMark = true
		pos = 1
	}
	body := raw[pos:]
	if len(body) < 6 {
		return p, fmt.Errorf("OSDP packet too short (%d B)", len(raw))
	}
	if body[0] != PacketSOM {
		return p, fmt.Errorf("invalid SOM 0x%02X (expected 0x53)", body[0])
	}
	pktLen := int(binary.LittleEndian.Uint16(body[2:4]))
	if pktLen != len(body) {
		return p, fmt.Errorf("length mismatch: header=%d actual=%d", pktLen, len(body))
	}
	p.IsReply = (body[1] & AddrReplyFlag) != 0
	p.Address = body[1] & AddrMask
	ctrl := body[4]
	p.SQN = ctrl & CtrlSQNMask
	p.UseCRC = (ctrl & CtrlCRCFlag) != 0
	p.HasSCB = (ctrl & CtrlSCBFlag) != 0

	chkLen := 1
	if p.UseCRC {
		chkLen = 2
	}
	if len(body) < 5+1+chkLen {
		return p, fmt.Errorf("OSDP packet shorter than header+id+check (%d B)", len(body))
	}
	endNoChk := len(body) - chkLen
	p.BodyRaw = append([]byte(nil), body[:endNoChk]...)
	if p.UseCRC {
		p.CheckGot = binary.LittleEndian.Uint16(body[endNoChk:])
		p.CheckExp = CRC16OSDP(body[:endNoChk])
		p.CheckOK = p.CheckGot == p.CheckExp
	} else {
		p.CheckGot = uint16(body[endNoChk])
		p.CheckExp = uint16(Checksum8(body[:endNoChk]))
		p.CheckOK = p.CheckGot == p.CheckExp
	}

	idx := 5
	if p.HasSCB {
		if idx+2 > endNoChk {
			return p, errors.New("truncated SCB header")
		}
		scbLen := int(body[idx])
		if scbLen < 2 || idx+scbLen >= endNoChk {
			return p, fmt.Errorf("invalid SCB length %d", scbLen)
		}
		p.SCBLen = byte(scbLen)
		p.SCBType = body[idx+1]
		if scbLen > 2 {
			p.SCBData = append([]byte(nil), body[idx+2:idx+scbLen]...)
		}
		idx += scbLen
	}
	if idx >= endNoChk {
		return p, errors.New("missing command/reply ID")
	}
	p.MsgID = body[idx]
	idx++
	dataEnd := endNoChk
	if p.HasSCB && p.SCBType >= SCS15 && p.SCBType <= SCS18 {
		if dataEnd-idx < 4 {
			return p, errors.New("truncated 4-byte MAC in SCS frame")
		}
		p.MAC = append([]byte(nil), body[dataEnd-4:dataEnd]...)
		dataEnd -= 4
	}
	if dataEnd > idx {
		p.Payload = append([]byte(nil), body[idx:dataEnd]...)
	}
	if !p.CheckOK {
		if p.UseCRC {
			return p, fmt.Errorf("CRC-16 mismatch: got=0x%04X expected=0x%04X", p.CheckGot, p.CheckExp)
		}
		return p, fmt.Errorf("checksum mismatch: got=0x%02X expected=0x%02X", p.CheckGot, p.CheckExp)
	}
	return p, nil
}

// --- Command payload encoders / decoders ---

func EncodeOUTPayload(outputNo, ctrlCode byte, timerCount uint16) []byte {
	b := make([]byte, 4)
	b[0] = outputNo
	b[1] = ctrlCode
	binary.LittleEndian.PutUint16(b[2:4], timerCount)
	return b
}

func EncodeLEDPayload(l LEDState) []byte {
	b := make([]byte, 14)
	b[0] = l.Reader
	b[1] = l.LEDNumber
	b[2] = l.TempCtrl
	b[3] = l.TempOnCount
	b[4] = l.TempOffCount
	b[5] = l.TempOnColor
	b[6] = l.TempOffColor
	binary.LittleEndian.PutUint16(b[7:9], l.TempTimer)
	b[9] = l.PermCtrl
	b[10] = l.PermOnCount
	b[11] = l.PermOffCount
	b[12] = l.PermOnColor
	b[13] = l.PermOffColor
	return b
}

func DecodeLEDPayload(data []byte) (LEDState, error) {
	if len(data) != 14 {
		return LEDState{}, fmt.Errorf("LED payload must be 14 bytes, got %d", len(data))
	}
	return LEDState{
		Reader:       data[0],
		LEDNumber:    data[1],
		TempCtrl:     data[2],
		TempOnCount:  data[3],
		TempOffCount: data[4],
		TempOnColor:  data[5],
		TempOffColor: data[6],
		TempTimer:    binary.LittleEndian.Uint16(data[7:9]),
		PermCtrl:     data[9],
		PermOnCount:  data[10],
		PermOffCount: data[11],
		PermOnColor:  data[12],
		PermOffColor: data[13],
	}, nil
}

func EncodeBUZPayload(reader, toneCode, onCount, offCount, repCount byte) []byte {
	return []byte{reader, toneCode, onCount, offCount, repCount}
}

func EncodeTEXTPayload(reader, ctrlCode, tempTime, row, col byte, text string) []byte {
	raw := []byte(text)
	if len(raw) > 32 {
		raw = raw[:32]
	}
	out := make([]byte, 6+len(raw))
	out[0] = reader
	out[1] = ctrlCode
	out[2] = tempTime
	out[3] = row
	out[4] = col
	out[5] = byte(len(raw))
	copy(out[6:], raw)
	return out
}

func EncodeCOMSETPayload(addr byte, baud uint32) []byte {
	out := make([]byte, 5)
	out[0] = addr & AddrMask
	binary.LittleEndian.PutUint32(out[1:5], baud)
	return out
}

func EncodePDIDPayload(id PDIDConfig) []byte {
	out := make([]byte, 12)
	out[0] = byte(id.VendorCode)
	out[1] = byte(id.VendorCode >> 8)
	out[2] = byte(id.VendorCode >> 16)
	out[3] = id.Model
	out[4] = id.Version
	binary.LittleEndian.PutUint32(out[5:9], id.SerialNumber)
	out[9] = byte(id.FirmwareVer >> 16)
	out[10] = byte(id.FirmwareVer >> 8)
	out[11] = byte(id.FirmwareVer)
	return out
}

func DecodePDIDPayload(data []byte) (PDIDConfig, error) {
	if len(data) != 12 {
		return PDIDConfig{}, fmt.Errorf("PDID payload must be 12 bytes, got %d", len(data))
	}
	return PDIDConfig{
		VendorCode:   uint32(data[0]) | uint32(data[1])<<8 | uint32(data[2])<<16,
		Model:        data[3],
		Version:      data[4],
		SerialNumber: binary.LittleEndian.Uint32(data[5:9]),
		FirmwareVer:  uint32(data[9])<<16 | uint32(data[10])<<8 | uint32(data[11]),
	}, nil
}

func EncodePDCAPPayload(caps []PDCapEntry) []byte {
	out := make([]byte, 0, len(caps)*3)
	for _, c := range caps {
		out = append(out, c.FunctionCode, c.ComplianceLevel, c.NumItems)
	}
	return out
}

func DecodePDCAPPayload(data []byte) ([]PDCapEntry, error) {
	if len(data)%3 != 0 {
		return nil, fmt.Errorf("PDCAP payload length %d is not a multiple of 3", len(data))
	}
	out := make([]PDCapEntry, 0, len(data)/3)
	for i := 0; i < len(data); i += 3 {
		out = append(out, PDCapEntry{
			FunctionCode:    data[i],
			ComplianceLevel: data[i+1],
			NumItems:        data[i+2],
		})
	}
	return out, nil
}

func EncodeRAWPayload(readerNo, format byte, bitLen uint16, data []byte) []byte {
	if bitLen == 0 {
		bitLen = uint16(len(data) * 8)
	}
	out := make([]byte, 4+len(data))
	out[0] = readerNo
	out[1] = format
	binary.LittleEndian.PutUint16(out[2:4], bitLen)
	copy(out[4:], data)
	return out
}

func EncodeKEYPADPayload(readerNo byte, keys []byte) []byte {
	out := make([]byte, 2+len(keys))
	out[0] = readerNo
	out[1] = byte(len(keys))
	copy(out[2:], keys)
	return out
}

// FormatKeypadBytes formats OSDP keypad bytes (0x0D -> '#', 0x7F -> '*').
func FormatKeypadBytes(keys []byte) string {
	var sb strings.Builder
	for _, b := range keys {
		switch b {
		case 0x0D:
			sb.WriteByte('#')
		case 0x7F:
			sb.WriteByte('*')
		default:
			if b >= 0x20 && b <= 0x7E {
				sb.WriteByte(b)
			} else {
				sb.WriteString(fmt.Sprintf("\\x%02X", b))
			}
		}
	}
	return sb.String()
}

// ParseKeypadString converts user-entered keys ('#' -> 0x0D, '*' -> 0x7F) to OSDP wire bytes.
func ParseKeypadString(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '#':
			out = append(out, 0x0D)
		case '*':
			out = append(out, 0x7F)
		default:
			out = append(out, s[i])
		}
	}
	return out
}

func RedactHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return fmt.Sprintf("[REDACTED %dB]", len(b))
}

func UpperHex(b []byte) string {
	return strings.ToUpper(hex.EncodeToString(b))
}
