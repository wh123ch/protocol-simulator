package h323

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"protosim/core"
)

// TPKT (RFC 1006) constants.
const (
	TPKTVersion  byte = 0x03
	TPKTReserved byte = 0x00
	TPKTHeaderSz int  = 4
	TPKTMaxSize  int  = 65535
)

// Q.931 Protocol Discriminator & Message Types (packet-q931.c).
const (
	Q931PD uint8 = 0x08

	Q931MsgAlerting        uint8 = 0x01
	Q931MsgCallProceeding  uint8 = 0x02
	Q931MsgProgress        uint8 = 0x03
	Q931MsgSetup           uint8 = 0x05
	Q931MsgConnect         uint8 = 0x07
	Q931MsgReleaseComplete uint8 = 0x5A
	Q931MsgFacility        uint8 = 0x62
	Q931MsgNotify          uint8 = 0x6E
	Q931MsgStatusEnquiry   uint8 = 0x75
	Q931MsgInformation     uint8 = 0x7B
	Q931MsgStatus          uint8 = 0x7D
)

// Q.931 Information Element identifiers (Codeset 0, packet-q931.c).
const (
	Q931IEBearerCapability uint8 = 0x04
	Q931IECause            uint8 = 0x08
	Q931IEDisplay          uint8 = 0x28
	Q931IECallingParty     uint8 = 0x6C
	Q931IECalledParty      uint8 = 0x70
	Q931IEUserUser         uint8 = 0x7E
	Q931IESendingComplete  uint8 = 0xA1

	// User-User IE protocol discriminator for X.208/X.209 ASN.1 (H.225.0).
	Q931UUProtoASN1 uint8 = 0x05
)

// Q.931 Cause values (packet-q931.c).
const (
	CauseUnallocatedNumber uint8 = 1
	CauseNoRouteToDest     uint8 = 3
	CauseNormalClearing    uint8 = 16
	CauseUserBusy          uint8 = 17
	CauseNoUserResponding  uint8 = 18
	CauseCallRejected      uint8 = 21
	CauseDestOutOfOrder    uint8 = 27
	CauseInvalidNumber     uint8 = 28
	CauseNormalUnspecified uint8 = 31
	CauseNoChannelAvail    uint8 = 34
	CauseTempFailure       uint8 = 41
	CauseProtocolError     uint8 = 111
)

// Q931MessageName returns the standard Q.931 message name.
func Q931MessageName(mt uint8) string {
	switch mt {
	case Q931MsgAlerting:
		return "Alerting"
	case Q931MsgCallProceeding:
		return "Call Proceeding"
	case Q931MsgProgress:
		return "Progress"
	case Q931MsgSetup:
		return "Setup"
	case Q931MsgConnect:
		return "Connect"
	case Q931MsgReleaseComplete:
		return "Release Complete"
	case Q931MsgFacility:
		return "Facility"
	case Q931MsgNotify:
		return "Notify"
	case Q931MsgStatusEnquiry:
		return "Status Enquiry"
	case Q931MsgInformation:
		return "Information"
	case Q931MsgStatus:
		return "Status"
	default:
		return fmt.Sprintf("Q931-0x%02X", mt)
	}
}

// Q931CauseName returns a human-readable bilingual name for common Q.931 Cause values.
func Q931CauseName(cause uint8) string {
	switch cause {
	case CauseUnallocatedNumber:
		return core.Tr("空号/未分配号码", "Unallocated number")
	case CauseNoRouteToDest:
		return core.Tr("无路由到目标", "No route to destination")
	case CauseNormalClearing:
		return core.Tr("正常挂机", "Normal call clearing")
	case CauseUserBusy:
		return core.Tr("用户忙", "User busy")
	case CauseNoUserResponding:
		return core.Tr("用户无应答", "No user responding")
	case CauseCallRejected:
		return core.Tr("呼叫被拒", "Call rejected")
	case CauseDestOutOfOrder:
		return core.Tr("对端故障", "Destination out of order")
	case CauseInvalidNumber:
		return core.Tr("号码格式错误", "Invalid number format")
	case CauseNormalUnspecified:
		return core.Tr("正常未指定", "Normal unspecified")
	case CauseNoChannelAvail:
		return core.Tr("无可用信道", "No circuit/channel available")
	case CauseTempFailure:
		return core.Tr("临时故障", "Temporary failure")
	case CauseProtocolError:
		return core.Tr("协议错误", "Protocol error, unspecified")
	default:
		return fmt.Sprintf("Cause %d", cause)
	}
}

// WrapTPKT prepends the 4-byte RFC 1006 TPKT header to payload.
func WrapTPKT(payload []byte) ([]byte, error) {
	total := TPKTHeaderSz + len(payload)
	if total > TPKTMaxSize {
		return nil, fmt.Errorf(core.Tr("TPKT 帧长度 %d 超过 65535 B", "TPKT frame size %d exceeds 65535 B"), total)
	}
	out := make([]byte, total)
	out[0] = TPKTVersion
	out[1] = TPKTReserved
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], payload)
	return out, nil
}

// ReadTPKT reads a complete TPKT frame from r, returning both the full TPKT wire
// frame (including 4-byte header) and the inner payload.
func ReadTPKT(r io.Reader) (full []byte, payload []byte, err error) {
	var hdr [TPKTHeaderSz]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err
	}
	if hdr[0] != TPKTVersion || hdr[1] != TPKTReserved {
		return nil, nil, fmt.Errorf(core.Tr("非法 TPKT 头: %02X %02X", "Invalid TPKT header: %02X %02X"), hdr[0], hdr[1])
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < TPKTHeaderSz {
		return nil, nil, fmt.Errorf(core.Tr("非法 TPKT 长度: %d", "Invalid TPKT length: %d"), total)
	}
	full = make([]byte, total)
	copy(full[:4], hdr[:])
	if total > TPKTHeaderSz {
		if _, err := io.ReadFull(r, full[4:]); err != nil {
			return nil, nil, err
		}
	}
	return full, full[4:], nil
}

// Q931IE holds one decoded Q.931 Information Element.
type Q931IE struct {
	ID   uint8
	Data []byte
}

// Q931Message represents a decoded H.225.0 Q.931 message (inside TPKT).
type Q931Message struct {
	ProtocolDiscriminator uint8
	CallRefLen            uint8
	CallRefFlag           bool   // false = from originating side, true = to originating side
	CallRefValue          uint16 // 15-bit CRV (0..32767)
	MessageType           uint8
	SendingComplete       bool
	BearerCapability      []byte
	HasCause              bool
	CauseLocation         uint8
	CauseValue            uint8
	Display               string
	CallingParty          string
	CalledParty           string
	UserUserPD            uint8
	UserUserRaw           []byte
	UUIE                  *H323UserInformation
	ExtraIEs              []Q931IE
}

// EncodeQ931 serializes m into a Q.931 payload (without the 4-byte TPKT header).
func EncodeQ931(m *Q931Message) ([]byte, error) {
	if m == nil {
		return nil, errors.New(core.Tr("Q.931 消息为空", "Q.931 message is nil"))
	}
	pd := m.ProtocolDiscriminator
	if pd == 0 {
		pd = Q931PD
	}
	crv := m.CallRefValue & 0x7FFF
	crvHi := byte(crv >> 8)
	if m.CallRefFlag {
		crvHi |= 0x80
	}
	buf := make([]byte, 0, 128)
	buf = append(buf, pd, 0x02, crvHi, byte(crv), m.MessageType)

	if m.SendingComplete {
		buf = append(buf, Q931IESendingComplete)
	}
	if len(m.BearerCapability) > 0 {
		if len(m.BearerCapability) > 255 {
			return nil, errors.New(core.Tr("Bearer Capability IE 超长", "Bearer Capability IE too long"))
		}
		buf = append(buf, Q931IEBearerCapability, byte(len(m.BearerCapability)))
		buf = append(buf, m.BearerCapability...)
	}
	if m.HasCause {
		loc := m.CauseLocation & 0x0F
		buf = append(buf, Q931IECause, 0x02, 0x80|loc, 0x80|(m.CauseValue&0x7F))
	}
	if m.Display != "" {
		db := []byte(m.Display)
		if len(db) > 82 {
			db = db[:82]
		}
		buf = append(buf, Q931IEDisplay, byte(len(db)))
		buf = append(buf, db...)
	}
	if m.CallingParty != "" {
		nb := []byte(m.CallingParty)
		if len(nb) > 64 {
			nb = nb[:64]
		}
		// Extension=1, NumberType=0 (unknown), Plan=1 (E.164 ISDN/telephony).
		buf = append(buf, Q931IECallingParty, byte(len(nb)+1), 0x81)
		buf = append(buf, nb...)
	}
	if m.CalledParty != "" {
		nb := []byte(m.CalledParty)
		if len(nb) > 64 {
			nb = nb[:64]
		}
		buf = append(buf, Q931IECalledParty, byte(len(nb)+1), 0x81)
		buf = append(buf, nb...)
	}
	for _, ie := range m.ExtraIEs {
		if ie.ID&0x80 != 0 {
			buf = append(buf, ie.ID)
			continue
		}
		if len(ie.Data) > 255 {
			return nil, fmt.Errorf(core.Tr("Q.931 IE 0x%02X 超长", "Q.931 IE 0x%02X too long"), ie.ID)
		}
		buf = append(buf, ie.ID, byte(len(ie.Data)))
		buf = append(buf, ie.Data...)
	}

	uuRaw := m.UserUserRaw
	uuPD := m.UserUserPD
	if m.UUIE != nil {
		enc, err := EncodeH323UserInformation(m.UUIE)
		if err != nil {
			return nil, err
		}
		uuRaw = enc
		uuPD = Q931UUProtoASN1
	}
	if len(uuRaw) > 0 || m.UUIE != nil {
		if uuPD == 0 {
			uuPD = Q931UUProtoASN1
		}
		uuLen := 1 + len(uuRaw)
		if uuLen > 65535 {
			return nil, errors.New(core.Tr("Q.931 User-User IE 超出 uint16 上限", "Q.931 User-User IE exceeds uint16 limit"))
		}
		// Per H.225.0 & Wireshark packet-q931.c lines 2736-2745: 2-byte BE length.
		buf = append(buf, Q931IEUserUser, byte(uuLen>>8), byte(uuLen), uuPD)
		buf = append(buf, uuRaw...)
	}
	return buf, nil
}

// EncodeQ931TPKT encodes m and wraps it in a TPKT frame.
func EncodeQ931TPKT(m *Q931Message) ([]byte, error) {
	p, err := EncodeQ931(m)
	if err != nil {
		return nil, err
	}
	return WrapTPKT(p)
}

// ParseQ931 decodes a Q.931-over-TPKT payload (without the 4-byte TPKT header).
func ParseQ931(raw []byte) (*Q931Message, error) {
	if len(raw) < 3 {
		return nil, fmt.Errorf(core.Tr("Q.931 帧过短: %d B", "Q.931 frame too short: %d B"), len(raw))
	}
	pd := raw[0]
	if pd != Q931PD {
		return nil, fmt.Errorf(core.Tr("非法 Q.931 协议判别符: 0x%02X (期望 0x08)", "Invalid Q.931 protocol discriminator: 0x%02X (expected 0x08)"), pd)
	}
	crvLen := raw[1] & 0x0F
	off := 2
	if off+int(crvLen)+1 > len(raw) {
		return nil, errors.New(core.Tr("Q.931 Call Reference Value 截断", "Q.931 Call Reference Value truncated"))
	}
	m := &Q931Message{
		ProtocolDiscriminator: pd,
		CallRefLen:            crvLen,
	}
	if crvLen > 0 {
		m.CallRefFlag = (raw[off] & 0x80) != 0
		var crv uint16
		for i := 0; i < int(crvLen); i++ {
			b := raw[off+i]
			if i == 0 {
				b &= 0x7F
			}
			crv = (crv << 8) | uint16(b)
		}
		m.CallRefValue = crv
		off += int(crvLen)
	}
	m.MessageType = raw[off]
	off++

	for off < len(raw) {
		ieID := raw[off]
		if ieID&0x80 != 0 {
			// Single-octet IE (codeset shift, sending complete, etc.).
			if ieID == Q931IESendingComplete {
				m.SendingComplete = true
			} else {
				m.ExtraIEs = append(m.ExtraIEs, Q931IE{ID: ieID})
			}
			off++
			continue
		}
		if ieID == Q931IEUserUser && off+4 <= len(raw) && raw[off+3] == Q931UUProtoASN1 {
			ieLen := int(binary.BigEndian.Uint16(raw[off+1 : off+3]))
			if off+3+ieLen > len(raw) {
				return nil, fmt.Errorf(core.Tr("Q.931 User-User IE 截断: 声明 %d B", "Q.931 User-User IE truncated: declared %d B"), ieLen)
			}
			m.UserUserPD = raw[off+3]
			if ieLen > 1 {
				uuBytes := make([]byte, ieLen-1)
				copy(uuBytes, raw[off+4:off+3+ieLen])
				m.UserUserRaw = uuBytes
				uu, err := DecodeH323UserInformation(uuBytes)
				if err == nil {
					m.UUIE = uu
				}
			}
			off += 3 + ieLen
			continue
		}
		if off+2 > len(raw) {
			return nil, fmt.Errorf(core.Tr("Q.931 IE 0x%02X 缺少长度字节", "Q.931 IE 0x%02X missing length byte"), ieID)
		}
		ieLen := int(raw[off+1])
		if off+2+ieLen > len(raw) {
			return nil, fmt.Errorf(core.Tr("Q.931 IE 0x%02X 截断: 声明 %d B", "Q.931 IE 0x%02X truncated: declared %d B"), ieID, ieLen)
		}
		val := raw[off+2 : off+2+ieLen]
		switch ieID {
		case Q931IEBearerCapability:
			m.BearerCapability = append([]byte(nil), val...)
		case Q931IECause:
			m.HasCause = true
			if len(val) >= 1 {
				m.CauseLocation = val[0] & 0x0F
				idx := 1
				if val[0]&0x80 == 0 && len(val) >= 2 {
					idx = 2 // skip recommendation octet
				}
				if idx < len(val) {
					m.CauseValue = val[idx] & 0x7F
				}
			}
		case Q931IEDisplay:
			m.Display = string(val)
		case Q931IECallingParty:
			m.CallingParty = parseQ931PartyNumber(val)
		case Q931IECalledParty:
			m.CalledParty = parseQ931PartyNumber(val)
		case Q931IEUserUser:
			if len(val) >= 1 {
				m.UserUserPD = val[0]
				m.UserUserRaw = append([]byte(nil), val[1:]...)
			}
		default:
			m.ExtraIEs = append(m.ExtraIEs, Q931IE{ID: ieID, Data: append([]byte(nil), val...)})
		}
		off += 2 + ieLen
	}
	return m, nil
}

// ParseQ931TPKT strips the 4-byte TPKT header and parses the Q.931 payload.
func ParseQ931TPKT(frame []byte) (*Q931Message, error) {
	if len(frame) < TPKTHeaderSz {
		return nil, fmt.Errorf(core.Tr("TPKT 帧过短: %d B", "TPKT frame too short: %d B"), len(frame))
	}
	if frame[0] != TPKTVersion || frame[1] != TPKTReserved {
		return nil, fmt.Errorf(core.Tr("非法 TPKT 头: %02X %02X", "Invalid TPKT header: %02X %02X"), frame[0], frame[1])
	}
	total := int(binary.BigEndian.Uint16(frame[2:4]))
	if total < TPKTHeaderSz || total > len(frame) {
		return nil, fmt.Errorf(core.Tr("TPKT 长度不匹配: 头声明 %d B 实际 %d B", "TPKT length mismatch: header %d B, got %d B"), total, len(frame))
	}
	return ParseQ931(frame[4:total])
}

func parseQ931PartyNumber(val []byte) string {
	if len(val) == 0 {
		return ""
	}
	idx := 1
	if val[0]&0x80 == 0 && len(val) >= 2 {
		idx = 2 // skip presentation/screening indicator octet
	}
	if idx >= len(val) {
		return ""
	}
	return string(val[idx:])
}

// DefaultBearerCapability builds ITU-T Speech/64k G.711 Bearer Capability IE bytes.
func DefaultBearerCapability(codec string) []byte {
	// Octet 3: 0x80 (ext=1, ITU, Speech)
	// Octet 4: 0x90 (ext=1, Circuit mode, 64 kbit/s)
	// Octet 5: 0xA2 (ext=1, L1, G.711 u-law) or 0xA3 (G.711 A-law)
	if codec == CodecPCMA {
		return []byte{0x80, 0x90, 0xA3}
	}
	return []byte{0x80, 0x90, 0xA2}
}
