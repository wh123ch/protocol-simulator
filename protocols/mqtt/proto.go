package mqtt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"protosim/core"
)

// MQTT Control Packet types (OASIS MQTT v3.1.1 Table 2.1 / v5.0 Table 2-1).
const (
	PktCONNECT     byte = 1
	PktCONNACK     byte = 2
	PktPUBLISH     byte = 3
	PktPUBACK      byte = 4
	PktPUBREC      byte = 5
	PktPUBREL      byte = 6
	PktPUBCOMP     byte = 7
	PktSUBSCRIBE   byte = 8
	PktSUBACK      byte = 9
	PktUNSUBSCRIBE byte = 10
	PktUNSUBACK    byte = 11
	PktPINGREQ     byte = 12
	PktPINGRESP    byte = 13
	PktDISCONNECT  byte = 14
	PktAUTH        byte = 15 // v5.0

	ProtoLevel311 byte = 4
	ProtoLevel50  byte = 5
)

// v3.1.1 CONNACK Return Codes.
const (
	V311ConnAccepted         byte = 0x00
	V311ConnBadProto         byte = 0x01
	V311ConnIDRejected       byte = 0x02
	V311ConnServerUnavail    byte = 0x03
	V311ConnBadUserOrPass    byte = 0x04
	V311ConnNotAuthorized    byte = 0x05
)

// v5.0 Reason Codes (selected normative subset from Table 2-6).
const (
	RCSuccess               byte = 0x00
	RCGrantedQoS0           byte = 0x00
	RCGrantedQoS1           byte = 0x01
	RCGrantedQoS2           byte = 0x02
	RCDisconnectWithWill    byte = 0x04
	RCNoMatchingSubscribers byte = 0x10
	RCNoSubscriptionExisted byte = 0x11
	RCUnspecifiedError      byte = 0x80
	RCMalformedPacket       byte = 0x81
	RCProtocolError         byte = 0x82
	RCImplSpecificError     byte = 0x83
	RCUnsupportedProtoVer   byte = 0x84
	RCClientIDNotValid      byte = 0x85
	RCBadUserOrPass         byte = 0x86
	RCNotAuthorized         byte = 0x87
	RCServerUnavailable     byte = 0x88
	RCServerBusy            byte = 0x89
	RCKeepAliveTimeout      byte = 0x8D
	RCSessionTakenOver      byte = 0x8E
	RCTopicFilterInvalid    byte = 0x8F
	RCTopicNameInvalid      byte = 0x90
	RCPacketIDInUse         byte = 0x91
	RCPacketIDNotFound      byte = 0x92
	RCTopicAliasInvalid     byte = 0x94
	RCPacketTooLarge        byte = 0x95
	RCQuotaExceeded         byte = 0x97
	RCRetainNotSupported    byte = 0x9A
	RCQoSNotSupported       byte = 0x9B
	RCSubIDNotSupported     byte = 0xA1
	RCWildcardNotSupported  byte = 0xA2
	RCSharedSubNotSupported byte = 0x9E
)

// v5.0 Property Identifiers (OASIS MQTT v5.0 Table 2-4).
const (
	PropPayloadFormat          byte = 0x01 // Byte
	PropMessageExpiry          byte = 0x02 // uint32
	PropContentType            byte = 0x03 // UTF-8
	PropResponseTopic          byte = 0x08 // UTF-8
	PropCorrelationData        byte = 0x09 // Binary
	PropSubscriptionID         byte = 0x0B // VarInt
	PropSessionExpiry          byte = 0x11 // uint32
	PropAssignedClientID       byte = 0x12 // UTF-8
	PropServerKeepAlive        byte = 0x13 // uint16
	PropAuthMethod             byte = 0x15 // UTF-8
	PropAuthData               byte = 0x16 // Binary
	PropRequestProblemInfo     byte = 0x17 // Byte
	PropWillDelayInterval      byte = 0x18 // uint32
	PropRequestResponseInfo    byte = 0x19 // Byte
	PropResponseInfo           byte = 0x1A // UTF-8
	PropServerReference        byte = 0x1C // UTF-8
	PropReasonString           byte = 0x1F // UTF-8
	PropReceiveMaximum         byte = 0x21 // uint16
	PropTopicAliasMaximum      byte = 0x22 // uint16
	PropTopicAlias             byte = 0x23 // uint16
	PropMaximumQoS             byte = 0x24 // Byte
	PropRetainAvailable        byte = 0x25 // Byte
	PropUserProperty           byte = 0x26 // UTF-8 Pair
	PropMaximumPacketSize      byte = 0x27 // uint32
	PropWildcardSubAvailable   byte = 0x28 // Byte
	PropSubIDAvailable         byte = 0x29 // Byte
	PropSharedSubAvailable     byte = 0x2A // Byte
)

func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	const hexd = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(hexd[v>>4])
		sb.WriteByte(hexd[v&0x0F])
	}
	return sb.String()
}

func PacketTypeName(t byte) string {
	switch t {
	case PktCONNECT:
		return "CONNECT"
	case PktCONNACK:
		return "CONNACK"
	case PktPUBLISH:
		return "PUBLISH"
	case PktPUBACK:
		return "PUBACK"
	case PktPUBREC:
		return "PUBREC"
	case PktPUBREL:
		return "PUBREL"
	case PktPUBCOMP:
		return "PUBCOMP"
	case PktSUBSCRIBE:
		return "SUBSCRIBE"
	case PktSUBACK:
		return "SUBACK"
	case PktUNSUBSCRIBE:
		return "UNSUBSCRIBE"
	case PktUNSUBACK:
		return "UNSUBACK"
	case PktPINGREQ:
		return "PINGREQ"
	case PktPINGRESP:
		return "PINGRESP"
	case PktDISCONNECT:
		return "DISCONNECT"
	case PktAUTH:
		return "AUTH"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

func ReasonCodeName(code byte, v5 bool) string {
	if !v5 {
		switch code {
		case 0:
			return "Connection Accepted (0x00)"
		case 1:
			return "Unacceptable Protocol Version (0x01)"
		case 2:
			return "Identifier Rejected (0x02)"
		case 3:
			return "Server Unavailable (0x03)"
		case 4:
			return "Bad User Name or Password (0x04)"
		case 5:
			return "Not Authorized (0x05)"
		}
	}
	switch code {
	case RCSuccess:
		return "Success (0x00)"
	case RCGrantedQoS1:
		return "Granted QoS 1 (0x01)"
	case RCGrantedQoS2:
		return "Granted QoS 2 (0x02)"
	case RCDisconnectWithWill:
		return "Disconnect with Will (0x04)"
	case RCNoMatchingSubscribers:
		return "No matching subscribers (0x10)"
	case RCNoSubscriptionExisted:
		return "No subscription existed (0x11)"
	case RCUnspecifiedError:
		return "Unspecified error (0x80)"
	case RCMalformedPacket:
		return "Malformed Packet (0x81)"
	case RCProtocolError:
		return "Protocol Error (0x82)"
	case RCImplSpecificError:
		return "Implementation specific error (0x83)"
	case RCUnsupportedProtoVer:
		return "Unsupported Protocol Version (0x84)"
	case RCClientIDNotValid:
		return "Client Identifier not valid (0x85)"
	case RCBadUserOrPass:
		return "Bad User Name or Password (0x86)"
	case RCNotAuthorized:
		return "Not authorized (0x87)"
	case RCServerUnavailable:
		return "Server unavailable (0x88)"
	case RCServerBusy:
		return "Server busy (0x89)"
	case RCKeepAliveTimeout:
		return "Keep Alive timeout (0x8D)"
	case RCSessionTakenOver:
		return "Session taken over (0x8E)"
	case RCTopicFilterInvalid:
		return "Topic Filter invalid (0x8F)"
	case RCTopicNameInvalid:
		return "Topic Name invalid (0x90)"
	case RCPacketIDInUse:
		return "Packet ID in use (0x91)"
	case RCPacketIDNotFound:
		return "Packet ID not found (0x92)"
	case RCTopicAliasInvalid:
		return "Topic Alias invalid (0x94)"
	case RCPacketTooLarge:
		return "Packet too large (0x95)"
	case RCQuotaExceeded:
		return "Quota exceeded (0x97)"
	case RCRetainNotSupported:
		return "Retain not supported (0x9A)"
	case RCQoSNotSupported:
		return "QoS not supported (0x9B)"
	case RCSubIDNotSupported:
		return "Subscription IDs not supported (0xA1)"
	case RCWildcardNotSupported:
		return "Wildcard Subscriptions not supported (0xA2)"
	case RCSharedSubNotSupported:
		return "Shared Subscriptions not supported (0x9E)"
	default:
		return fmt.Sprintf("0x%02X", code)
	}
}

// EncodeVarInt encodes MQTT Remaining Length / Variable Byte Integer.
func EncodeVarInt(v uint32) []byte {
	out := make([]byte, 0, 4)
	for {
		b := byte(v % 128)
		v /= 128
		if v > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

// ReadVarInt reads an MQTT Variable Byte Integer from r, enforcing the 4-byte spec limit.
func ReadVarInt(r io.Reader) (uint32, []byte, error) {
	var mult uint32 = 1
	var val uint32
	var raw [4]byte
	var buf [1]byte
	for i := 0; i < 4; i++ {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, raw[:i], err
		}
		b := buf[0]
		raw[i] = b
		val += uint32(b&0x7F) * mult
		if (b & 0x80) == 0 {
			if i > 0 && b == 0 {
				return 0, raw[:i+1], errors.New(core.Tr("非规范的变长整数编码 (尾随零)", "Non-canonical variable byte integer encoding (trailing zero)"))
			}
			return val, raw[:i+1], nil
		}
		mult *= 128
	}
	return 0, raw[:], errors.New(core.Tr("Remaining Length 超过 4 字节上限", "Remaining Length exceeds 4-byte limit"))
}

func DecodeVarInt(data []byte) (uint32, int, error) {
	var mult uint32 = 1
	var val uint32
	for i := 0; i < 4; i++ {
		if i >= len(data) {
			return 0, 0, errors.New(core.Tr("变长整数截断", "Truncated variable byte integer"))
		}
		b := data[i]
		val += uint32(b&0x7F) * mult
		if (b & 0x80) == 0 {
			return val, i + 1, nil
		}
		mult *= 128
	}
	return 0, 0, errors.New(core.Tr("变长整数超过 4 字节", "Variable byte integer exceeds 4 bytes"))
}

// ValidMQTTUTF8 validates UTF-8 strings per [MQTT-1.5.3-1] & [MQTT-1.5.3-2].
func ValidMQTTUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	if strings.IndexByte(s, 0x00) >= 0 {
		return false
	}
	return true
}

func WriteUTF8(buf *bytes.Buffer, s string) {
	b := []byte(s)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(b)))
	buf.Write(b)
}

func ReadUTF8(r *bytes.Reader) (string, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return "", err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	s := string(b)
	if !ValidMQTTUTF8(s) {
		return "", errors.New(core.Tr("非法 MQTT UTF-8 字符串 (含 U+0000 或无效序列)", "Invalid MQTT UTF-8 string (contains U+0000 or invalid sequence)"))
	}
	return s, nil
}

func WriteBinary(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint16(len(b)))
	buf.Write(b)
}

func ReadBinary(r *bytes.Reader) ([]byte, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// ValidateFixedFlags enforces OASIS [MQTT-2.2.2-1] & [MQTT-2.2.2-2].
func ValidateFixedFlags(pktType, flags byte) error {
	switch pktType {
	case PktCONNECT, PktCONNACK, PktPUBACK, PktPUBREC, PktPUBCOMP,
		PktSUBACK, PktUNSUBACK, PktPINGREQ, PktPINGRESP, PktDISCONNECT, PktAUTH:
		if flags != 0x00 {
			return fmt.Errorf(core.Tr("%s 保留标志位必须为 0x00，实际 0x%02X", "%s reserved flags must be 0x00, got 0x%02X"), PacketTypeName(pktType), flags)
		}
	case PktPUBREL, PktSUBSCRIBE, PktUNSUBSCRIBE:
		if flags != 0x02 {
			return fmt.Errorf(core.Tr("%s 保留标志位必须为 0x02，实际 0x%02X", "%s reserved flags must be 0x02, got 0x%02X"), PacketTypeName(pktType), flags)
		}
	case PktPUBLISH:
		qos := (flags >> 1) & 0x03
		if qos == 3 {
			return errors.New(core.Tr("PUBLISH QoS 不可为 3 (Malformed Packet)", "PUBLISH QoS cannot be 3 (Malformed Packet)"))
		}
		dup := (flags >> 3) & 0x01
		if qos == 0 && dup == 1 {
			return errors.New(core.Tr("PUBLISH QoS=0 时 DUP 必须为 0", "PUBLISH DUP must be 0 when QoS=0"))
		}
	default:
		return fmt.Errorf(core.Tr("非法控制报文类型: %d", "Invalid control packet type: %d"), pktType)
	}
	return nil
}

// RawPacket holds one decoded MQTT fixed header and body.
type RawPacket struct {
	Type     byte
	Flags    byte
	Body     []byte
	RawFrame []byte
}

func ReadPacket(r io.Reader, maxPacketSize int) (RawPacket, error) {
	if maxPacketSize <= 0 {
		maxPacketSize = 4 * 1024 * 1024
	}
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return RawPacket{}, err
	}
	pktType := first[0] >> 4
	flags := first[0] & 0x0F
	if pktType < 1 || pktType > 15 {
		return RawPacket{RawFrame: first[:]}, fmt.Errorf(core.Tr("非法 MQTT 报文类型: %d", "Invalid MQTT packet type: %d"), pktType)
	}
	remLen, remRaw, err := ReadVarInt(r)
	if err != nil {
		raw := append([]byte{first[0]}, remRaw...)
		return RawPacket{Type: pktType, Flags: flags, RawFrame: raw}, err
	}
	if err := ValidateFixedFlags(pktType, flags); err != nil {
		raw := append([]byte{first[0]}, remRaw...)
		return RawPacket{Type: pktType, Flags: flags, RawFrame: raw}, err
	}
	total := 1 + len(remRaw) + int(remLen)
	if total > maxPacketSize {
		raw := append([]byte{first[0]}, remRaw...)
		return RawPacket{Type: pktType, Flags: flags, RawFrame: raw}, fmt.Errorf(core.Tr("报文超最大长度限制 (%d > %d)", "Packet exceeds maximum size (%d > %d)"), total, maxPacketSize)
	}
	raw := make([]byte, total)
	raw[0] = first[0]
	copy(raw[1:1+len(remRaw)], remRaw)
	if remLen > 0 {
		if _, err := io.ReadFull(r, raw[1+len(remRaw):]); err != nil {
			return RawPacket{Type: pktType, Flags: flags, RawFrame: raw[:1+len(remRaw)]}, err
		}
	}
	return RawPacket{
		Type:     pktType,
		Flags:    flags,
		Body:     raw[1+len(remRaw):],
		RawFrame: raw,
	}, nil
}

func BuildPacket(pktType, flags byte, body []byte) []byte {
	rem := EncodeVarInt(uint32(len(body)))
	out := make([]byte, 0, 1+len(rem)+len(body))
	out = append(out, (pktType<<4)|(flags&0x0F))
	out = append(out, rem...)
	out = append(out, body...)
	return out
}

// UserProp represents a key-value pair in MQTT v5.0 User Property (0x26).
type UserProp struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Properties holds decoded MQTT v5.0 properties.
type Properties struct {
	HasSessionExpiry   bool
	SessionExpiry      uint32
	HasReceiveMax      bool
	ReceiveMax         uint16
	HasMaxPacketSize   bool
	MaxPacketSize      uint32
	HasTopicAliasMax   bool
	TopicAliasMax      uint16
	HasTopicAlias      bool
	TopicAlias         uint16
	HasServerKeepAlive bool
	ServerKeepAlive    uint16
	HasMaxQoS          bool
	MaxQoS             byte
	HasRetainAvail     bool
	RetainAvailable    byte
	HasWildcardAvail   bool
	WildcardAvailable  byte
	HasSubIDAvail      bool
	SubIDAvailable     byte
	HasSharedAvail     bool
	SharedAvailable    byte
	HasMsgExpiry       bool
	MessageExpiry      uint32
	HasWillDelay       bool
	WillDelayInterval  uint32
	HasPayloadFormat   bool
	PayloadFormat      byte
	HasSubID           bool
	SubscriptionID     uint32
	AssignedClientID   string
	ReasonString       string
	ContentType        string
	ResponseTopic      string
	CorrelationData    []byte
	UserProps          []UserProp
}

func (p Properties) Encode() []byte {
	var buf bytes.Buffer
	if p.HasPayloadFormat {
		buf.WriteByte(PropPayloadFormat)
		buf.WriteByte(p.PayloadFormat)
	}
	if p.HasMessageExpiry() {
		buf.WriteByte(PropMessageExpiry)
		_ = binary.Write(&buf, binary.BigEndian, p.MessageExpiry)
	}
	if p.ContentType != "" {
		buf.WriteByte(PropContentType)
		WriteUTF8(&buf, p.ContentType)
	}
	if p.ResponseTopic != "" {
		buf.WriteByte(PropResponseTopic)
		WriteUTF8(&buf, p.ResponseTopic)
	}
	if len(p.CorrelationData) > 0 {
		buf.WriteByte(PropCorrelationData)
		WriteBinary(&buf, p.CorrelationData)
	}
	if p.HasSubID {
		buf.WriteByte(PropSubscriptionID)
		buf.Write(EncodeVarInt(p.SubscriptionID))
	}
	if p.HasSessionExpiry {
		buf.WriteByte(PropSessionExpiry)
		_ = binary.Write(&buf, binary.BigEndian, p.SessionExpiry)
	}
	if p.AssignedClientID != "" {
		buf.WriteByte(PropAssignedClientID)
		WriteUTF8(&buf, p.AssignedClientID)
	}
	if p.HasServerKeepAlive {
		buf.WriteByte(PropServerKeepAlive)
		_ = binary.Write(&buf, binary.BigEndian, p.ServerKeepAlive)
	}
	if p.HasWillDelay {
		buf.WriteByte(PropWillDelayInterval)
		_ = binary.Write(&buf, binary.BigEndian, p.WillDelayInterval)
	}
	if p.ReasonString != "" {
		buf.WriteByte(PropReasonString)
		WriteUTF8(&buf, p.ReasonString)
	}
	if p.HasReceiveMax {
		buf.WriteByte(PropReceiveMaximum)
		_ = binary.Write(&buf, binary.BigEndian, p.ReceiveMax)
	}
	if p.HasTopicAliasMax {
		buf.WriteByte(PropTopicAliasMaximum)
		_ = binary.Write(&buf, binary.BigEndian, p.TopicAliasMax)
	}
	if p.HasTopicAlias {
		buf.WriteByte(PropTopicAlias)
		_ = binary.Write(&buf, binary.BigEndian, p.TopicAlias)
	}
	if p.HasMaxQoS {
		buf.WriteByte(PropMaximumQoS)
		buf.WriteByte(p.MaxQoS)
	}
	if p.HasRetainAvail {
		buf.WriteByte(PropRetainAvailable)
		buf.WriteByte(p.RetainAvailable)
	}
	if p.HasMaxPacketSize {
		buf.WriteByte(PropMaximumPacketSize)
		_ = binary.Write(&buf, binary.BigEndian, p.MaxPacketSize)
	}
	if p.HasWildcardAvail {
		buf.WriteByte(PropWildcardSubAvailable)
		buf.WriteByte(p.WildcardAvailable)
	}
	if p.HasSubIDAvail {
		buf.WriteByte(PropSubIDAvailable)
		buf.WriteByte(p.SubIDAvailable)
	}
	if p.HasSharedAvail {
		buf.WriteByte(PropSharedSubAvailable)
		buf.WriteByte(p.SharedAvailable)
	}
	for _, up := range p.UserProps {
		buf.WriteByte(PropUserProperty)
		WriteUTF8(&buf, up.Key)
		WriteUTF8(&buf, up.Value)
	}
	b := buf.Bytes()
	out := make([]byte, 0, len(b)+4)
	out = append(out, EncodeVarInt(uint32(len(b)))...)
	out = append(out, b...)
	return out
}

func (p Properties) HasMessageExpiry() bool { return p.HasMsgExpiry }

func ReadProperties(r *bytes.Reader) (Properties, error) {
	var p Properties
	rem := r.Len()
	if rem == 0 {
		return p, nil
	}
	buf := make([]byte, rem)
	if _, err := io.ReadFull(r, buf); err != nil {
		return p, err
	}
	propLen, n, err := DecodeVarInt(buf)
	if err != nil {
		return p, fmt.Errorf(core.Tr("Properties 长度解析失败: %w", "Failed to parse Properties length: %w"), err)
	}
	end := n + int(propLen)
	if end > len(buf) {
		return p, errors.New(core.Tr("Properties 长度越界", "Properties length out of bounds"))
	}
	pr := bytes.NewReader(buf[n:end])
	if end < len(buf) {
		*r = *bytes.NewReader(buf[end:])
	}
	for pr.Len() > 0 {
		id, err := pr.ReadByte()
		if err != nil {
			return p, err
		}
		switch id {
		case PropPayloadFormat:
			v, err := pr.ReadByte()
			if err != nil {
				return p, err
			}
			p.HasPayloadFormat = true
			p.PayloadFormat = v
		case PropMessageExpiry:
			if err := binary.Read(pr, binary.BigEndian, &p.MessageExpiry); err != nil {
				return p, err
			}
			p.HasMsgExpiry = true
		case PropContentType:
			s, err := ReadUTF8(pr)
			if err != nil {
				return p, err
			}
			p.ContentType = s
		case PropResponseTopic:
			s, err := ReadUTF8(pr)
			if err != nil {
				return p, err
			}
			p.ResponseTopic = s
		case PropCorrelationData:
			b, err := ReadBinary(pr)
			if err != nil {
				return p, err
			}
			p.CorrelationData = b
		case PropSubscriptionID:
			remB := make([]byte, pr.Len())
			_, _ = io.ReadFull(pr, remB)
			v, vn, err := DecodeVarInt(remB)
			if err != nil {
				return p, err
			}
			p.HasSubID = true
			p.SubscriptionID = v
			if vn < len(remB) {
				*pr = *bytes.NewReader(remB[vn:])
			}
		case PropSessionExpiry:
			if err := binary.Read(pr, binary.BigEndian, &p.SessionExpiry); err != nil {
				return p, err
			}
			p.HasSessionExpiry = true
		case PropAssignedClientID:
			s, err := ReadUTF8(pr)
			if err != nil {
				return p, err
			}
			p.AssignedClientID = s
		case PropServerKeepAlive:
			if err := binary.Read(pr, binary.BigEndian, &p.ServerKeepAlive); err != nil {
				return p, err
			}
			p.HasServerKeepAlive = true
		case PropAuthMethod:
			if _, err := ReadUTF8(pr); err != nil {
				return p, err
			}
		case PropAuthData:
			if _, err := ReadBinary(pr); err != nil {
				return p, err
			}
		case PropRequestProblemInfo, PropRequestResponseInfo:
			if _, err := pr.ReadByte(); err != nil {
				return p, err
			}
		case PropWillDelayInterval:
			if err := binary.Read(pr, binary.BigEndian, &p.WillDelayInterval); err != nil {
				return p, err
			}
			p.HasWillDelay = true
		case PropResponseInfo, PropServerReference:
			if _, err := ReadUTF8(pr); err != nil {
				return p, err
			}
		case PropReasonString:
			s, err := ReadUTF8(pr)
			if err != nil {
				return p, err
			}
			p.ReasonString = s
		case PropReceiveMaximum:
			if err := binary.Read(pr, binary.BigEndian, &p.ReceiveMax); err != nil {
				return p, err
			}
			if p.ReceiveMax == 0 {
				return p, errors.New(core.Tr("Receive Maximum 不能为 0", "Receive Maximum cannot be 0"))
			}
			p.HasReceiveMax = true
		case PropTopicAliasMaximum:
			if err := binary.Read(pr, binary.BigEndian, &p.TopicAliasMax); err != nil {
				return p, err
			}
			p.HasTopicAliasMax = true
		case PropTopicAlias:
			if err := binary.Read(pr, binary.BigEndian, &p.TopicAlias); err != nil {
				return p, err
			}
			if p.TopicAlias == 0 {
				return p, errors.New(core.Tr("Topic Alias 不能为 0", "Topic Alias cannot be 0"))
			}
			p.HasTopicAlias = true
		case PropMaximumQoS:
			v, err := pr.ReadByte()
			if err != nil {
				return p, err
			}
			p.HasMaxQoS = true
			p.MaxQoS = v
		case PropRetainAvailable:
			v, err := pr.ReadByte()
			if err != nil {
				return p, err
			}
			p.HasRetainAvail = true
			p.RetainAvailable = v
		case PropMaximumPacketSize:
			if err := binary.Read(pr, binary.BigEndian, &p.MaxPacketSize); err != nil {
				return p, err
			}
			if p.MaxPacketSize == 0 {
				return p, errors.New(core.Tr("Maximum Packet Size 不能为 0", "Maximum Packet Size cannot be 0"))
			}
			p.HasMaxPacketSize = true
		case PropWildcardSubAvailable:
			v, err := pr.ReadByte()
			if err != nil {
				return p, err
			}
			p.HasWildcardAvail = true
			p.WildcardAvailable = v
		case PropSubIDAvailable:
			v, err := pr.ReadByte()
			if err != nil {
				return p, err
			}
			p.HasSubIDAvail = true
			p.SubIDAvailable = v
		case PropSharedSubAvailable:
			v, err := pr.ReadByte()
			if err != nil {
				return p, err
			}
			p.HasSharedAvail = true
			p.SharedAvailable = v
		case PropUserProperty:
			k, err := ReadUTF8(pr)
			if err != nil {
				return p, err
			}
			v, err := ReadUTF8(pr)
			if err != nil {
				return p, err
			}
			p.UserProps = append(p.UserProps, UserProp{Key: k, Value: v})
		default:
			return p, fmt.Errorf(core.Tr("未知 MQTT v5.0 属性 ID: 0x%02X", "Unknown MQTT v5.0 property ID: 0x%02X"), id)
		}
	}
	return p, nil
}

// --- Topic validation & wildcard matching ---

func ValidateTopicName(topic string) error {
	if topic == "" {
		return errors.New(core.Tr("主题名不能为空", "Topic name cannot be empty"))
	}
	if !ValidMQTTUTF8(topic) {
		return errors.New(core.Tr("主题名包含非法 UTF-8 字符", "Topic name contains invalid UTF-8 characters"))
	}
	if strings.ContainsAny(topic, "+#") {
		return errors.New(core.Tr("发布主题名不得包含通配符 + 或 #", "Publish topic name must not contain wildcards + or #"))
	}
	return nil
}

// ParseSharedFilter extracts (shareName, innerFilter, isShared).
func ParseSharedFilter(filter string) (string, string, bool) {
	if !strings.HasPrefix(filter, "$share/") {
		return "", filter, false
	}
	rest := strings.TrimPrefix(filter, "$share/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash+1 >= len(rest) {
		return "", "", true
	}
	return rest[:slash], rest[slash+1:], true
}

func ValidateTopicFilter(filter string, allowWildcard, allowShared bool) error {
	if filter == "" {
		return errors.New(core.Tr("主题过滤器不能为空", "Topic filter cannot be empty"))
	}
	if !ValidMQTTUTF8(filter) {
		return errors.New(core.Tr("主题过滤器包含非法 UTF-8 字符", "Topic filter contains invalid UTF-8 characters"))
	}
	target := filter
	if shareName, inner, isShared := ParseSharedFilter(filter); isShared {
		if !allowShared {
			return errors.New(core.Tr("服务端不支持共享订阅 ($share)", "Server does not support shared subscriptions ($share)"))
		}
		if shareName == "" || inner == "" || strings.ContainsAny(shareName, "+#/") {
			return errors.New(core.Tr("共享订阅格式非法，应为 $share/{ShareName}/{filter}", "Invalid shared subscription format, expected $share/{ShareName}/{filter}"))
		}
		target = inner
	}
	if !allowWildcard && strings.ContainsAny(target, "+#") {
		return errors.New(core.Tr("服务端不支持通配符订阅 (+ / #)", "Server does not support wildcard subscriptions (+ / #)"))
	}
	levels := strings.Split(target, "/")
	for i, lvl := range levels {
		if strings.Contains(lvl, "#") {
			if lvl != "#" || i != len(levels)-1 {
				return errors.New(core.Tr("多级通配符 # 必须独占一级且位于末尾", "Multi-level wildcard # must occupy its own level at the end"))
			}
		}
		if strings.Contains(lvl, "+") && lvl != "+" {
			return errors.New(core.Tr("单级通配符 + 必须独占一级", "Single-level wildcard + must occupy an entire level"))
		}
	}
	return nil
}

// TopicMatches evaluates OASIS MQTT Topic Filter matching including [MQTT-4.7.2-1] ($ prefix rule).
func TopicMatches(filter, topic string) bool {
	if _, inner, isShared := ParseSharedFilter(filter); isShared && inner != "" {
		filter = inner
	}
	// [MQTT-4.7.2-1]: Wildcards starting with + or # MUST NOT match topics beginning with $.
	if strings.HasPrefix(topic, "$") && (strings.HasPrefix(filter, "#") || strings.HasPrefix(filter, "+")) {
		return false
	}
	fParts := strings.Split(filter, "/")
	tParts := strings.Split(topic, "/")
	for i := 0; i < len(fParts); i++ {
		fp := fParts[i]
		if fp == "#" {
			return true
		}
		if i >= len(tParts) {
			return false
		}
		if fp != "+" && fp != tParts[i] {
			return false
		}
	}
	return len(fParts) == len(tParts)
}

// --- CONNECT / CONNACK ---

type ConnectPacket struct {
	ProtocolName  string
	ProtocolLevel byte // 4 or 5
	CleanSession  bool // v3.1.1 CleanSession / v5.0 CleanStart
	WillFlag      bool
	WillQoS       byte
	WillRetain    bool
	HasPassword   bool
	HasUsername   bool
	KeepAlive     uint16
	Props         Properties
	ClientID      string
	WillProps     Properties
	WillTopic     string
	WillPayload   []byte
	Username      string
	Password      string
}

func EncodeConnect(c ConnectPacket) []byte {
	var buf bytes.Buffer
	WriteUTF8(&buf, "MQTT")
	level := c.ProtocolLevel
	if level != ProtoLevel50 {
		level = ProtoLevel311
	}
	buf.WriteByte(level)
	var flags byte
	if c.CleanSession {
		flags |= 0x02
	}
	if c.WillFlag {
		flags |= 0x04
		flags |= (c.WillQoS & 0x03) << 3
		if c.WillRetain {
			flags |= 0x20
		}
	}
	if c.HasPassword || c.Password != "" {
		flags |= 0x40
	}
	if c.HasUsername || c.Username != "" {
		flags |= 0x80
	}
	buf.WriteByte(flags)
	_ = binary.Write(&buf, binary.BigEndian, c.KeepAlive)
	if level == ProtoLevel50 {
		buf.Write(c.Props.Encode())
	}
	WriteUTF8(&buf, c.ClientID)
	if c.WillFlag {
		if level == ProtoLevel50 {
			buf.Write(c.WillProps.Encode())
		}
		WriteUTF8(&buf, c.WillTopic)
		WriteBinary(&buf, c.WillPayload)
	}
	if (flags & 0x80) != 0 {
		WriteUTF8(&buf, c.Username)
	}
	if (flags & 0x40) != 0 {
		WriteBinary(&buf, []byte(c.Password))
	}
	return BuildPacket(PktCONNECT, 0x00, buf.Bytes())
}

func ParseConnect(body []byte) (ConnectPacket, error) {
	r := bytes.NewReader(body)
	var c ConnectPacket
	name, err := ReadUTF8(r)
	if err != nil {
		return c, fmt.Errorf(core.Tr("解析 Protocol Name 失败: %w", "Failed to parse Protocol Name: %w"), err)
	}
	c.ProtocolName = name
	lvl, err := r.ReadByte()
	if err != nil {
		return c, err
	}
	c.ProtocolLevel = lvl
	flags, err := r.ReadByte()
	if err != nil {
		return c, err
	}
	if (flags & 0x01) != 0 {
		return c, errors.New(core.Tr("CONNECT Reserved 标志位必须为 0", "CONNECT Reserved flag bit must be 0"))
	}
	c.CleanSession = (flags & 0x02) != 0
	c.WillFlag = (flags & 0x04) != 0
	c.WillQoS = (flags >> 3) & 0x03
	c.WillRetain = (flags & 0x20) != 0
	c.HasPassword = (flags & 0x40) != 0
	c.HasUsername = (flags & 0x80) != 0
	if !c.WillFlag && (c.WillQoS != 0 || c.WillRetain) {
		return c, errors.New(core.Tr("Will Flag=0 时 Will QoS 与 Will Retain 必须为 0", "Will QoS and Will Retain must be 0 when Will Flag=0"))
	}
	if c.WillQoS == 3 {
		return c, errors.New(core.Tr("Will QoS 不可为 3", "Will QoS cannot be 3"))
	}
	if !c.HasUsername && c.HasPassword && lvl == ProtoLevel311 {
		return c, errors.New(core.Tr("MQTT v3.1.1 User Name Flag=0 时 Password Flag 必须为 0", "MQTT v3.1.1 Password Flag must be 0 when User Name Flag=0"))
	}
	if err := binary.Read(r, binary.BigEndian, &c.KeepAlive); err != nil {
		return c, err
	}
	if lvl == ProtoLevel50 {
		props, err := ReadProperties(r)
		if err != nil {
			return c, err
		}
		c.Props = props
	}
	cid, err := ReadUTF8(r)
	if err != nil {
		return c, fmt.Errorf(core.Tr("解析 ClientID 失败: %w", "Failed to parse ClientID: %w"), err)
	}
	c.ClientID = cid
	if c.WillFlag {
		if lvl == ProtoLevel50 {
			wp, err := ReadProperties(r)
			if err != nil {
				return c, err
			}
			c.WillProps = wp
		}
		wt, err := ReadUTF8(r)
		if err != nil {
			return c, err
		}
		if err := ValidateTopicName(wt); err != nil {
			return c, err
		}
		wp, err := ReadBinary(r)
		if err != nil {
			return c, err
		}
		c.WillTopic = wt
		c.WillPayload = wp
	}
	if c.HasUsername {
		u, err := ReadUTF8(r)
		if err != nil {
			return c, err
		}
		c.Username = u
	}
	if c.HasPassword {
		pw, err := ReadBinary(r)
		if err != nil {
			return c, err
		}
		c.Password = string(pw)
	}
	return c, nil
}

type ConnAckPacket struct {
	SessionPresent bool
	ReasonCode     byte
	Props          Properties
}

func EncodeConnAck(v5 bool, sessionPresent bool, reasonCode byte, props Properties) []byte {
	var buf bytes.Buffer
	var flags byte
	if sessionPresent {
		flags = 0x01
	}
	buf.WriteByte(flags)
	buf.WriteByte(reasonCode)
	if v5 {
		buf.Write(props.Encode())
	}
	return BuildPacket(PktCONNACK, 0x00, buf.Bytes())
}

func ParseConnAck(v5 bool, body []byte) (ConnAckPacket, error) {
	if len(body) < 2 {
		return ConnAckPacket{}, errors.New(core.Tr("CONNACK 长度不足", "CONNACK packet too short"))
	}
	p := ConnAckPacket{
		SessionPresent: (body[0] & 0x01) != 0,
		ReasonCode:     body[1],
	}
	if v5 && len(body) > 2 {
		props, err := ReadProperties(bytes.NewReader(body[2:]))
		if err != nil {
			return p, err
		}
		p.Props = props
	}
	return p, nil
}

// --- PUBLISH ---

type PublishPacket struct {
	DUP      bool
	QoS      byte
	Retain   bool
	Topic    string
	PacketID uint16
	Props    Properties
	Payload  []byte
}

func EncodePublish(v5 bool, p PublishPacket) []byte {
	var flags byte
	if p.DUP && p.QoS > 0 {
		flags |= 0x08
	}
	flags |= (p.QoS & 0x03) << 1
	if p.Retain {
		flags |= 0x01
	}
	var buf bytes.Buffer
	WriteUTF8(&buf, p.Topic)
	if p.QoS > 0 {
		_ = binary.Write(&buf, binary.BigEndian, p.PacketID)
	}
	if v5 {
		buf.Write(p.Props.Encode())
	}
	buf.Write(p.Payload)
	return BuildPacket(PktPUBLISH, flags, buf.Bytes())
}

func ParsePublish(v5 bool, flags byte, body []byte) (PublishPacket, error) {
	p := PublishPacket{
		DUP:    (flags & 0x08) != 0,
		QoS:    (flags >> 1) & 0x03,
		Retain: (flags & 0x01) != 0,
	}
	r := bytes.NewReader(body)
	topic, err := ReadUTF8(r)
	if err != nil {
		return p, err
	}
	p.Topic = topic
	if p.QoS > 0 {
		if err := binary.Read(r, binary.BigEndian, &p.PacketID); err != nil {
			return p, err
		}
		if p.PacketID == 0 {
			return p, errors.New(core.Tr("PUBLISH PacketID 不能为 0", "PUBLISH PacketID cannot be 0"))
		}
	}
	if v5 {
		props, err := ReadProperties(r)
		if err != nil {
			return p, err
		}
		p.Props = props
	}
	payload := make([]byte, r.Len())
	_, _ = io.ReadFull(r, payload)
	p.Payload = payload
	return p, nil
}

// --- PUBACK / PUBREC / PUBREL / PUBCOMP ---

func EncodePubAckLike(pktType byte, v5 bool, pktID uint16, reasonCode byte, reasonStr string) []byte {
	flags := byte(0x00)
	if pktType == PktPUBREL {
		flags = 0x02
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, pktID)
	if v5 && (reasonCode != 0 || reasonStr != "") {
		buf.WriteByte(reasonCode)
		if reasonStr != "" {
			buf.Write(Properties{ReasonString: reasonStr}.Encode())
		}
	}
	return BuildPacket(pktType, flags, buf.Bytes())
}

func ParsePubAckLike(v5 bool, body []byte) (uint16, byte, Properties, error) {
	if len(body) < 2 {
		return 0, 0, Properties{}, errors.New(core.Tr("PUBACK/REC/REL/COMP 长度不足", "PUBACK/REC/REL/COMP packet too short"))
	}
	id := binary.BigEndian.Uint16(body[0:2])
	var rc byte
	var props Properties
	if v5 && len(body) >= 3 {
		rc = body[2]
		if len(body) > 3 {
			var err error
			props, err = ReadProperties(bytes.NewReader(body[3:]))
			if err != nil {
				return id, rc, props, err
			}
		}
	}
	return id, rc, props, nil
}

// --- SUBSCRIBE / SUBACK ---

type SubItem struct {
	Filter            string
	QoS               byte
	NoLocal           bool
	RetainAsPublished bool
	RetainHandling    byte // 0, 1, 2
}

type SubscribePacket struct {
	PacketID uint16
	Props    Properties
	Items    []SubItem
}

func EncodeSubscribe(v5 bool, p SubscribePacket) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, p.PacketID)
	if v5 {
		buf.Write(p.Props.Encode())
	}
	for _, it := range p.Items {
		WriteUTF8(&buf, it.Filter)
		opts := it.QoS & 0x03
		if v5 {
			if it.NoLocal {
				opts |= 0x04
			}
			if it.RetainAsPublished {
				opts |= 0x08
			}
			opts |= (it.RetainHandling & 0x03) << 4
		}
		buf.WriteByte(opts)
	}
	return BuildPacket(PktSUBSCRIBE, 0x02, buf.Bytes())
}

func ParseSubscribe(v5 bool, body []byte) (SubscribePacket, error) {
	r := bytes.NewReader(body)
	var p SubscribePacket
	if err := binary.Read(r, binary.BigEndian, &p.PacketID); err != nil {
		return p, err
	}
	if p.PacketID == 0 {
		return p, errors.New(core.Tr("SUBSCRIBE PacketID 不能为 0", "SUBSCRIBE PacketID cannot be 0"))
	}
	if v5 {
		props, err := ReadProperties(r)
		if err != nil {
			return p, err
		}
		p.Props = props
	}
	for r.Len() > 0 {
		f, err := ReadUTF8(r)
		if err != nil {
			return p, err
		}
		opts, err := r.ReadByte()
		if err != nil {
			return p, err
		}
		if !v5 && (opts&0xFC) != 0 {
			return p, errors.New(core.Tr("v3.1.1 SUBSCRIBE 选项保留位必须为 0", "v3.1.1 SUBSCRIBE reserved option bits must be 0"))
		}
		qos := opts & 0x03
		if qos == 3 {
			return p, errors.New(core.Tr("SUBSCRIBE 请求 QoS 不可为 3", "SUBSCRIBE requested QoS cannot be 3"))
		}
		rh := (opts >> 4) & 0x03
		if v5 && rh == 3 {
			return p, errors.New(core.Tr("v5.0 Retain Handling 不可为 3", "v5.0 Retain Handling cannot be 3"))
		}
		p.Items = append(p.Items, SubItem{
			Filter:            f,
			QoS:               qos,
			NoLocal:           (opts & 0x04) != 0,
			RetainAsPublished: (opts & 0x08) != 0,
			RetainHandling:    rh,
		})
	}
	if len(p.Items) == 0 {
		return p, errors.New(core.Tr("SUBSCRIBE 必须至少包含 1 个主题过滤器", "SUBSCRIBE must contain at least 1 topic filter"))
	}
	return p, nil
}

func EncodeSubAck(v5 bool, pktID uint16, codes []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, pktID)
	if v5 {
		buf.WriteByte(0x00) // empty properties
	}
	buf.Write(codes)
	return BuildPacket(PktSUBACK, 0x00, buf.Bytes())
}

func ParseSubAck(v5 bool, body []byte) (uint16, []byte, error) {
	r := bytes.NewReader(body)
	var id uint16
	if err := binary.Read(r, binary.BigEndian, &id); err != nil {
		return 0, nil, err
	}
	if v5 {
		if _, err := ReadProperties(r); err != nil {
			return id, nil, err
		}
	}
	codes := make([]byte, r.Len())
	_, _ = io.ReadFull(r, codes)
	return id, codes, nil
}

// --- UNSUBSCRIBE / UNSUBACK ---

func EncodeUnsubscribe(v5 bool, pktID uint16, filters []string) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, pktID)
	if v5 {
		buf.WriteByte(0x00)
	}
	for _, f := range filters {
		WriteUTF8(&buf, f)
	}
	return BuildPacket(PktUNSUBSCRIBE, 0x02, buf.Bytes())
}

func ParseUnsubscribe(v5 bool, body []byte) (uint16, []string, error) {
	r := bytes.NewReader(body)
	var id uint16
	if err := binary.Read(r, binary.BigEndian, &id); err != nil {
		return 0, nil, err
	}
	if v5 {
		if _, err := ReadProperties(r); err != nil {
			return id, nil, err
		}
	}
	var filters []string
	for r.Len() > 0 {
		f, err := ReadUTF8(r)
		if err != nil {
			return id, nil, err
		}
		filters = append(filters, f)
	}
	if len(filters) == 0 {
		return id, nil, errors.New(core.Tr("UNSUBSCRIBE 必须至少包含 1 个主题过滤器", "UNSUBSCRIBE must contain at least 1 topic filter"))
	}
	return id, filters, nil
}

func EncodeUnsubAck(v5 bool, pktID uint16, codes []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, pktID)
	if v5 {
		buf.WriteByte(0x00)
		buf.Write(codes)
	}
	return BuildPacket(PktUNSUBACK, 0x00, buf.Bytes())
}

func ParseUnsubAck(v5 bool, body []byte) (uint16, []byte, error) {
	r := bytes.NewReader(body)
	var id uint16
	if err := binary.Read(r, binary.BigEndian, &id); err != nil {
		return 0, nil, err
	}
	if v5 {
		if _, err := ReadProperties(r); err != nil {
			return id, nil, err
		}
		codes := make([]byte, r.Len())
		_, _ = io.ReadFull(r, codes)
		return id, codes, nil
	}
	return id, nil, nil
}

// --- DISCONNECT ---

func EncodeDisconnect(v5 bool, reasonCode byte, reasonStr string) []byte {
	if !v5 {
		return BuildPacket(PktDISCONNECT, 0x00, nil)
	}
	var buf bytes.Buffer
	if reasonCode != 0 || reasonStr != "" {
		buf.WriteByte(reasonCode)
		if reasonStr != "" {
			buf.Write(Properties{ReasonString: reasonStr}.Encode())
		}
	}
	return BuildPacket(PktDISCONNECT, 0x00, buf.Bytes())
}

func ParseDisconnect(v5 bool, body []byte) (byte, Properties, error) {
	if !v5 || len(body) == 0 {
		return RCSuccess, Properties{}, nil
	}
	rc := body[0]
	var props Properties
	if len(body) > 1 {
		var err error
		props, err = ReadProperties(bytes.NewReader(body[1:]))
		if err != nil {
			return rc, props, err
		}
	}
	return rc, props, nil
}

func EncodePingReq() []byte  { return []byte{PktPINGREQ << 4, 0x00} }
func EncodePingResp() []byte { return []byte{PktPINGRESP << 4, 0x00} }
