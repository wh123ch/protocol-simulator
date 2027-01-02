package vda5050

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

// MQTT 3.1.1 packet type constants (high nibble of fixed header byte 0).
const (
	pktCONNECT     byte = 0x10
	pktCONNACK     byte = 0x20
	pktPUBLISH     byte = 0x30
	pktPUBACK      byte = 0x40
	pktPUBREC      byte = 0x50
	pktPUBREL      byte = 0x62
	pktPUBCOMP     byte = 0x70
	pktSUBSCRIBE   byte = 0x82
	pktSUBACK      byte = 0x90
	pktUNSUBSCRIBE byte = 0xA2
	pktUNSUBACK    byte = 0xB0
	pktPINGREQ     byte = 0xC0
	pktPINGRESP    byte = 0xD0
	pktDISCONNECT  byte = 0xE0

	maxMQTTPacketBytes = 4 * 1024 * 1024 // 4 MiB safety cap
)

// ConnectPacket holds decoded MQTT 3.1.1 CONNECT fields.
type ConnectPacket struct {
	ProtocolName  string
	ProtocolLevel byte
	CleanSession  bool
	WillFlag      bool
	WillQoS       byte
	WillRetain    bool
	PasswordFlag  bool
	UsernameFlag  bool
	KeepAlive     uint16
	ClientID      string
	WillTopic     string
	WillMessage   []byte
	Username      string
	Password      string
	PasswordStart int // byte offset inside body
	PasswordLen   int // byte length inside body
}

// SubFilter holds a single topic filter + requested QoS inside SUBSCRIBE.
type SubFilter struct {
	Filter string
	QoS    byte
}

func putMQTTString(dst []byte, s string) []byte {
	var ln [2]byte
	binary.BigEndian.PutUint16(ln[:], uint16(len(s)))
	dst = append(dst, ln[:]...)
	return append(dst, s...)
}

func putMQTTBytes(dst []byte, b []byte) []byte {
	var ln [2]byte
	binary.BigEndian.PutUint16(ln[:], uint16(len(b)))
	dst = append(dst, ln[:]...)
	return append(dst, b...)
}

func readMQTTString(b []byte, pos int) (string, int, error) {
	if pos+2 > len(b) {
		return "", pos, errors.New(core.Tr("MQTT 字符串长度越界", "MQTT string length out of bounds"))
	}
	n := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+n > len(b) {
		return "", pos, errors.New(core.Tr("MQTT 字符串内容截断", "MQTT string truncated"))
	}
	return string(b[pos : pos+n]), pos + n, nil
}

func readMQTTBytes(b []byte, pos int) ([]byte, int, int, error) {
	if pos+2 > len(b) {
		return nil, pos, 0, errors.New(core.Tr("MQTT 字节串长度越界", "MQTT byte string length out of bounds"))
	}
	n := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+n > len(b) {
		return nil, pos, 0, errors.New(core.Tr("MQTT 字节串内容截断", "MQTT byte string truncated"))
	}
	out := make([]byte, n)
	copy(out, b[pos:pos+n])
	return out, pos + n, pos, nil
}

// EncodePacket encodes fixed header byte, variable remaining length, and body.
func EncodePacket(hdr byte, body []byte) []byte {
	var remBuf [4]byte
	remLen := 0
	rem := len(body)
	for {
		b := byte(rem % 128)
		rem /= 128
		if rem > 0 {
			b |= 0x80
		}
		remBuf[remLen] = b
		remLen++
		if rem == 0 {
			break
		}
	}
	out := make([]byte, 0, 1+remLen+len(body))
	out = append(out, hdr)
	out = append(out, remBuf[:remLen]...)
	return append(out, body...)
}

// ReadPacket strictly reads one complete MQTT 3.1.1 packet using io.ReadFull.
// It handles arbitrary TCP coalescing and 1-byte fragmentation cleanly.
func ReadPacket(r io.Reader, maxBytes int) (hdr byte, body []byte, raw []byte, err error) {
	if maxBytes <= 0 {
		maxBytes = maxMQTTPacketBytes
	}
	var h [1]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, nil, err
	}
	hdr = h[0]
	var remBytes [4]byte
	remCount := 0
	mult := 1
	remVal := 0
	for {
		if remCount >= 4 {
			return 0, nil, nil, errors.New(core.Tr("MQTT 剩余长度超过 4 字节", "MQTT remaining length exceeds 4 bytes"))
		}
		var db [1]byte
		if _, err = io.ReadFull(r, db[:]); err != nil {
			return 0, nil, nil, err
		}
		remBytes[remCount] = db[0]
		remCount++
		remVal += int(db[0]&0x7F) * mult
		if db[0]&0x80 == 0 {
			break
		}
		mult *= 128
	}
	if remVal > maxBytes {
		return 0, nil, nil, fmt.Errorf(core.Tr("MQTT 报文长度 %d 超过上限 %d", "MQTT packet length %d exceeds limit %d"), remVal, maxBytes)
	}
	body = make([]byte, remVal)
	if remVal > 0 {
		if _, err = io.ReadFull(r, body); err != nil {
			return 0, nil, nil, err
		}
	}
	raw = make([]byte, 0, 1+remCount+remVal)
	raw = append(raw, hdr)
	raw = append(raw, remBytes[:remCount]...)
	raw = append(raw, body...)
	return hdr, body, raw, nil
}

// EncodeConnect builds an MQTT 3.1.1 CONNECT packet.
func EncodeConnect(p ConnectPacket) []byte {
	var body []byte
	body = putMQTTString(body, "MQTT")
	body = append(body, 0x04) // MQTT 3.1.1
	var flags byte
	if p.CleanSession {
		flags |= 0x02
	}
	if p.WillFlag {
		flags |= 0x04
		flags |= (p.WillQoS & 0x03) << 3
		if p.WillRetain {
			flags |= 0x20
		}
	}
	if p.PasswordFlag || p.Password != "" {
		flags |= 0x40
	}
	if p.UsernameFlag || p.Username != "" {
		flags |= 0x80
	}
	body = append(body, flags)
	var ka [2]byte
	binary.BigEndian.PutUint16(ka[:], p.KeepAlive)
	body = append(body, ka[:]...)
	body = putMQTTString(body, p.ClientID)
	if p.WillFlag {
		body = putMQTTString(body, p.WillTopic)
		body = putMQTTBytes(body, p.WillMessage)
	}
	if flags&0x80 != 0 {
		body = putMQTTString(body, p.Username)
	}
	if flags&0x40 != 0 {
		body = putMQTTString(body, p.Password)
	}
	return EncodePacket(pktCONNECT, body)
}

// DecodeConnect parses an MQTT 3.1.1 CONNECT body.
func DecodeConnect(body []byte) (ConnectPacket, error) {
	var p ConnectPacket
	protoName, pos, err := readMQTTString(body, 0)
	if err != nil {
		return p, err
	}
	if pos+4 > len(body) {
		return p, errors.New(core.Tr("MQTT CONNECT 头部截断", "MQTT CONNECT header truncated"))
	}
	p.ProtocolName = protoName
	p.ProtocolLevel = body[pos]
	flags := body[pos+1]
	p.CleanSession = flags&0x02 != 0
	p.WillFlag = flags&0x04 != 0
	p.WillQoS = (flags >> 3) & 0x03
	p.WillRetain = flags&0x20 != 0
	p.PasswordFlag = flags&0x40 != 0
	p.UsernameFlag = flags&0x80 != 0
	p.KeepAlive = binary.BigEndian.Uint16(body[pos+2 : pos+4])
	pos += 4

	if p.ProtocolName != "MQTT" || p.ProtocolLevel != 4 {
		return p, fmt.Errorf(core.Tr("不支持的 MQTT 协议: %s v%d (需 MQTT 3.1.1)", "Unsupported MQTT protocol: %s v%d (requires MQTT 3.1.1)"), p.ProtocolName, p.ProtocolLevel)
	}
	p.ClientID, pos, err = readMQTTString(body, pos)
	if err != nil {
		return p, err
	}
	if p.WillFlag {
		p.WillTopic, pos, err = readMQTTString(body, pos)
		if err != nil {
			return p, err
		}
		var wm []byte
		wm, pos, _, err = readMQTTBytes(body, pos)
		if err != nil {
			return p, err
		}
		p.WillMessage = wm
	}
	if p.UsernameFlag {
		p.Username, pos, err = readMQTTString(body, pos)
		if err != nil {
			return p, err
		}
	}
	if p.PasswordFlag {
		pwBytes, nextPos, pwStart, perr := readMQTTBytes(body, pos)
		if perr != nil {
			return p, perr
		}
		p.Password = string(pwBytes)
		p.PasswordStart = pwStart
		p.PasswordLen = len(pwBytes)
		pos = nextPos
	}
	return p, nil
}

// RedactConnectRaw returns a copy of raw CONNECT bytes with password bytes replaced by '*'.
func RedactConnectRaw(hdr byte, body []byte) []byte {
	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)
	if p, err := DecodeConnect(bodyCopy); err == nil && p.PasswordFlag && p.PasswordLen > 0 {
		end := p.PasswordStart + p.PasswordLen
		if p.PasswordStart >= 0 && end <= len(bodyCopy) {
			for i := p.PasswordStart; i < end; i++ {
				bodyCopy[i] = '*'
			}
		}
	}
	return EncodePacket(hdr, bodyCopy)
}

func EncodeConnack(sessionPresent bool, returnCode byte) []byte {
	var sp byte
	if sessionPresent {
		sp = 1
	}
	return []byte{pktCONNACK, 0x02, sp, returnCode}
}

func ConnackCodeText(rc byte) string {
	switch rc {
	case 0:
		return core.Tr("0x00 连接已接受", "0x00 Connection Accepted")
	case 1:
		return core.Tr("0x01 不支持的协议版本", "0x01 Unacceptable Protocol Version")
	case 2:
		return core.Tr("0x02 客户端 ID 被拒绝", "0x02 Identifier Rejected")
	case 3:
		return core.Tr("0x03 服务端不可用", "0x03 Server Unavailable")
	case 4:
		return core.Tr("0x04 用户名或密码错误", "0x04 Bad User Name or Password")
	case 5:
		return core.Tr("0x05 未授权", "0x05 Not Authorized")
	default:
		return fmt.Sprintf(core.Tr("0x%02X 未知返回码", "0x%02X Unknown Return Code"), rc)
	}
}

func EncodePublish(topic string, payload []byte, qos byte, retain, dup bool, pktID uint16) []byte {
	hdr := pktPUBLISH
	if dup {
		hdr |= 0x08
	}
	hdr |= (qos & 0x03) << 1
	if retain {
		hdr |= 0x01
	}
	body := putMQTTString(nil, topic)
	if qos > 0 {
		var idb [2]byte
		binary.BigEndian.PutUint16(idb[:], pktID)
		body = append(body, idb[:]...)
	}
	body = append(body, payload...)
	return EncodePacket(hdr, body)
}

func DecodePublish(hdr byte, body []byte) (topic string, payload []byte, qos byte, retain, dup bool, pktID *uint16, err error) {
	dup = hdr&0x08 != 0
	qos = (hdr >> 1) & 0x03
	retain = hdr&0x01 != 0
	if qos > 2 {
		return "", nil, qos, retain, dup, nil, errors.New(core.Tr("非法 MQTT QoS=3", "Invalid MQTT QoS=3"))
	}
	var pos int
	topic, pos, err = readMQTTString(body, 0)
	if err != nil {
		return "", nil, qos, retain, dup, nil, err
	}
	if qos > 0 {
		if pos+2 > len(body) {
			return "", nil, qos, retain, dup, nil, errors.New(core.Tr("MQTT PUBLISH 缺少 PacketID", "MQTT PUBLISH missing PacketID"))
		}
		id := binary.BigEndian.Uint16(body[pos : pos+2])
		pktID = &id
		pos += 2
	}
	out := make([]byte, len(body)-pos)
	copy(out, body[pos:])
	return topic, out, qos, retain, dup, pktID, nil
}

func EncodePacketID(pktType byte, pktID uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], pktID)
	return []byte{pktType, 0x02, b[0], b[1]}
}

func DecodePacketID(body []byte) (uint16, error) {
	if len(body) < 2 {
		return 0, errors.New(core.Tr("MQTT PacketID 过短", "MQTT PacketID too short"))
	}
	return binary.BigEndian.Uint16(body[:2]), nil
}

func EncodeSubscribe(pktID uint16, filters []SubFilter) []byte {
	var body [2]byte
	binary.BigEndian.PutUint16(body[:], pktID)
	buf := append([]byte(nil), body[:]...)
	for _, f := range filters {
		buf = putMQTTString(buf, f.Filter)
		buf = append(buf, f.QoS&0x03)
	}
	return EncodePacket(pktSUBSCRIBE, buf)
}

func DecodeSubscribe(body []byte) (uint16, []SubFilter, error) {
	if len(body) < 5 {
		return 0, nil, errors.New(core.Tr("MQTT SUBSCRIBE 过短", "MQTT SUBSCRIBE too short"))
	}
	pktID := binary.BigEndian.Uint16(body[:2])
	pos := 2
	var out []SubFilter
	for pos < len(body) {
		f, nextPos, err := readMQTTString(body, pos)
		if err != nil {
			return 0, nil, err
		}
		if nextPos >= len(body) {
			return 0, nil, errors.New(core.Tr("MQTT SUBSCRIBE 缺少 QoS", "MQTT SUBSCRIBE missing QoS"))
		}
		qos := body[nextPos]
		pos = nextPos + 1
		out = append(out, SubFilter{Filter: f, QoS: qos})
	}
	if len(out) == 0 {
		return 0, nil, errors.New(core.Tr("MQTT SUBSCRIBE 主题列表为空", "MQTT SUBSCRIBE empty filter list"))
	}
	return pktID, out, nil
}

func EncodeSuback(pktID uint16, codes []byte) []byte {
	var idb [2]byte
	binary.BigEndian.PutUint16(idb[:], pktID)
	body := append(append([]byte(nil), idb[:]...), codes...)
	return EncodePacket(pktSUBACK, body)
}

func EncodeUnsubscribe(pktID uint16, filters []string) []byte {
	var idb [2]byte
	binary.BigEndian.PutUint16(idb[:], pktID)
	buf := append([]byte(nil), idb[:]...)
	for _, f := range filters {
		buf = putMQTTString(buf, f)
	}
	return EncodePacket(pktUNSUBSCRIBE, buf)
}

func DecodeUnsubscribe(body []byte) (uint16, []string, error) {
	if len(body) < 4 {
		return 0, nil, errors.New(core.Tr("MQTT UNSUBSCRIBE 过短", "MQTT UNSUBSCRIBE too short"))
	}
	pktID := binary.BigEndian.Uint16(body[:2])
	pos := 2
	var out []string
	for pos < len(body) {
		f, nextPos, err := readMQTTString(body, pos)
		if err != nil {
			return 0, nil, err
		}
		pos = nextPos
		out = append(out, f)
	}
	return pktID, out, nil
}

// PacketTypeName returns the MQTT 3.1.1 control packet name.
func PacketTypeName(hdr byte) string {
	switch hdr & 0xF0 {
	case 0x10:
		return "CONNECT"
	case 0x20:
		return "CONNACK"
	case 0x30:
		return "PUBLISH"
	case 0x40:
		return "PUBACK"
	case 0x50:
		return "PUBREC"
	case 0x60:
		return "PUBREL"
	case 0x70:
		return "PUBCOMP"
	case 0x80:
		return "SUBSCRIBE"
	case 0x90:
		return "SUBACK"
	case 0xA0:
		return "UNSUBSCRIBE"
	case 0xB0:
		return "UNSUBACK"
	case 0xC0:
		return "PINGREQ"
	case 0xD0:
		return "PINGRESP"
	case 0xE0:
		return "DISCONNECT"
	default:
		return fmt.Sprintf("UNKNOWN(0x%X)", hdr>>4)
	}
}

// TopicMatch matches an MQTT 3.1.1 subscription filter (+ / # wildcards) against a topic.
func TopicMatch(filter, topic string) bool {
	if strings.HasPrefix(topic, "$") && (filter == "#" || strings.HasPrefix(filter, "+")) {
		return false
	}
	if filter == topic {
		return true
	}
	fp := strings.Split(filter, "/")
	tp := strings.Split(topic, "/")
	for i := 0; i < len(fp); i++ {
		if fp[i] == "#" {
			return true
		}
		if i >= len(tp) {
			return false
		}
		if fp[i] != "+" && fp[i] != tp[i] {
			return false
		}
	}
	return len(fp) == len(tp)
}
