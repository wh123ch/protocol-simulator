package sparkplugb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"protosim/core"
)

const DefaultPort = 1883

// Sparkplug B DataType numbers (Eclipse Sparkplug 3.0.0 protobuf).
const (
	TypeInt8    uint32 = 1
	TypeInt16   uint32 = 2
	TypeInt32   uint32 = 3
	TypeInt64   uint32 = 4
	TypeUInt8   uint32 = 5
	TypeUInt16  uint32 = 6
	TypeUInt32  uint32 = 7
	TypeUInt64  uint32 = 8
	TypeFloat   uint32 = 9
	TypeDouble  uint32 = 10
	TypeBoolean uint32 = 11
	TypeString  uint32 = 12
)

type Metric struct {
	Name      string `json:"name"`
	Alias     uint64 `json:"alias,omitempty"`
	Timestamp uint64 `json:"timestamp"`
	DataType  uint32 `json:"dataType"`
	Value     string `json:"value"`
}

type Payload struct {
	Timestamp uint64   `json:"timestamp"`
	Seq       uint64   `json:"seq"`
	Metrics   []Metric `json:"metrics"`
}

// --- Minimal Protobuf wire codec (100% Sparkplug 3.0.0 Payload compatible) ---

func putVarint(dst []byte, v uint64) []byte {
	var b [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(b[:], v)
	return append(dst, b[:n]...)
}

func putTag(dst []byte, field uint32, wire byte) []byte {
	return putVarint(dst, uint64(field<<3)|uint64(wire))
}

func putBytes(dst []byte, field uint32, data []byte) []byte {
	dst = putTag(dst, field, 2)
	dst = putVarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func EncodePayload(p Payload) []byte {
	var out []byte
	if p.Timestamp > 0 {
		out = putTag(out, 1, 0)
		out = putVarint(out, p.Timestamp)
	}
	for _, m := range p.Metrics {
		out = putBytes(out, 2, encodeMetric(m))
	}
	out = putTag(out, 3, 0)
	out = putVarint(out, p.Seq)
	return out
}

func encodeMetric(m Metric) []byte {
	var out []byte
	if m.Name != "" {
		out = putBytes(out, 1, []byte(m.Name))
	}
	if m.Alias > 0 {
		out = putTag(out, 2, 0)
		out = putVarint(out, m.Alias)
	}
	if m.Timestamp > 0 {
		out = putTag(out, 3, 0)
		out = putVarint(out, m.Timestamp)
	}
	out = putTag(out, 4, 0)
	out = putVarint(out, uint64(m.DataType))
	switch m.DataType {
	case TypeInt8, TypeInt16, TypeInt32, TypeUInt8, TypeUInt16, TypeUInt32:
		var v uint64
		fmt.Sscanf(m.Value, "%d", &v)
		out = putTag(out, 10, 0) // int_value
		out = putVarint(out, v)
	case TypeInt64, TypeUInt64:
		var v uint64
		fmt.Sscanf(m.Value, "%d", &v)
		out = putTag(out, 11, 0) // long_value
		out = putVarint(out, v)
	case TypeFloat:
		var f float64
		fmt.Sscanf(m.Value, "%f", &f)
		out = putTag(out, 12, 5) // float_value (fixed32)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(f)))
		out = append(out, b[:]...)
	case TypeDouble:
		var f float64
		fmt.Sscanf(m.Value, "%f", &f)
		out = putTag(out, 13, 1) // double_value (fixed64)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(f))
		out = append(out, b[:]...)
	case TypeBoolean:
		v := uint64(0)
		if strings.EqualFold(m.Value, "true") || m.Value == "1" {
			v = 1
		}
		out = putTag(out, 14, 0) // boolean_value
		out = putVarint(out, v)
	default:
		out = putBytes(out, 15, []byte(m.Value)) // string_value
	}
	return out
}

func DecodePayload(raw []byte) (Payload, error) {
	var p Payload
	pos := 0
	for pos < len(raw) {
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return p, errors.New(core.Tr("protobuf varint 解析失败", "Failed to decode protobuf varint"))
		}
		pos += n
		field, wire := uint32(tag>>3), byte(tag&0x07)
		switch wire {
		case 0:
			v, m := binary.Uvarint(raw[pos:])
			if m <= 0 {
				return p, errors.New(core.Tr("protobuf varint 值截断", "protobuf varint value truncated"))
			}
			pos += m
			if field == 1 {
				p.Timestamp = v
			} else if field == 3 {
				p.Seq = v
			}
		case 2:
			ln, m := binary.Uvarint(raw[pos:])
			if m <= 0 || pos+m+int(ln) > len(raw) {
				return p, errors.New(core.Tr("protobuf bytes 截断", "protobuf bytes truncated"))
			}
			pos += m
			chunk := raw[pos : pos+int(ln)]
			pos += int(ln)
			if field == 2 {
				if met, err := decodeMetric(chunk); err == nil {
					p.Metrics = append(p.Metrics, met)
				}
			}
		case 5:
			pos += 4
		case 1:
			pos += 8
		default:
			return p, fmt.Errorf(core.Tr("未知 protobuf wire=%d", "Unknown protobuf wire=%d"), wire)
		}
	}
	return p, nil
}

func decodeMetric(raw []byte) (Metric, error) {
	var m Metric
	pos := 0
	for pos < len(raw) {
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return m, errors.New(core.Tr("metric varint 错", "Invalid metric varint"))
		}
		pos += n
		field, wire := uint32(tag>>3), byte(tag&0x07)
		switch wire {
		case 0:
			v, k := binary.Uvarint(raw[pos:])
			if k <= 0 {
				return m, errors.New(core.Tr("metric varint 值截断", "metric varint value truncated"))
			}
			pos += k
			switch field {
			case 2:
				m.Alias = v
			case 3:
				m.Timestamp = v
			case 4:
				m.DataType = uint32(v)
			case 10, 11:
				m.Value = fmt.Sprintf("%d", v)
			case 14:
				if v != 0 {
					m.Value = "true"
				} else {
					m.Value = "false"
				}
			}
		case 2:
			ln, k := binary.Uvarint(raw[pos:])
			if k <= 0 || pos+k+int(ln) > len(raw) {
				return m, errors.New(core.Tr("metric bytes 截断", "metric bytes truncated"))
			}
			pos += k
			chunk := raw[pos : pos+int(ln)]
			pos += int(ln)
			if field == 1 {
				m.Name = string(chunk)
			} else if field == 15 {
				m.Value = string(chunk)
			}
		case 5:
			if pos+4 > len(raw) {
				return m, errors.New(core.Tr("float 截断", "float truncated"))
			}
			if field == 12 {
				m.Value = fmt.Sprintf("%.3f", math.Float32frombits(binary.LittleEndian.Uint32(raw[pos:pos+4])))
			}
			pos += 4
		case 1:
			if pos+8 > len(raw) {
				return m, errors.New(core.Tr("double 截断", "double truncated"))
			}
			if field == 13 {
				m.Value = fmt.Sprintf("%.4f", math.Float64frombits(binary.LittleEndian.Uint64(raw[pos:pos+8])))
			}
			pos += 8
		}
	}
	return m, nil
}

// --- Minimal MQTT 3.1.1 packet codec ---

const (
	mqttCONNECT     byte = 0x10
	mqttCONNACK     byte = 0x20
	mqttPUBLISH     byte = 0x30
	mqttSUBSCRIBE   byte = 0x82
	mqttSUBACK      byte = 0x90
	mqttPINGREQ     byte = 0xC0
	mqttPINGRESP    byte = 0xD0
	mqttDISCONNECT  byte = 0xE0
)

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

func encodeMQTTPacket(hdr byte, body []byte) []byte {
	out := []byte{hdr}
	rem := len(body)
	for {
		b := byte(rem % 128)
		rem /= 128
		if rem > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if rem == 0 {
			break
		}
	}
	return append(out, body...)
}

func readMQTTPacket(r io.Reader) (hdr byte, body []byte, err error) {
	var h [1]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	hdr = h[0]
	mult := 1
	val := 0
	for i := 0; i < 4; i++ {
		var db [1]byte
		if _, err = io.ReadFull(r, db[:]); err != nil {
			return 0, nil, err
		}
		val += int(db[0]&0x7F) * mult
		if db[0]&0x80 == 0 {
			break
		}
		mult *= 128
	}
	body = make([]byte, val)
	if val > 0 {
		if _, err = io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
	}
	return hdr, body, nil
}

func buildPublish(topic string, payload []byte, retain bool) []byte {
	hdr := mqttPUBLISH
	if retain {
		hdr |= 0x01
	}
	body := putMQTTString(nil, topic)
	body = append(body, payload...)
	return encodeMQTTPacket(hdr, body)
}

func parsePublish(body []byte, qos byte) (topic string, payload []byte, err error) {
	if len(body) < 2 {
		return "", nil, errors.New(core.Tr("PUBLISH 过短", "PUBLISH too short"))
	}
	tLen := int(binary.BigEndian.Uint16(body[:2]))
	if 2+tLen > len(body) {
		return "", nil, errors.New(core.Tr("PUBLISH topic 截断", "PUBLISH topic truncated"))
	}
	topic = string(body[2 : 2+tLen])
	pos := 2 + tLen
	if qos > 0 {
		pos += 2 // skip packet ID
	}
	if pos > len(body) {
		return "", nil, errors.New(core.Tr("PUBLISH payload 截断", "PUBLISH payload truncated"))
	}
	return topic, body[pos:], nil
}

func mqttTopicMatch(filter, topic string) bool {
	if filter == "#" || filter == topic {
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
