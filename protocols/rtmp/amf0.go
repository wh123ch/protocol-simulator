package rtmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"

	"protosim/core"
)

// AMF0 type markers (Adobe AMF0 spec & Wireshark packet-rtmpt.c).
const (
	AMF0Number       byte = 0x00
	AMF0Boolean      byte = 0x01
	AMF0String       byte = 0x02
	AMF0Object       byte = 0x03
	AMF0MovieClip    byte = 0x04 // reserved
	AMF0Null         byte = 0x05
	AMF0Undefined    byte = 0x06
	AMF0Reference    byte = 0x07 // boundary
	AMF0ECMAArray    byte = 0x08
	AMF0ObjectEnd    byte = 0x09
	AMF0StrictArray  byte = 0x0A
	AMF0Date         byte = 0x0B
	AMF0LongString   byte = 0x0C
	AMF0Unsupported  byte = 0x0D
	AMF0RecordSet    byte = 0x0E // reserved
	AMF0XMLDocument  byte = 0x0F // boundary
	AMF0TypedObject  byte = 0x10 // boundary
	AMF0AVMPlus      byte = 0x11 // AMF3 switch boundary
	AMF0Int64        byte = 0x22 // Wireshark extension read-only
)

// Safety limits against malformed/adversarial AMF0 payloads (packet-rtmpt.c).
const (
	MaxAMFNesting    = 50
	MaxAMFIterations = 1000
	MaxAMFStringLen  = 1 << 20 // 1 MiB
	MaxAMFArrayLen   = 10000
)

// AMFUndefined represents AMF0 Undefined (0x06), distinct from Null (0x05 / nil).
type AMFUndefined struct{}

// AMFUnsupported represents AMF0 Unsupported (0x0D).
type AMFUnsupported struct{}

// AMFDate represents AMF0 Date (0x0B): UTC milliseconds since Unix epoch + S16 timezone.
// Encoders always write TZ=0x0000 per Adobe AMF0 spec.
type AMFDate struct {
	MS float64
	TZ int16
}

// AMFRef represents AMF0 Reference (0x07) index (boundary marker).
type AMFRef struct {
	Index uint16
}

// AMFXMLString represents AMF0 XML Document (0x0F).
type AMFXMLString string

// AMF3Switch represents AMF0 AVM+ (0x11) switch marker (stops deep decoding safely).
type AMF3Switch struct{}

// AMFProp is an ordered key/value pair inside an AMF0 Object, ECMA Array, or Typed Object.
type AMFProp struct {
	Key   string
	Value any
}

// AMFObject preserves property insertion order for deterministic encoding and UI inspection.
type AMFObject []AMFProp

// Get returns the first matching property value (exact key match).
func (o AMFObject) Get(key string) (any, bool) {
	for _, p := range o {
		if p.Key == key {
			return p.Value, true
		}
	}
	return nil, false
}

// GetString returns the string value for key, or "".
func (o AMFObject) GetString(key string) string {
	v, ok := o.Get(key)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// GetFloat returns the float64 value for key, or 0 and false.
func (o AMFObject) GetFloat(key string) (float64, bool) {
	v, ok := o.Get(key)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint32:
		return float64(n), true
	default:
		return 0, false
	}
}

// GetBool returns the bool value for key, or false and false.
func (o AMFObject) GetBool(key string) (bool, bool) {
	v, ok := o.Get(key)
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// ToMap converts AMFObject to a plain map.
func (o AMFObject) ToMap() map[string]any {
	m := make(map[string]any, len(o))
	for _, p := range o {
		m[p.Key] = p.Value
	}
	return m
}

// AMFECMAArray represents AMF0 ECMA Array (0x08).
// Decoding strictly stops at 0x00 0x00 0x09 regardless of the 32-bit count hint.
type AMFECMAArray []AMFProp

// Get returns the first matching property value.
func (a AMFECMAArray) Get(key string) (any, bool) {
	return AMFObject(a).Get(key)
}

// GetString returns the string value for key.
func (a AMFECMAArray) GetString(key string) string {
	return AMFObject(a).GetString(key)
}

// GetFloat returns the float64 value for key.
func (a AMFECMAArray) GetFloat(key string) (float64, bool) {
	return AMFObject(a).GetFloat(key)
}

// GetBool returns the bool value for key.
func (a AMFECMAArray) GetBool(key string) (bool, bool) {
	return AMFObject(a).GetBool(key)
}

// AMFStrictArray represents AMF0 Strict Array (0x0A), which has NO end marker.
type AMFStrictArray []any

// AMFTypedObject represents AMF0 Typed Object (0x10).
type AMFTypedObject struct {
	Class string
	Props AMFObject
}

// EncodeAMF0Values encodes one or more Go values sequentially in AMF0.
func EncodeAMF0Values(vals ...any) ([]byte, error) {
	var buf bytes.Buffer
	for _, v := range vals {
		if err := encodeAMF0Value(&buf, v, 0); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// EncodeAMF0Value encodes a single Go value in AMF0.
func EncodeAMF0Value(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeAMF0Value(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeAMF0ShortStr(buf *bytes.Buffer, s string) error {
	if len(s) > 0xFFFF {
		return fmt.Errorf(core.Tr("AMF0 短字符串超长: %d", "AMF0 short string too long: %d"), len(s))
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(s)))
	buf.Write(hdr[:])
	buf.WriteString(s)
	return nil
}

func writeAMF0PropsEnd(buf *bytes.Buffer, props []AMFProp, depth int) error {
	for _, p := range props {
		if err := writeAMF0ShortStr(buf, p.Key); err != nil {
			return err
		}
		if err := encodeAMF0Value(buf, p.Value, depth+1); err != nil {
			return err
		}
	}
	buf.Write([]byte{0x00, 0x00, AMF0ObjectEnd})
	return nil
}

func encodeAMF0Value(buf *bytes.Buffer, v any, depth int) error {
	if depth > MaxAMFNesting {
		return fmt.Errorf(core.Tr("AMF0 编码嵌套超过上限 %d", "AMF0 encode nesting exceeded limit %d"), MaxAMFNesting)
	}
	switch x := v.(type) {
	case nil:
		buf.WriteByte(AMF0Null)
	case AMFUndefined:
		buf.WriteByte(AMF0Undefined)
	case AMFUnsupported:
		buf.WriteByte(AMF0Unsupported)
	case bool:
		buf.WriteByte(AMF0Boolean)
		if x {
			buf.WriteByte(0x01)
		} else {
			buf.WriteByte(0x00)
		}
	case float64:
		var tmp [9]byte
		tmp[0] = AMF0Number
		binary.BigEndian.PutUint64(tmp[1:], math.Float64bits(x))
		buf.Write(tmp[:])
	case float32:
		return encodeAMF0Value(buf, float64(x), depth)
	case int:
		return encodeAMF0Value(buf, float64(x), depth)
	case int32:
		return encodeAMF0Value(buf, float64(x), depth)
	case int64:
		return encodeAMF0Value(buf, float64(x), depth)
	case uint:
		return encodeAMF0Value(buf, float64(x), depth)
	case uint32:
		return encodeAMF0Value(buf, float64(x), depth)
	case uint64:
		return encodeAMF0Value(buf, float64(x), depth)
	case string:
		if len(x) <= 0xFFFF {
			buf.WriteByte(AMF0String)
			return writeAMF0ShortStr(buf, x)
		}
		if len(x) > MaxAMFStringLen {
			return fmt.Errorf(core.Tr("AMF0 长字符串超限: %d", "AMF0 long string exceeded limit: %d"), len(x))
		}
		var hdr [5]byte
		hdr[0] = AMF0LongString
		binary.BigEndian.PutUint32(hdr[1:], uint32(len(x)))
		buf.Write(hdr[:])
		buf.WriteString(x)
	case AMFXMLString:
		if len(x) > MaxAMFStringLen {
			return fmt.Errorf(core.Tr("AMF0 XML 字符串超限: %d", "AMF0 XML string exceeded limit: %d"), len(x))
		}
		var hdr [5]byte
		hdr[0] = AMF0XMLDocument
		binary.BigEndian.PutUint32(hdr[1:], uint32(len(x)))
		buf.Write(hdr[:])
		buf.WriteString(string(x))
	case AMFDate:
		var tmp [11]byte
		tmp[0] = AMF0Date
		binary.BigEndian.PutUint64(tmp[1:9], math.Float64bits(x.MS))
		// Per Adobe AMF0 spec, timezone S16 is reserved and written as 0x0000.
		binary.BigEndian.PutUint16(tmp[9:11], 0)
		buf.Write(tmp[:])
	case AMFObject:
		buf.WriteByte(AMF0Object)
		return writeAMF0PropsEnd(buf, x, depth)
	case map[string]any:
		props := make([]AMFProp, 0, len(x))
		for k, val := range x {
			props = append(props, AMFProp{Key: k, Value: val})
		}
		buf.WriteByte(AMF0Object)
		return writeAMF0PropsEnd(buf, props, depth)
	case AMFECMAArray:
		var hdr [5]byte
		hdr[0] = AMF0ECMAArray
		binary.BigEndian.PutUint32(hdr[1:], uint32(len(x)))
		buf.Write(hdr[:])
		return writeAMF0PropsEnd(buf, x, depth)
	case AMFStrictArray:
		if len(x) > MaxAMFArrayLen {
			return fmt.Errorf(core.Tr("AMF0 严格数组超限: %d", "AMF0 strict array exceeded limit: %d"), len(x))
		}
		var hdr [5]byte
		hdr[0] = AMF0StrictArray
		binary.BigEndian.PutUint32(hdr[1:], uint32(len(x)))
		buf.Write(hdr[:])
		for _, elem := range x {
			if err := encodeAMF0Value(buf, elem, depth+1); err != nil {
				return err
			}
		}
	case []any:
		return encodeAMF0Value(buf, AMFStrictArray(x), depth)
	case AMFTypedObject:
		buf.WriteByte(AMF0TypedObject)
		if err := writeAMF0ShortStr(buf, x.Class); err != nil {
			return err
		}
		return writeAMF0PropsEnd(buf, x.Props, depth)
	default:
		return fmt.Errorf(core.Tr("不支持的 AMF0 编码类型: %T", "Unsupported AMF0 encode type: %T"), v)
	}
	return nil
}

// DecodeAMF0Values decodes all sequential AMF0 values from data.
// Stops safely if an AVM+ (AMF3 switch) marker is encountered.
func DecodeAMF0Values(data []byte) ([]any, error) {
	var out []any
	off := 0
	iters := 0
	for off < len(data) {
		iters++
		if iters > MaxAMFIterations {
			return out, fmt.Errorf(core.Tr("AMF0 顶层值数量超过上限 %d", "AMF0 top-level value count exceeded limit %d"), MaxAMFIterations)
		}
		val, n, err := decodeAMF0Value(data[off:], 0)
		if err != nil {
			return out, err
		}
		off += n
		out = append(out, val)
		if _, isSwitch := val.(AMF3Switch); isSwitch {
			break
		}
	}
	return out, nil
}

// DecodeAMF0Value decodes a single AMF0 value from the start of data.
func DecodeAMF0Value(data []byte) (any, int, error) {
	return decodeAMF0Value(data, 0)
}

func decodeAMF0Props(data []byte, depth int) ([]AMFProp, int, error) {
	off := 0
	var props []AMFProp
	for it := 0; it < MaxAMFIterations; it++ {
		if off+2 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 对象缺少结束符 00 00 09", "AMF0 object missing end marker 00 00 09"))
		}
		klen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if klen == 0 && off < len(data) && data[off] == AMF0ObjectEnd {
			return props, off + 1, nil
		}
		if off+klen > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 对象键名越界", "AMF0 object key out of bounds"))
		}
		key := string(data[off : off+klen])
		off += klen
		val, n, err := decodeAMF0Value(data[off:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		off += n
		props = append(props, AMFProp{Key: key, Value: val})
		if _, isSwitch := val.(AMF3Switch); isSwitch {
			return props, off, nil
		}
	}
	return nil, 0, fmt.Errorf(core.Tr("AMF0 对象属性数超过上限 %d", "AMF0 object property count exceeded limit %d"), MaxAMFIterations)
}

func decodeAMF0Value(data []byte, depth int) (any, int, error) {
	if depth > MaxAMFNesting {
		return nil, 0, fmt.Errorf(core.Tr("AMF0 解码嵌套超过上限 %d", "AMF0 decode nesting exceeded limit %d"), MaxAMFNesting)
	}
	if len(data) < 1 {
		return nil, 0, errors.New(core.Tr("AMF0 数据为空", "AMF0 data is empty"))
	}
	marker := data[0]
	off := 1
	switch marker {
	case AMF0Number:
		if off+8 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 Number 长度不足", "AMF0 Number truncated"))
		}
		bits := binary.BigEndian.Uint64(data[off : off+8])
		return math.Float64frombits(bits), off + 8, nil

	case AMF0Boolean:
		if off+1 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 Boolean 长度不足", "AMF0 Boolean truncated"))
		}
		return data[off] != 0, off + 1, nil

	case AMF0String:
		if off+2 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 String 长度字段不足", "AMF0 String length truncated"))
		}
		slen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if off+slen > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 String 内容越界", "AMF0 String payload out of bounds"))
		}
		return string(data[off : off+slen]), off + slen, nil

	case AMF0Object:
		props, n, err := decodeAMF0Props(data[off:], depth)
		if err != nil {
			return nil, 0, err
		}
		return AMFObject(props), off + n, nil

	case AMF0Null:
		return nil, off, nil

	case AMF0Undefined:
		return AMFUndefined{}, off, nil

	case AMF0Reference:
		if off+2 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 Reference 长度不足", "AMF0 Reference truncated"))
		}
		return AMFRef{Index: binary.BigEndian.Uint16(data[off : off+2])}, off + 2, nil

	case AMF0ECMAArray:
		if off+4 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 ECMA Array 长度字段不足", "AMF0 ECMA Array count truncated"))
		}
		// Count is only a hint; strictly read until 00 00 09 marker.
		off += 4
		props, n, err := decodeAMF0Props(data[off:], depth)
		if err != nil {
			return nil, 0, err
		}
		return AMFECMAArray(props), off + n, nil

	case AMF0ObjectEnd:
		return nil, 0, errors.New(core.Tr("意外的 AMF0 Object End 标记 (0x09)", "Unexpected AMF0 Object End marker (0x09)"))

	case AMF0StrictArray:
		if off+4 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 Strict Array 计数不足", "AMF0 Strict Array count truncated"))
		}
		count := binary.BigEndian.Uint32(data[off : off+4])
		off += 4
		if count > MaxAMFArrayLen || uint64(count) > uint64(len(data)-off) {
			return nil, 0, fmt.Errorf(core.Tr("AMF0 Strict Array 元素数量非法: %d", "AMF0 Strict Array invalid count: %d"), count)
		}
		arr := make(AMFStrictArray, 0, count)
		for i := uint32(0); i < count; i++ {
			elem, n, err := decodeAMF0Value(data[off:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			off += n
			arr = append(arr, elem)
			if _, isSwitch := elem.(AMF3Switch); isSwitch {
				break
			}
		}
		return arr, off, nil

	case AMF0Date:
		if off+10 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 Date 长度不足", "AMF0 Date truncated"))
		}
		ms := math.Float64frombits(binary.BigEndian.Uint64(data[off : off+8]))
		tz := int16(binary.BigEndian.Uint16(data[off+8 : off+10]))
		return AMFDate{MS: ms, TZ: tz}, off + 10, nil

	case AMF0LongString, AMF0XMLDocument:
		if off+4 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 LongString 长度字段不足", "AMF0 LongString length truncated"))
		}
		slen := binary.BigEndian.Uint32(data[off : off+4])
		off += 4
		if slen > MaxAMFStringLen || uint64(slen) > uint64(len(data)-off) {
			return nil, 0, fmt.Errorf(core.Tr("AMF0 LongString 长度非法或越界: %d", "AMF0 LongString invalid or out-of-bounds length: %d"), slen)
		}
		s := string(data[off : off+int(slen)])
		if marker == AMF0XMLDocument {
			return AMFXMLString(s), off + int(slen), nil
		}
		return s, off + int(slen), nil

	case AMF0Unsupported:
		return AMFUnsupported{}, off, nil

	case AMF0TypedObject:
		if off+2 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 TypedObject 类名长度不足", "AMF0 TypedObject class length truncated"))
		}
		clen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if off+clen > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 TypedObject 类名越界", "AMF0 TypedObject class name out of bounds"))
		}
		cls := string(data[off : off+clen])
		off += clen
		props, n, err := decodeAMF0Props(data[off:], depth)
		if err != nil {
			return nil, 0, err
		}
		return AMFTypedObject{Class: cls, Props: AMFObject(props)}, off + n, nil

	case AMF0AVMPlus:
		return AMF3Switch{}, off, nil

	case AMF0Int64:
		if off+8 > len(data) {
			return nil, 0, errors.New(core.Tr("AMF0 Int64 长度不足", "AMF0 Int64 truncated"))
		}
		return int64(binary.BigEndian.Uint64(data[off : off+8])), off + 8, nil

	default:
		return nil, 0, fmt.Errorf(core.Tr("未知或不支持的 AMF0 类型标记: 0x%02X", "Unknown or unsupported AMF0 marker: 0x%02X"), marker)
	}
}

// UnwrapAMF3Payload handles RTMP message types 15 (AMF3 Data) and 17 (AMF3 Command).
// Per Wireshark packet-rtmpt.c, a leading 0x00 byte indicates AMF0-encoded payload.
func UnwrapAMF3Payload(payload []byte) (vals []any, hadLeadingZero bool, err error) {
	if len(payload) == 0 {
		return nil, false, errors.New(core.Tr("AMF3 载荷为空", "AMF3 payload is empty"))
	}
	if payload[0] == 0x00 {
		vals, err = DecodeAMF0Values(payload[1:])
		return vals, true, err
	}
	return nil, false, errors.New(core.Tr("暂不支持纯 AMF3 载荷（首字节非 0x00）", "Pure AMF3 payload is not supported (first byte != 0x00)"))
}

// StripSetDataFrame removes leading "@setDataFrame" from Type 18 data messages
// so cached/relayed metadata starts directly with "onMetaData".
func StripSetDataFrame(vals []any) (eventName string, out []any, stripped bool) {
	if len(vals) == 0 {
		return "", vals, false
	}
	first, ok := vals[0].(string)
	if !ok {
		return "", vals, false
	}
	if strings.EqualFold(first, "@setDataFrame") && len(vals) >= 2 {
		out = vals[1:]
		ev, _ := out[0].(string)
		return ev, out, true
	}
	return first, vals, false
}

// FormatAMF0Short renders a concise single-line summary of an AMF0 value.
func FormatAMF0Short(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case AMFUndefined:
		return "undefined"
	case AMFUnsupported:
		return "unsupported"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		if math.Trunc(x) == x && math.Abs(x) < 1e12 {
			return fmt.Sprintf("%.0f", x)
		}
		return fmt.Sprintf("%g", x)
	case string:
		if len(x) > 48 {
			return fmt.Sprintf("%q(%dB)", x[:48]+"...", len(x))
		}
		return fmt.Sprintf("%q", x)
	case AMFObject:
		return fmt.Sprintf("Object{%d}", len(x))
	case AMFECMAArray:
		return fmt.Sprintf("ECMAArray{%d}", len(x))
	case AMFStrictArray:
		return fmt.Sprintf("Array[%d]", len(x))
	case AMFDate:
		return fmt.Sprintf("Date(%.0f)", x.MS)
	case AMFXMLString:
		return fmt.Sprintf("XML(%dB)", len(x))
	case AMFTypedObject:
		return fmt.Sprintf("TypedObject<%s>{%d}", x.Class, len(x.Props))
	case AMFRef:
		return fmt.Sprintf("Ref#%d", x.Index)
	case AMF3Switch:
		return "AMF3Switch(0x11)"
	case int64:
		return fmt.Sprintf("%d", x)
	default:
		return fmt.Sprintf("%v", x)
	}
}
