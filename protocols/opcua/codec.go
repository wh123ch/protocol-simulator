package opcua

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// Windows FILETIME epoch delta: 100ns ticks between 1601-01-01 and 1970-01-01.
const filetimeEpochDelta int64 = 116444736000000000

func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 256 {
		b = b[:256]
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

// NodeID represents an OPC UA NodeId (Numeric, String, Guid, or ByteString).
type NodeID struct {
	Namespace uint16
	Kind      byte // 0=Numeric, 1=String, 2=Guid, 3=ByteString
	Num       uint32
	Str       string
	Bytes     []byte
}

func NumericNodeID(ns uint16, id uint32) NodeID {
	return NodeID{Namespace: ns, Kind: 0, Num: id}
}

func StringNodeID(ns uint16, s string) NodeID {
	return NodeID{Namespace: ns, Kind: 1, Str: s}
}

func (n NodeID) IsNull() bool {
	return n.Namespace == 0 && n.Kind == 0 && n.Num == 0
}

func (n NodeID) String() string {
	prefix := ""
	if n.Namespace != 0 {
		prefix = fmt.Sprintf("ns=%d;", n.Namespace)
	}
	switch n.Kind {
	case 0:
		return fmt.Sprintf("%si=%d", prefix, n.Num)
	case 1:
		return fmt.Sprintf("%ss=%s", prefix, n.Str)
	case 2:
		return fmt.Sprintf("%sg=%s", prefix, FormatHex(n.Bytes))
	case 3:
		return fmt.Sprintf("%sb=%s", prefix, FormatHex(n.Bytes))
	default:
		return "i=0"
	}
}

func ParseNodeID(raw string) (NodeID, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return NodeID{}, errors.New(core.Tr("NodeId 不能为空", "NodeId cannot be empty"))
	}
	ns := uint16(0)
	rest := s
	if strings.HasPrefix(strings.ToLower(rest), "ns=") {
		semi := strings.IndexByte(rest, ';')
		if semi < 0 {
			return NodeID{}, fmt.Errorf(core.Tr("无效 NodeId: %s", "Invalid NodeId: %s"), raw)
		}
		v, err := strconv.ParseUint(rest[3:semi], 10, 16)
		if err != nil {
			return NodeID{}, fmt.Errorf(core.Tr("无效 Namespace: %s", "Invalid Namespace: %s"), raw)
		}
		ns = uint16(v)
		rest = rest[semi+1:]
	}
	if strings.HasPrefix(rest, "i=") {
		v, err := strconv.ParseUint(rest[2:], 10, 32)
		if err != nil {
			return NodeID{}, fmt.Errorf(core.Tr("无效数字 NodeId: %s", "Invalid numeric NodeId: %s"), raw)
		}
		return NumericNodeID(ns, uint32(v)), nil
	}
	if strings.HasPrefix(rest, "s=") {
		return StringNodeID(ns, rest[2:]), nil
	}
	if n, err := strconv.ParseUint(rest, 10, 32); err == nil {
		return NumericNodeID(ns, uint32(n)), nil
	}
	return StringNodeID(ns, rest), nil
}

// QualifiedName represents OPC UA QualifiedName.
type QualifiedName struct {
	Namespace uint16
	Name      string
}

func (q QualifiedName) String() string {
	if q.Namespace == 0 {
		return q.Name
	}
	return fmt.Sprintf("%d:%s", q.Namespace, q.Name)
}

// LocalizedText represents OPC UA LocalizedText.
type LocalizedText struct {
	Locale string
	Text   string
}

// ExtensionObject represents OPC UA ExtensionObject (encoding 0=None, 1=ByteString).
type ExtensionObject struct {
	TypeID   NodeID
	Encoding byte
	Body     []byte
}

// Variant represents an OPC UA scalar or 1D array value.
type Variant struct {
	Type  byte // TypeBoolean..TypeDiagnosticInfo (0 = Null)
	Array bool
	Value any
}

func (v Variant) Display() string {
	if v.Type == 0 || v.Value == nil {
		return "null"
	}
	if b, ok := v.Value.([]byte); ok && v.Type == TypeByteString {
		return FormatHex(b)
	}
	if t, ok := v.Value.(time.Time); ok {
		return t.Format(time.RFC3339Nano)
	}
	return fmt.Sprintf("%v", v.Value)
}

func DataTypeNameToID(name string) byte {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "boolean", "bool":
		return TypeBoolean
	case "sbyte":
		return TypeSByte
	case "byte":
		return TypeByte
	case "int16":
		return TypeInt16
	case "uint16":
		return TypeUInt16
	case "int32", "int":
		return TypeInt32
	case "uint32", "uint":
		return TypeUInt32
	case "int64":
		return TypeInt64
	case "uint64":
		return TypeUInt64
	case "float":
		return TypeFloat
	case "double":
		return TypeDouble
	case "string":
		return TypeString
	case "datetime":
		return TypeDateTime
	default:
		return TypeString
	}
}

func DataTypeIDToName(t byte) string {
	switch t {
	case TypeBoolean:
		return "Boolean"
	case TypeSByte:
		return "SByte"
	case TypeByte:
		return "Byte"
	case TypeInt16:
		return "Int16"
	case TypeUInt16:
		return "UInt16"
	case TypeInt32:
		return "Int32"
	case TypeUInt32:
		return "UInt32"
	case TypeInt64:
		return "Int64"
	case TypeUInt64:
		return "UInt64"
	case TypeFloat:
		return "Float"
	case TypeDouble:
		return "Double"
	case TypeString:
		return "String"
	case TypeDateTime:
		return "DateTime"
	case TypeByteString:
		return "ByteString"
	case TypeNodeId:
		return "NodeId"
	case TypeStatusCode:
		return "StatusCode"
	case TypeQualifiedName:
		return "QualifiedName"
	case TypeLocalizedText:
		return "LocalizedText"
	default:
		return fmt.Sprintf("Type(%d)", t)
	}
}

func ParseVariantString(dataTypeName, raw string) (Variant, error) {
	t := DataTypeNameToID(dataTypeName)
	s := strings.TrimSpace(raw)
	switch t {
	case TypeBoolean:
		low := strings.ToLower(s)
		if low == "true" || low == "1" || low == "on" {
			return Variant{Type: TypeBoolean, Value: true}, nil
		}
		if low == "false" || low == "0" || low == "off" {
			return Variant{Type: TypeBoolean, Value: false}, nil
		}
		return Variant{}, fmt.Errorf(core.Tr("无效 Boolean: %s", "Invalid Boolean: %s"), raw)
	case TypeSByte:
		v, err := strconv.ParseInt(s, 0, 8)
		return Variant{Type: TypeSByte, Value: int8(v)}, err
	case TypeByte:
		v, err := strconv.ParseUint(s, 0, 8)
		return Variant{Type: TypeByte, Value: byte(v)}, err
	case TypeInt16:
		v, err := strconv.ParseInt(s, 0, 16)
		return Variant{Type: TypeInt16, Value: int16(v)}, err
	case TypeUInt16:
		v, err := strconv.ParseUint(s, 0, 16)
		return Variant{Type: TypeUInt16, Value: uint16(v)}, err
	case TypeInt32:
		v, err := strconv.ParseInt(s, 0, 32)
		return Variant{Type: TypeInt32, Value: int32(v)}, err
	case TypeUInt32:
		v, err := strconv.ParseUint(s, 0, 32)
		return Variant{Type: TypeUInt32, Value: uint32(v)}, err
	case TypeInt64:
		v, err := strconv.ParseInt(s, 0, 64)
		return Variant{Type: TypeInt64, Value: v}, err
	case TypeUInt64:
		v, err := strconv.ParseUint(s, 0, 64)
		return Variant{Type: TypeUInt64, Value: v}, err
	case TypeFloat:
		v, err := strconv.ParseFloat(s, 32)
		return Variant{Type: TypeFloat, Value: float32(v)}, err
	case TypeDouble:
		v, err := strconv.ParseFloat(s, 64)
		return Variant{Type: TypeDouble, Value: v}, err
	default:
		return Variant{Type: TypeString, Value: raw}, nil
	}
}

// DataValue represents OPC UA DataValue.
type DataValue struct {
	HasValue     bool
	Value        Variant
	HasStatus    bool
	Status       uint32
	HasSourceTS  bool
	SourceTS     time.Time
	HasServerTS  bool
	ServerTS     time.Time
}

func NewDataValue(v Variant, status uint32) DataValue {
	now := time.Now().UTC()
	return DataValue{
		HasValue:    v.Type != 0,
		Value:       v,
		HasStatus:   true,
		Status:      status,
		HasSourceTS: true,
		SourceTS:    now,
		HasServerTS: true,
		ServerTS:    now,
	}
}

// --- Binary Encoder (Little-Endian per OPC 10000-6 §5.2) ---

type Encoder struct {
	buf bytes.Buffer
}

func NewEncoder() *Encoder { return &Encoder{} }
func (e *Encoder) Bytes() []byte { return e.buf.Bytes() }

func (e *Encoder) Bool(v bool) {
	if v {
		e.buf.WriteByte(1)
	} else {
		e.buf.WriteByte(0)
	}
}
func (e *Encoder) Byte(v byte)      { e.buf.WriteByte(v) }
func (e *Encoder) SByte(v int8)     { e.buf.WriteByte(byte(v)) }
func (e *Encoder) Uint16(v uint16)  { var b [2]byte; binary.LittleEndian.PutUint16(b[:], v); e.buf.Write(b[:]) }
func (e *Encoder) Int16(v int16)    { e.Uint16(uint16(v)) }
func (e *Encoder) Uint32(v uint32)  { var b [4]byte; binary.LittleEndian.PutUint32(b[:], v); e.buf.Write(b[:]) }
func (e *Encoder) Int32(v int32)    { e.Uint32(uint32(v)) }
func (e *Encoder) Uint64(v uint64)  { var b [8]byte; binary.LittleEndian.PutUint64(b[:], v); e.buf.Write(b[:]) }
func (e *Encoder) Int64(v int64)    { e.Uint64(uint64(v)) }
func (e *Encoder) Float32(v float32) { e.Uint32(math.Float32bits(v)) }
func (e *Encoder) Float64(v float64) { e.Uint64(math.Float64bits(v)) }
func (e *Encoder) Raw(b []byte)     { e.buf.Write(b) }

func (e *Encoder) String(s string) {
	if s == "" {
		e.Int32(-1)
		return
	}
	e.Int32(int32(len(s)))
	e.buf.WriteString(s)
}

func (e *Encoder) StringAlways(s string) {
	e.Int32(int32(len(s)))
	e.buf.WriteString(s)
}

func (e *Encoder) ByteString(b []byte) {
	if len(b) == 0 {
		e.Int32(-1)
		return
	}
	e.Int32(int32(len(b)))
	e.buf.Write(b)
}

func (e *Encoder) DateTime(t time.Time) {
	if t.IsZero() {
		e.Int64(0)
		return
	}
	ft := t.UTC().UnixNano()/100 + filetimeEpochDelta
	e.Int64(ft)
}

func (e *Encoder) NodeID(n NodeID) {
	switch n.Kind {
	case 0:
		if n.Namespace == 0 && n.Num <= 255 {
			e.Byte(0x00)
			e.Byte(byte(n.Num))
		} else if n.Namespace <= 255 && n.Num <= 65535 {
			e.Byte(0x01)
			e.Byte(byte(n.Namespace))
			e.Uint16(uint16(n.Num))
		} else {
			e.Byte(0x02)
			e.Uint16(n.Namespace)
			e.Uint32(n.Num)
		}
	case 1:
		e.Byte(0x03)
		e.Uint16(n.Namespace)
		e.StringAlways(n.Str)
	case 2:
		e.Byte(0x04)
		e.Uint16(n.Namespace)
		g := make([]byte, 16)
		copy(g, n.Bytes)
		e.Raw(g)
	case 3:
		e.Byte(0x05)
		e.Uint16(n.Namespace)
		e.ByteString(n.Bytes)
	default:
		e.Byte(0x00)
		e.Byte(0x00)
	}
}

func (e *Encoder) ExpandedNodeID(n NodeID) {
	e.NodeID(n)
}

func (e *Encoder) QualifiedName(q QualifiedName) {
	e.Uint16(q.Namespace)
	e.String(q.Name)
}

func (e *Encoder) LocalizedText(lt LocalizedText) {
	var mask byte
	if lt.Locale != "" {
		mask |= 0x01
	}
	if lt.Text != "" {
		mask |= 0x02
	}
	e.Byte(mask)
	if mask&0x01 != 0 {
		e.StringAlways(lt.Locale)
	}
	if mask&0x02 != 0 {
		e.StringAlways(lt.Text)
	}
}

func (e *Encoder) ExtensionObject(eo ExtensionObject) {
	e.NodeID(eo.TypeID)
	e.Byte(eo.Encoding)
	if eo.Encoding == 0x01 {
		e.ByteString(eo.Body)
	}
}

func (e *Encoder) DiagnosticInfoEmpty() {
	e.Byte(0x00)
}

func (e *Encoder) Variant(v Variant) {
	if v.Type == 0 || v.Value == nil {
		e.Byte(0x00)
		return
	}
	if v.Array {
		e.Byte(0x80 | (v.Type & 0x3F))
		switch arr := v.Value.(type) {
		case []string:
			e.Int32(int32(len(arr)))
			for _, s := range arr {
				e.String(s)
			}
		case []float64:
			e.Int32(int32(len(arr)))
			for _, x := range arr {
				e.Float64(x)
			}
		case []int32:
			e.Int32(int32(len(arr)))
			for _, x := range arr {
				e.Int32(x)
			}
		case []Variant:
			e.Int32(int32(len(arr)))
			for _, x := range arr {
				e.Variant(x)
			}
		default:
			e.Int32(0)
		}
		return
	}
	e.Byte(v.Type & 0x3F)
	e.variantScalar(v.Type, v.Value)
}

func (e *Encoder) variantScalar(t byte, val any) {
	switch t {
	case TypeBoolean:
		b, _ := val.(bool)
		e.Bool(b)
	case TypeSByte:
		x, _ := val.(int8)
		e.SByte(x)
	case TypeByte:
		x, _ := val.(byte)
		e.Byte(x)
	case TypeInt16:
		x, _ := val.(int16)
		e.Int16(x)
	case TypeUInt16:
		x, _ := val.(uint16)
		e.Uint16(x)
	case TypeInt32:
		x, _ := val.(int32)
		e.Int32(x)
	case TypeUInt32:
		x, _ := val.(uint32)
		e.Uint32(x)
	case TypeInt64:
		x, _ := val.(int64)
		e.Int64(x)
	case TypeUInt64:
		x, _ := val.(uint64)
		e.Uint64(x)
	case TypeFloat:
		x, _ := val.(float32)
		e.Float32(x)
	case TypeDouble:
		x, _ := val.(float64)
		e.Float64(x)
	case TypeString:
		x, _ := val.(string)
		e.String(x)
	case TypeDateTime:
		x, _ := val.(time.Time)
		e.DateTime(x)
	case TypeByteString:
		x, _ := val.([]byte)
		e.ByteString(x)
	case TypeNodeId:
		x, _ := val.(NodeID)
		e.NodeID(x)
	case TypeStatusCode:
		x, _ := val.(uint32)
		e.Uint32(x)
	case TypeQualifiedName:
		x, _ := val.(QualifiedName)
		e.QualifiedName(x)
	case TypeLocalizedText:
		x, _ := val.(LocalizedText)
		e.LocalizedText(x)
	case TypeExtensionObj:
		x, _ := val.(ExtensionObject)
		e.ExtensionObject(x)
	}
}

func (e *Encoder) DataValue(dv DataValue) {
	var mask byte
	if dv.HasValue && dv.Value.Type != 0 {
		mask |= 0x01
	}
	if dv.HasStatus && dv.Status != StatusGood {
		mask |= 0x02
	}
	if dv.HasSourceTS && !dv.SourceTS.IsZero() {
		mask |= 0x04
	}
	if dv.HasServerTS && !dv.ServerTS.IsZero() {
		mask |= 0x10
	}
	e.Byte(mask)
	if mask&0x01 != 0 {
		e.Variant(dv.Value)
	}
	if mask&0x02 != 0 {
		e.Uint32(dv.Status)
	}
	if mask&0x04 != 0 {
		e.DateTime(dv.SourceTS)
	}
	if mask&0x10 != 0 {
		e.DateTime(dv.ServerTS)
	}
}

func (e *Encoder) RequestHeader(authToken NodeID, reqHandle uint32, timeoutHint uint32) {
	e.NodeID(authToken)
	e.DateTime(time.Now().UTC())
	e.Uint32(reqHandle)
	e.Uint32(0) // returnDiagnostics
	e.String("") // auditEntryId
	e.Uint32(timeoutHint)
	e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0}) // additionalHeader
}

func (e *Encoder) ResponseHeader(reqHandle uint32, status uint32) {
	e.DateTime(time.Now().UTC())
	e.Uint32(reqHandle)
	e.Uint32(status)
	e.DiagnosticInfoEmpty()
	e.Int32(-1) // stringTable null
	e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0}) // additionalHeader
}

// --- Binary Decoder (Little-Endian) ---

type Decoder struct {
	b   []byte
	off int
	err error
}

func NewDecoder(b []byte) *Decoder { return &Decoder{b: b} }
func (d *Decoder) Err() error      { return d.err }
func (d *Decoder) Remaining() int  { return len(d.b) - d.off }

func (d *Decoder) need(n int) bool {
	if d.err != nil {
		return false
	}
	if n < 0 || d.off+n > len(d.b) {
		d.err = fmt.Errorf(core.Tr("解码越界: offset=%d need=%d total=%d", "Decode out of bounds: offset=%d need=%d total=%d"), d.off, n, len(d.b))
		return false
	}
	return true
}

func (d *Decoder) Byte() byte {
	if !d.need(1) {
		return 0
	}
	v := d.b[d.off]
	d.off++
	return v
}

func (d *Decoder) Bool() bool   { return d.Byte() != 0 }
func (d *Decoder) SByte() int8  { return int8(d.Byte()) }

func (d *Decoder) Uint16() uint16 {
	if !d.need(2) {
		return 0
	}
	v := binary.LittleEndian.Uint16(d.b[d.off : d.off+2])
	d.off += 2
	return v
}
func (d *Decoder) Int16() int16 { return int16(d.Uint16()) }

func (d *Decoder) Uint32() uint32 {
	if !d.need(4) {
		return 0
	}
	v := binary.LittleEndian.Uint32(d.b[d.off : d.off+4])
	d.off += 4
	return v
}
func (d *Decoder) Int32() int32 { return int32(d.Uint32()) }

func (d *Decoder) Uint64() uint64 {
	if !d.need(8) {
		return 0
	}
	v := binary.LittleEndian.Uint64(d.b[d.off : d.off+8])
	d.off += 8
	return v
}
func (d *Decoder) Int64() int64    { return int64(d.Uint64()) }
func (d *Decoder) Float32() float32 { return math.Float32frombits(d.Uint32()) }
func (d *Decoder) Float64() float64 { return math.Float64frombits(d.Uint64()) }

func (d *Decoder) Raw(n int) []byte {
	if !d.need(n) {
		return nil
	}
	out := append([]byte(nil), d.b[d.off:d.off+n]...)
	d.off += n
	return out
}

func (d *Decoder) String() string {
	n := d.Int32()
	if d.err != nil || n <= 0 {
		return ""
	}
	if n > 16*1024*1024 {
		d.err = fmt.Errorf(core.Tr("String 长度异常: %d", "Invalid String length: %d"), n)
		return ""
	}
	return string(d.Raw(int(n)))
}

func (d *Decoder) ByteString() []byte {
	n := d.Int32()
	if d.err != nil || n <= 0 {
		return nil
	}
	if n > 16*1024*1024 {
		d.err = fmt.Errorf(core.Tr("ByteString 长度异常: %d", "Invalid ByteString length: %d"), n)
		return nil
	}
	return d.Raw(int(n))
}

func (d *Decoder) DateTime() time.Time {
	ft := d.Int64()
	if ft <= 0 || d.err != nil {
		return time.Time{}
	}
	return time.Unix(0, (ft-filetimeEpochDelta)*100).UTC()
}

func (d *Decoder) NodeID() NodeID {
	enc := d.Byte()
	if d.err != nil {
		return NodeID{}
	}
	switch enc & 0x0F {
	case 0x00:
		return NumericNodeID(0, uint32(d.Byte()))
	case 0x01:
		ns := uint16(d.Byte())
		return NumericNodeID(ns, uint32(d.Uint16()))
	case 0x02:
		ns := d.Uint16()
		return NumericNodeID(ns, d.Uint32())
	case 0x03:
		ns := d.Uint16()
		return StringNodeID(ns, d.String())
	case 0x04:
		ns := d.Uint16()
		return NodeID{Namespace: ns, Kind: 2, Bytes: d.Raw(16)}
	case 0x05:
		ns := d.Uint16()
		return NodeID{Namespace: ns, Kind: 3, Bytes: d.ByteString()}
	default:
		d.err = fmt.Errorf(core.Tr("未知 NodeId 编码: 0x%02X", "Unknown NodeId encoding: 0x%02X"), enc)
		return NodeID{}
	}
}

func (d *Decoder) ExpandedNodeID() NodeID {
	enc := d.Byte()
	if d.err != nil {
		return NodeID{}
	}
	var n NodeID
	switch enc & 0x0F {
	case 0x00:
		n = NumericNodeID(0, uint32(d.Byte()))
	case 0x01:
		ns := uint16(d.Byte())
		n = NumericNodeID(ns, uint32(d.Uint16()))
	case 0x02:
		ns := d.Uint16()
		n = NumericNodeID(ns, d.Uint32())
	case 0x03:
		ns := d.Uint16()
		n = StringNodeID(ns, d.String())
	case 0x04:
		ns := d.Uint16()
		n = NodeID{Namespace: ns, Kind: 2, Bytes: d.Raw(16)}
	case 0x05:
		ns := d.Uint16()
		n = NodeID{Namespace: ns, Kind: 3, Bytes: d.ByteString()}
	default:
		d.err = fmt.Errorf(core.Tr("未知 ExpandedNodeId 编码: 0x%02X", "Unknown ExpandedNodeId encoding: 0x%02X"), enc)
		return NodeID{}
	}
	if enc&0x80 != 0 {
		_ = d.String() // namespaceUri
	}
	if enc&0x40 != 0 {
		_ = d.Uint32() // serverIndex
	}
	return n
}

func (d *Decoder) QualifiedName() QualifiedName {
	return QualifiedName{Namespace: d.Uint16(), Name: d.String()}
}

func (d *Decoder) LocalizedText() LocalizedText {
	mask := d.Byte()
	var lt LocalizedText
	if mask&0x01 != 0 {
		lt.Locale = d.String()
	}
	if mask&0x02 != 0 {
		lt.Text = d.String()
	}
	return lt
}

func (d *Decoder) ExtensionObject() ExtensionObject {
	tid := d.NodeID()
	enc := d.Byte()
	eo := ExtensionObject{TypeID: tid, Encoding: enc}
	if enc == 0x01 {
		eo.Body = d.ByteString()
	} else if enc == 0x02 {
		_ = d.String() // XML body
	}
	return eo
}

func (d *Decoder) DiagnosticInfo() {
	mask := d.Byte()
	if mask&0x01 != 0 {
		_ = d.Int32()
	}
	if mask&0x02 != 0 {
		_ = d.Int32()
	}
	if mask&0x04 != 0 {
		_ = d.Int32()
	}
	if mask&0x08 != 0 {
		_ = d.Int32()
	}
	if mask&0x10 != 0 {
		_ = d.String()
	}
	if mask&0x20 != 0 {
		_ = d.Uint32()
	}
	if mask&0x40 != 0 {
		d.DiagnosticInfo()
	}
}

func (d *Decoder) Variant() Variant {
	enc := d.Byte()
	if enc == 0 || d.err != nil {
		return Variant{}
	}
	t := enc & 0x3F
	isArr := (enc & 0x80) != 0
	hasDims := (enc & 0x40) != 0
	if !isArr {
		return Variant{Type: t, Value: d.variantScalar(t)}
	}
	n := d.Int32()
	if n < 0 {
		return Variant{Type: t, Array: true}
	}
	if n > 100000 {
		d.err = fmt.Errorf(core.Tr("Variant 数组长度异常: %d", "Invalid Variant array length: %d"), n)
		return Variant{}
	}
	arr := make([]any, n)
	for i := int32(0); i < n; i++ {
		arr[i] = d.variantScalar(t)
	}
	if hasDims {
		dn := d.Int32()
		for i := int32(0); i < dn; i++ {
			_ = d.Int32()
		}
	}
	return Variant{Type: t, Array: true, Value: arr}
}

func (d *Decoder) variantScalar(t byte) any {
	switch t {
	case TypeBoolean:
		return d.Bool()
	case TypeSByte:
		return d.SByte()
	case TypeByte:
		return d.Byte()
	case TypeInt16:
		return d.Int16()
	case TypeUInt16:
		return d.Uint16()
	case TypeInt32:
		return d.Int32()
	case TypeUInt32:
		return d.Uint32()
	case TypeInt64:
		return d.Int64()
	case TypeUInt64:
		return d.Uint64()
	case TypeFloat:
		return d.Float32()
	case TypeDouble:
		return d.Float64()
	case TypeString, TypeXmlElement:
		return d.String()
	case TypeDateTime:
		return d.DateTime()
	case TypeGuid:
		return d.Raw(16)
	case TypeByteString:
		return d.ByteString()
	case TypeNodeId:
		return d.NodeID()
	case TypeExpandedNodeId:
		return d.ExpandedNodeID()
	case TypeStatusCode:
		return d.Uint32()
	case TypeQualifiedName:
		return d.QualifiedName()
	case TypeLocalizedText:
		return d.LocalizedText()
	case TypeExtensionObj:
		return d.ExtensionObject()
	case TypeDataValue:
		return d.DataValue()
	case TypeVariant:
		return d.Variant()
	case TypeDiagnosticInfo:
		d.DiagnosticInfo()
		return nil
	default:
		d.err = fmt.Errorf(core.Tr("不支持的 Variant 类型 ID: %d", "Unsupported Variant type ID: %d"), t)
		return nil
	}
}

func (d *Decoder) DataValue() DataValue {
	mask := d.Byte()
	var dv DataValue
	if mask&0x01 != 0 {
		dv.HasValue = true
		dv.Value = d.Variant()
	}
	if mask&0x02 != 0 {
		dv.HasStatus = true
		dv.Status = d.Uint32()
	}
	if mask&0x04 != 0 {
		dv.HasSourceTS = true
		dv.SourceTS = d.DateTime()
	}
	if mask&0x08 != 0 {
		_ = d.Uint16() // sourcePicoseconds
	}
	if mask&0x10 != 0 {
		dv.HasServerTS = true
		dv.ServerTS = d.DateTime()
	}
	if mask&0x20 != 0 {
		_ = d.Uint16() // serverPicoseconds
	}
	return dv
}

func (d *Decoder) RequestHeader() (authToken NodeID, reqHandle uint32, timeoutHint uint32) {
	authToken = d.NodeID()
	_ = d.DateTime()
	reqHandle = d.Uint32()
	_ = d.Uint32() // returnDiagnostics
	_ = d.String() // auditEntryId
	timeoutHint = d.Uint32()
	_ = d.ExtensionObject()
	return
}

func (d *Decoder) ResponseHeader() (reqHandle uint32, status uint32) {
	_ = d.DateTime()
	reqHandle = d.Uint32()
	status = d.Uint32()
	d.DiagnosticInfo()
	n := d.Int32()
	for i := int32(0); i < n; i++ {
		_ = d.String()
	}
	_ = d.ExtensionObject()
	return
}
