package mongodb

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"protosim/core"
)

// BSON 1.1 element type codes (per bsonspec.org/spec.html).
const (
	BSONTypeDouble     byte = 0x01
	BSONTypeString     byte = 0x02
	BSONTypeDocument   byte = 0x03
	BSONTypeArray      byte = 0x04
	BSONTypeBinary     byte = 0x05
	BSONTypeUndefined  byte = 0x06 // deprecated
	BSONTypeObjectID   byte = 0x07
	BSONTypeBool       byte = 0x08
	BSONTypeDateTime   byte = 0x09
	BSONTypeNull       byte = 0x0A
	BSONTypeRegex      byte = 0x0B
	BSONTypeDBPointer  byte = 0x0C // deprecated
	BSONTypeJSCode     byte = 0x0D
	BSONTypeSymbol     byte = 0x0E // deprecated
	BSONTypeJSCodeWScp byte = 0x0F // deprecated
	BSONTypeInt32      byte = 0x10
	BSONTypeTimestamp  byte = 0x11
	BSONTypeInt64      byte = 0x12
	BSONTypeDecimal128 byte = 0x13
	BSONTypeMinKey     byte = 0xFF
	BSONTypeMaxKey     byte = 0x7F
)

// BSON binary subtypes.
const (
	BinarySubtypeGeneric byte = 0x00
	BinarySubtypeFunc    byte = 0x01
	BinarySubtypeOld     byte = 0x02
	BinarySubtypeUUIDOld byte = 0x03
	BinarySubtypeUUID    byte = 0x04
	BinarySubtypeMD5     byte = 0x05
	BinarySubtypeUser    byte = 0x80
)

// Limits per MongoDB specification & Wireshark packet-mongo.c.
const (
	MaxBSONObjectSize = 16 * 1024 * 1024 // 16 MiB
	MaxBSONNesting    = 100
)

// Elem is a single ordered key/value element in a BSON document.
type Elem struct {
	Key   string
	Value any
}

// Doc is an ordered BSON document. Field order matters for MongoDB commands
// because the command name MUST be the first key in OP_MSG Payload Type 0.
type Doc []Elem

// ObjectID is a 12-byte MongoDB ObjectId (4B BE timestamp, 5B random, 3B BE counter).
type ObjectID [12]byte

// Binary represents BSON binary data (0x05).
type Binary struct {
	Subtype byte
	Data    []byte
}

// DateTime represents BSON UTC datetime (0x09): ms since Unix epoch.
type DateTime int64

// Timestamp represents BSON internal timestamp (0x11).
// Wire format: first 4B LE = I (increment), next 4B LE = T (timestamp seconds).
type Timestamp struct {
	T uint32
	I uint32
}

// Decimal128 represents raw 16-byte IEEE 754-2008 decimal floating point (0x13).
type Decimal128 [16]byte

// Regex represents BSON regular expression (0x0B).
type Regex struct {
	Pattern string
	Options string
}

// JSCode represents BSON JavaScript code (0x0D).
type JSCode string

// Undefined represents deprecated BSON Undefined (0x06).
type Undefined struct{}

// MinKey represents BSON MinKey (0xFF).
type MinKey struct{}

// MaxKey represents BSON MaxKey (0x7F).
type MaxKey struct{}

var (
	oidPrefix  [5]byte
	oidCounter atomic.Uint32
)

func init() {
	_, _ = rand.Read(oidPrefix[:])
	var b [4]byte
	_, _ = rand.Read(b[:])
	oidCounter.Store(binary.BigEndian.Uint32(b[:]))
}

// NewObjectID generates a new 12-byte ObjectID using current Unix seconds.
func NewObjectID() ObjectID {
	var id ObjectID
	binary.BigEndian.PutUint32(id[0:4], uint32(time.Now().Unix()))
	copy(id[4:9], oidPrefix[:])
	c := oidCounter.Add(1)
	id[9] = byte(c >> 16)
	id[10] = byte(c >> 8)
	id[11] = byte(c)
	return id
}

// Hex returns the lowercase 24-character hex string of the ObjectID.
func (id ObjectID) Hex() string {
	return hex.EncodeToString(id[:])
}

// ParseObjectID parses a 24-character hex string into an ObjectID.
func ParseObjectID(s string) (ObjectID, error) {
	var id ObjectID
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 12 {
		return id, fmt.Errorf(core.Tr("无效的 ObjectId: %q", "Invalid ObjectId: %q"), s)
	}
	copy(id[:], b)
	return id, nil
}

// Hex returns the lowercase 32-char hex representation of raw 16B Decimal128 bytes.
func (d Decimal128) Hex() string {
	return hex.EncodeToString(d[:])
}

// ParseDecimal128Hex parses a 32-char hex string into a Decimal128.
func ParseDecimal128Hex(s string) (Decimal128, error) {
	var d Decimal128
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 16 {
		return d, fmt.Errorf(core.Tr("无效的 Decimal128 HEX: %q", "Invalid Decimal128 hex: %q"), s)
	}
	copy(d[:], b)
	return d, nil
}

// Get returns the value for key (first match) and whether it exists.
func (d Doc) Get(key string) (any, bool) {
	for _, e := range d {
		if e.Key == key {
			return e.Value, true
		}
	}
	return nil, false
}

// GetString returns the string value for key (or "").
func (d Doc) GetString(key string) (string, bool) {
	v, ok := d.Get(key)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// GetDoc returns a nested Doc for key.
func (d Doc) GetDoc(key string) (Doc, bool) {
	v, ok := d.Get(key)
	if !ok {
		return nil, false
	}
	sub, ok := v.(Doc)
	return sub, ok
}

// GetArray returns a []any slice for key.
func (d Doc) GetArray(key string) ([]any, bool) {
	v, ok := d.Get(key)
	if !ok {
		return nil, false
	}
	arr, ok := v.([]any)
	return arr, ok
}

// GetInt64 coerces int32/int64/int/float64/bool to int64.
func (d Doc) GetInt64(key string) (int64, bool) {
	v, ok := d.Get(key)
	if !ok {
		return 0, false
	}
	return toInt64(v)
}

// GetBool coerces bool or nonzero number to bool.
func (d Doc) GetBool(key string) (bool, bool) {
	v, ok := d.Get(key)
	if !ok {
		return false, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case int32:
		return x != 0, true
	case int64:
		return x != 0, true
	case int:
		return x != 0, true
	case float64:
		return x != 0, true
	default:
		return false, false
	}
}

// Set replaces an existing key or appends a new element at the end.
func (d *Doc) Set(key string, val any) {
	s := *d
	for i := range s {
		if s[i].Key == key {
			s[i].Value = val
			return
		}
	}
	*d = append(s, Elem{Key: key, Value: val})
}

// Delete removes key from the document if present.
func (d *Doc) Delete(key string) {
	s := *d
	for i := range s {
		if s[i].Key == key {
			*d = append(s[:i], s[i+1:]...)
			return
		}
	}
}

// Clone deep-copies a Doc so callers can mutate freely.
func (d Doc) Clone() Doc {
	if d == nil {
		return nil
	}
	out := make(Doc, len(d))
	for i, e := range d {
		out[i] = Elem{Key: e.Key, Value: cloneBSONValue(e.Value)}
	}
	return out
}

func cloneBSONValue(v any) any {
	switch x := v.(type) {
	case Doc:
		return x.Clone()
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneBSONValue(item)
		}
		return out
	case Binary:
		cp := make([]byte, len(x.Data))
		copy(cp, x.Data)
		return Binary{Subtype: x.Subtype, Data: cp}
	case []byte:
		cp := make([]byte, len(x))
		copy(cp, x)
		return cp
	default:
		return v
	}
}

func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case int:
		return int64(x), true
	case uint32:
		return int64(x), true
	case float64:
		return int64(x), true
	default:
		return 0, false
	}
}

func toFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case uint32:
		return float64(x), true
	default:
		return 0, false
	}
}

// EncodeDoc serializes an ordered Doc into BSON 1.1 bytes.
func EncodeDoc(doc Doc) ([]byte, error) {
	return encodeDocDepth(doc, 0)
}

func encodeDocDepth(doc Doc, depth int) ([]byte, error) {
	if depth > MaxBSONNesting {
		return nil, fmt.Errorf(core.Tr("BSON 嵌套深度超过上限 %d", "BSON nesting exceeds maximum %d"), MaxBSONNesting)
	}
	buf := make([]byte, 4, 64) // reserve 4B int32 size
	for _, e := range doc {
		if strings.IndexByte(e.Key, 0) >= 0 {
			return nil, fmt.Errorf(core.Tr("BSON 键名 %q 含非法空字节", "BSON key %q contains NUL byte"), e.Key)
		}
		var err error
		buf, err = encodeElem(buf, e.Key, e.Value, depth)
		if err != nil {
			return nil, err
		}
	}
	buf = append(buf, 0x00)
	if len(buf) > MaxBSONObjectSize {
		return nil, fmt.Errorf(core.Tr("BSON 文档长度 %d 超过上限 %d", "BSON document size %d exceeds maximum %d"), len(buf), MaxBSONObjectSize)
	}
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(buf)))
	return buf, nil
}

func appendCString(buf []byte, s string) []byte {
	buf = append(buf, s...)
	return append(buf, 0x00)
}

func appendBSONString(buf []byte, s string) []byte {
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(s)+1))
	buf = append(buf, sz[:]...)
	buf = append(buf, s...)
	return append(buf, 0x00)
}

func encodeElem(buf []byte, key string, val any, depth int) ([]byte, error) {
	switch x := val.(type) {
	case nil:
		buf = append(buf, BSONTypeNull)
		buf = appendCString(buf, key)
	case float64:
		buf = append(buf, BSONTypeDouble)
		buf = appendCString(buf, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(x))
		buf = append(buf, b[:]...)
	case float32:
		buf = append(buf, BSONTypeDouble)
		buf = appendCString(buf, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(float64(x)))
		buf = append(buf, b[:]...)
	case string:
		buf = append(buf, BSONTypeString)
		buf = appendCString(buf, key)
		buf = appendBSONString(buf, x)
	case Doc:
		sub, err := encodeDocDepth(x, depth+1)
		if err != nil {
			return nil, err
		}
		buf = append(buf, BSONTypeDocument)
		buf = appendCString(buf, key)
		buf = append(buf, sub...)
	case []any:
		arrDoc := make(Doc, len(x))
		for i, item := range x {
			arrDoc[i] = Elem{Key: strconv.Itoa(i), Value: item}
		}
		sub, err := encodeDocDepth(arrDoc, depth+1)
		if err != nil {
			return nil, err
		}
		buf = append(buf, BSONTypeArray)
		buf = appendCString(buf, key)
		buf = append(buf, sub...)
	case []Doc:
		arrDoc := make(Doc, len(x))
		for i, item := range x {
			arrDoc[i] = Elem{Key: strconv.Itoa(i), Value: item}
		}
		sub, err := encodeDocDepth(arrDoc, depth+1)
		if err != nil {
			return nil, err
		}
		buf = append(buf, BSONTypeArray)
		buf = appendCString(buf, key)
		buf = append(buf, sub...)
	case []string:
		arrDoc := make(Doc, len(x))
		for i, item := range x {
			arrDoc[i] = Elem{Key: strconv.Itoa(i), Value: item}
		}
		sub, err := encodeDocDepth(arrDoc, depth+1)
		if err != nil {
			return nil, err
		}
		buf = append(buf, BSONTypeArray)
		buf = appendCString(buf, key)
		buf = append(buf, sub...)
	case Binary:
		buf = append(buf, BSONTypeBinary)
		buf = appendCString(buf, key)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(len(x.Data)))
		buf = append(buf, sz[:]...)
		buf = append(buf, x.Subtype)
		buf = append(buf, x.Data...)
	case []byte:
		buf = append(buf, BSONTypeBinary)
		buf = appendCString(buf, key)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(len(x)))
		buf = append(buf, sz[:]...)
		buf = append(buf, BinarySubtypeGeneric)
		buf = append(buf, x...)
	case Undefined:
		buf = append(buf, BSONTypeUndefined)
		buf = appendCString(buf, key)
	case ObjectID:
		buf = append(buf, BSONTypeObjectID)
		buf = appendCString(buf, key)
		buf = append(buf, x[:]...)
	case bool:
		buf = append(buf, BSONTypeBool)
		buf = appendCString(buf, key)
		if x {
			buf = append(buf, 0x01)
		} else {
			buf = append(buf, 0x00)
		}
	case DateTime:
		buf = append(buf, BSONTypeDateTime)
		buf = appendCString(buf, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(x))
		buf = append(buf, b[:]...)
	case time.Time:
		buf = append(buf, BSONTypeDateTime)
		buf = appendCString(buf, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(x.UnixMilli()))
		buf = append(buf, b[:]...)
	case Regex:
		if strings.IndexByte(x.Pattern, 0) >= 0 || strings.IndexByte(x.Options, 0) >= 0 {
			return nil, fmt.Errorf(core.Tr("BSON Regex 字段 %q 含非法空字节", "BSON Regex field %q contains NUL byte"), key)
		}
		buf = append(buf, BSONTypeRegex)
		buf = appendCString(buf, key)
		buf = appendCString(buf, x.Pattern)
		buf = appendCString(buf, x.Options)
	case JSCode:
		buf = append(buf, BSONTypeJSCode)
		buf = appendCString(buf, key)
		buf = appendBSONString(buf, string(x))
	case int32:
		buf = append(buf, BSONTypeInt32)
		buf = appendCString(buf, key)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(x))
		buf = append(buf, b[:]...)
	case int:
		if x >= math.MinInt32 && x <= math.MaxInt32 {
			buf = append(buf, BSONTypeInt32)
			buf = appendCString(buf, key)
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(int32(x)))
			buf = append(buf, b[:]...)
		} else {
			buf = append(buf, BSONTypeInt64)
			buf = appendCString(buf, key)
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(int64(x)))
			buf = append(buf, b[:]...)
		}
	case Timestamp:
		buf = append(buf, BSONTypeTimestamp)
		buf = appendCString(buf, key)
		var b [8]byte
		binary.LittleEndian.PutUint32(b[0:4], x.I)
		binary.LittleEndian.PutUint32(b[4:8], x.T)
		buf = append(buf, b[:]...)
	case int64:
		buf = append(buf, BSONTypeInt64)
		buf = appendCString(buf, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(x))
		buf = append(buf, b[:]...)
	case uint32:
		if x <= math.MaxInt32 {
			buf = append(buf, BSONTypeInt32)
			buf = appendCString(buf, key)
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], x)
			buf = append(buf, b[:]...)
		} else {
			buf = append(buf, BSONTypeInt64)
			buf = appendCString(buf, key)
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(x))
			buf = append(buf, b[:]...)
		}
	case Decimal128:
		buf = append(buf, BSONTypeDecimal128)
		buf = appendCString(buf, key)
		buf = append(buf, x[:]...)
	case MinKey:
		buf = append(buf, BSONTypeMinKey)
		buf = appendCString(buf, key)
	case MaxKey:
		buf = append(buf, BSONTypeMaxKey)
		buf = appendCString(buf, key)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 BSON 类型 %T (键=%q)", "Unsupported BSON type %T (key=%q)"), val, key)
	}
	return buf, nil
}

// DecodeDoc decodes a single exact BSON document from data.
func DecodeDoc(data []byte) (Doc, error) {
	doc, n, err := DecodeDocPrefix(data, 0)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, fmt.Errorf(core.Tr("BSON 文档末尾存在多余字节 (消费=%d, 总长=%d)", "Trailing bytes after BSON document (consumed=%d, total=%d)"), n, len(data))
	}
	return doc, nil
}

// DecodeDocPrefix decodes one BSON document starting at the beginning of data,
// returning the document and the number of bytes consumed.
func DecodeDocPrefix(data []byte, depth int) (Doc, int, error) {
	if depth > MaxBSONNesting {
		return nil, 0, fmt.Errorf(core.Tr("BSON 嵌套深度超过上限 %d", "BSON nesting exceeds maximum %d"), MaxBSONNesting)
	}
	if len(data) < 5 {
		return nil, 0, fmt.Errorf(core.Tr("BSON 文档过短: %d 字节 (< 5)", "BSON document too short: %d bytes (< 5)"), len(data))
	}
	docLen := int(int32(binary.LittleEndian.Uint32(data[0:4])))
	if docLen < 5 {
		return nil, 0, fmt.Errorf(core.Tr("BSON 文档长度非法: %d (< 5)", "Invalid BSON document length: %d (< 5)"), docLen)
	}
	if docLen > MaxBSONObjectSize {
		return nil, 0, fmt.Errorf(core.Tr("BSON 文档长度超限: %d (> %d)", "BSON document length exceeds limit: %d (> %d)"), docLen, MaxBSONObjectSize)
	}
	if docLen > len(data) {
		return nil, 0, fmt.Errorf(core.Tr("BSON 文档被截断: 声明 %d 字节, 仅剩 %d 字节", "BSON document truncated: declared %d bytes, got %d"), docLen, len(data))
	}
	if data[docLen-1] != 0x00 {
		return nil, 0, errors.New(core.Tr("BSON 文档缺少末尾 0x00 终止字节", "BSON document missing trailing 0x00 terminator"))
	}

	doc := make(Doc, 0)
	off := 4
	end := docLen - 1
	for off < end {
		t := data[off]
		off++
		key, next, err := readCString(data[:end], off)
		if err != nil {
			return nil, 0, fmt.Errorf(core.Tr("BSON 键名解析失败: %w", "Invalid BSON key name: %w"), err)
		}
		off = next
		val, nextOff, err := decodeValue(t, data[:end], off, depth)
		if err != nil {
			return nil, 0, fmt.Errorf(core.Tr("BSON 字段 %q (类型 0x%02X) 解析失败: %w", "Failed to decode BSON field %q (type 0x%02X): %w"), key, t, err)
		}
		off = nextOff
		doc = append(doc, Elem{Key: key, Value: val})
	}
	if off != end {
		return nil, 0, errors.New(core.Tr("BSON 文档内部长度不一致", "BSON document internal length mismatch"))
	}
	return doc, docLen, nil
}

func readCString(buf []byte, off int) (string, int, error) {
	if off >= len(buf) {
		return "", 0, errors.New(core.Tr("cstring 越界", "cstring out of bounds"))
	}
	for i := off; i < len(buf); i++ {
		if buf[i] == 0x00 {
			return string(buf[off:i]), i + 1, nil
		}
	}
	return "", 0, errors.New(core.Tr("cstring 缺少 0x00 终止符", "cstring missing 0x00 terminator"))
}

func readBSONString(buf []byte, off int) (string, int, error) {
	if off+4 > len(buf) {
		return "", 0, errors.New(core.Tr("string 长度头越界", "string length out of bounds"))
	}
	slen := int(int32(binary.LittleEndian.Uint32(buf[off : off+4])))
	off += 4
	if slen < 1 || off+slen > len(buf) {
		return "", 0, fmt.Errorf(core.Tr("string 长度非法: %d", "Invalid string length: %d"), slen)
	}
	if buf[off+slen-1] != 0x00 {
		return "", 0, errors.New(core.Tr("string 缺少 0x00 终止符", "string missing 0x00 terminator"))
	}
	return string(buf[off : off+slen-1]), off + slen, nil
}

func decodeValue(t byte, buf []byte, off, depth int) (any, int, error) {
	switch t {
	case BSONTypeDouble:
		if off+8 > len(buf) {
			return nil, 0, errors.New(core.Tr("double 截断", "double truncated"))
		}
		bits := binary.LittleEndian.Uint64(buf[off : off+8])
		return math.Float64frombits(bits), off + 8, nil

	case BSONTypeString:
		return readBSONString(buf, off)

	case BSONTypeJSCode, BSONTypeSymbol:
		s, next, err := readBSONString(buf, off)
		if err != nil {
			return nil, 0, err
		}
		return JSCode(s), next, nil

	case BSONTypeDocument:
		sub, n, err := DecodeDocPrefix(buf[off:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		return sub, off + n, nil

	case BSONTypeArray:
		sub, n, err := DecodeDocPrefix(buf[off:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		arr := make([]any, len(sub))
		for i, e := range sub {
			arr[i] = e.Value
		}
		return arr, off + n, nil

	case BSONTypeBinary:
		if off+5 > len(buf) {
			return nil, 0, errors.New(core.Tr("binary 头部截断", "binary header truncated"))
		}
		blen := int(int32(binary.LittleEndian.Uint32(buf[off : off+4])))
		if blen < 0 || off+5+blen > len(buf) {
			return nil, 0, fmt.Errorf(core.Tr("binary 长度非法: %d", "Invalid binary length: %d"), blen)
		}
		sub := buf[off+4]
		data := make([]byte, blen)
		copy(data, buf[off+5:off+5+blen])
		return Binary{Subtype: sub, Data: data}, off + 5 + blen, nil

	case BSONTypeUndefined:
		return Undefined{}, off, nil

	case BSONTypeObjectID:
		if off+12 > len(buf) {
			return nil, 0, errors.New(core.Tr("ObjectId 截断", "ObjectId truncated"))
		}
		var id ObjectID
		copy(id[:], buf[off:off+12])
		return id, off + 12, nil

	case BSONTypeBool:
		if off+1 > len(buf) {
			return nil, 0, errors.New(core.Tr("bool 截断", "bool truncated"))
		}
		switch buf[off] {
		case 0x00:
			return false, off + 1, nil
		case 0x01:
			return true, off + 1, nil
		default:
			return nil, 0, fmt.Errorf(core.Tr("bool 值非法: 0x%02X", "Invalid bool byte: 0x%02X"), buf[off])
		}

	case BSONTypeDateTime:
		if off+8 > len(buf) {
			return nil, 0, errors.New(core.Tr("datetime 截断", "datetime truncated"))
		}
		return DateTime(int64(binary.LittleEndian.Uint64(buf[off : off+8]))), off + 8, nil

	case BSONTypeNull:
		return nil, off, nil

	case BSONTypeRegex:
		pat, next, err := readCString(buf, off)
		if err != nil {
			return nil, 0, err
		}
		opt, next2, err := readCString(buf, next)
		if err != nil {
			return nil, 0, err
		}
		return Regex{Pattern: pat, Options: opt}, next2, nil

	case BSONTypeDBPointer:
		s, next, err := readBSONString(buf, off)
		if err != nil {
			return nil, 0, err
		}
		if next+12 > len(buf) {
			return nil, 0, errors.New(core.Tr("DBPointer 截断", "DBPointer truncated"))
		}
		var id ObjectID
		copy(id[:], buf[next:next+12])
		return Doc{{Key: "$ref", Value: s}, {Key: "$id", Value: id}}, next + 12, nil

	case BSONTypeJSCodeWScp:
		if off+4 > len(buf) {
			return nil, 0, errors.New(core.Tr("code_w_s 截断", "code_w_s truncated"))
		}
		totalLen := int(int32(binary.LittleEndian.Uint32(buf[off : off+4])))
		if totalLen < 14 || off+totalLen > len(buf) {
			return nil, 0, fmt.Errorf(core.Tr("code_w_s 长度非法: %d", "Invalid code_w_s length: %d"), totalLen)
		}
		s, next, err := readBSONString(buf[:off+totalLen], off+4)
		if err != nil {
			return nil, 0, err
		}
		_, _, err = DecodeDocPrefix(buf[next:off+totalLen], depth+1)
		if err != nil {
			return nil, 0, err
		}
		return JSCode(s), off + totalLen, nil

	case BSONTypeInt32:
		if off+4 > len(buf) {
			return nil, 0, errors.New(core.Tr("int32 截断", "int32 truncated"))
		}
		return int32(binary.LittleEndian.Uint32(buf[off : off+4])), off + 4, nil

	case BSONTypeTimestamp:
		if off+8 > len(buf) {
			return nil, 0, errors.New(core.Tr("timestamp 截断", "timestamp truncated"))
		}
		inc := binary.LittleEndian.Uint32(buf[off : off+4])
		ts := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		return Timestamp{T: ts, I: inc}, off + 8, nil

	case BSONTypeInt64:
		if off+8 > len(buf) {
			return nil, 0, errors.New(core.Tr("int64 截断", "int64 truncated"))
		}
		return int64(binary.LittleEndian.Uint64(buf[off : off+8])), off + 8, nil

	case BSONTypeDecimal128:
		if off+16 > len(buf) {
			return nil, 0, errors.New(core.Tr("decimal128 截断", "decimal128 truncated"))
		}
		var d Decimal128
		copy(d[:], buf[off:off+16])
		return d, off + 16, nil

	case BSONTypeMinKey:
		return MinKey{}, off, nil

	case BSONTypeMaxKey:
		return MaxKey{}, off, nil

	default:
		return nil, 0, fmt.Errorf(core.Tr("未知 BSON 类型码 0x%02X", "Unknown BSON type code 0x%02X"), t)
	}
}

// ParseOrderedJSONDoc decodes a JSON object string into an ordered BSON Doc,
// preserving exact key order (essential for MongoDB command documents) and
// supporting Extended JSON forms ($oid, $date, $binary, $timestamp,
// $numberInt, $numberLong, $numberDouble, $numberDecimal, $regex, $minKey, $maxKey).
func ParseOrderedJSONDoc(s string) (Doc, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return Doc{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf(core.Tr("JSON 解析失败: %w", "JSON parse error: %w"), err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New(core.Tr("命令或文档必须是 JSON 对象 ({...})", "Document must be a JSON object ({...})"))
	}
	doc, err := parseJSONObject(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New(core.Tr("JSON 文档末尾存在多余内容", "Unexpected trailing content after JSON object"))
	}
	return doc, nil
}

func parseJSONObject(dec *json.Decoder) (Doc, error) {
	doc := make(Doc, 0)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, fmt.Errorf(core.Tr("JSON 对象键必须为字符串，收到 %T", "JSON object key must be string, got %T"), ktok)
		}
		val, err := parseJSONValue(dec)
		if err != nil {
			return nil, err
		}
		doc = append(doc, Elem{Key: key, Value: val})
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New(core.Tr("JSON 对象缺少结束 '}'", "JSON object missing closing '}'"))
	}
	return doc, nil
}

func parseJSONArray(dec *json.Decoder) ([]any, error) {
	arr := make([]any, 0)
	for dec.More() {
		v, err := parseJSONValue(dec)
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, errors.New(core.Tr("JSON 数组缺少结束 ']'", "JSON array missing closing ']'"))
	}
	return arr, nil
}

func parseJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch x := tok.(type) {
	case json.Delim:
		switch x {
		case '{':
			obj, err := parseJSONObject(dec)
			if err != nil {
				return nil, err
			}
			return coerceExtendedJSON(obj), nil
		case '[':
			return parseJSONArray(dec)
		default:
			return nil, fmt.Errorf(core.Tr("意外 JSON 分隔符 %q", "Unexpected JSON delimiter %q"), string(x))
		}
	case json.Number:
		str := x.String()
		if !strings.ContainsAny(str, ".eE") {
			if n, err := strconv.ParseInt(str, 10, 64); err == nil {
				if n >= math.MinInt32 && n <= math.MaxInt32 {
					return int32(n), nil
				}
				return n, nil
			}
		}
		f, err := strconv.ParseFloat(str, 64)
		if err != nil {
			return nil, err
		}
		return f, nil
	case string, bool, nil:
		return x, nil
	default:
		return x, nil
	}
}

func coerceExtendedJSON(obj Doc) any {
	if len(obj) == 1 {
		e := obj[0]
		switch e.Key {
		case "$oid":
			if s, ok := e.Value.(string); ok {
				if id, err := ParseObjectID(s); err == nil {
					return id
				}
			}
		case "$date":
			switch d := e.Value.(type) {
			case string:
				if t, err := time.Parse(time.RFC3339Nano, d); err == nil {
					return DateTime(t.UnixMilli())
				}
			case int32:
				return DateTime(d)
			case int64:
				return DateTime(d)
			case float64:
				return DateTime(int64(d))
			case Doc:
				if nl, ok := d.GetString("$numberLong"); ok {
					if ms, err := strconv.ParseInt(nl, 10, 64); err == nil {
						return DateTime(ms)
					}
				}
			}
		case "$numberInt":
			if s, ok := e.Value.(string); ok {
				if n, err := strconv.ParseInt(s, 10, 32); err == nil {
					return int32(n)
				}
			}
		case "$numberLong":
			if s, ok := e.Value.(string); ok {
				if n, err := strconv.ParseInt(s, 10, 64); err == nil {
					return n
				}
			}
		case "$numberDouble":
			if s, ok := e.Value.(string); ok {
				if f, err := strconv.ParseFloat(s, 64); err == nil {
					return f
				}
			}
		case "$numberDecimal":
			if s, ok := e.Value.(string); ok {
				if d, err := ParseDecimal128Hex(s); err == nil {
					return d
				}
			}
		case "$binary":
			if sub, ok := e.Value.(Doc); ok {
				b64, _ := sub.GetString("base64")
				stHex, _ := sub.GetString("subType")
				if data, err := base64.StdEncoding.DecodeString(b64); err == nil {
					var st byte
					if hb, herr := hex.DecodeString(stHex); herr == nil && len(hb) == 1 {
						st = hb[0]
					}
					return Binary{Subtype: st, Data: data}
				}
			}
		case "$timestamp":
			if sub, ok := e.Value.(Doc); ok {
				tVal, _ := sub.GetInt64("t")
				iVal, _ := sub.GetInt64("i")
				return Timestamp{T: uint32(tVal), I: uint32(iVal)}
			}
		case "$minKey":
			return MinKey{}
		case "$maxKey":
			return MaxKey{}
		}
	}
	if len(obj) == 2 {
		if pat, ok := obj.GetString("$regex"); ok {
			if opt, ok2 := obj.GetString("$options"); ok2 {
				return Regex{Pattern: pat, Options: opt}
			}
		}
	}
	return obj
}

// DocToJSONMap converts a Doc into a JSON-safe map[string]any with ZERO raw []byte.
// ObjectID is represented as {"$oid": "<24-hex>"} when extended=true, else "<24-hex>".
func DocToJSONMap(doc Doc, extended bool) map[string]any {
	m := make(map[string]any, len(doc))
	for _, e := range doc {
		m[e.Key] = ValueToJSONSafe(e.Value, extended)
	}
	return m
}

// ValueToJSONSafe recursively converts any BSON value to a JSON-safe Go value (no []byte).
func ValueToJSONSafe(v any, extended bool) any {
	switch x := v.(type) {
	case nil:
		return nil
	case bool, int32, int64, int, string:
		return x
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Sprintf("%v", x)
		}
		return x
	case Doc:
		return DocToJSONMap(x, extended)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = ValueToJSONSafe(item, extended)
		}
		return out
	case ObjectID:
		if extended {
			return map[string]any{"$oid": x.Hex()}
		}
		return x.Hex()
	case DateTime:
		ts := time.UnixMilli(int64(x)).UTC().Format(time.RFC3339Nano)
		if extended {
			return map[string]any{"$date": ts}
		}
		return ts
	case Binary:
		return map[string]any{
			"$binary": map[string]any{
				"base64":  base64.StdEncoding.EncodeToString(x.Data),
				"subType": fmt.Sprintf("%02x", x.Subtype),
			},
		}
	case []byte:
		return map[string]any{
			"$binary": map[string]any{
				"base64":  base64.StdEncoding.EncodeToString(x),
				"subType": "00",
			},
		}
	case Timestamp:
		return map[string]any{
			"$timestamp": map[string]any{
				"t": x.T,
				"i": x.I,
			},
		}
	case Decimal128:
		return map[string]any{"$numberDecimal": x.Hex()}
	case Regex:
		return map[string]any{"$regex": x.Pattern, "$options": x.Options}
	case JSCode:
		return map[string]any{"$code": string(x)}
	case Undefined:
		return map[string]any{"$undefined": true}
	case MinKey:
		return map[string]any{"$minKey": 1}
	case MaxKey:
		return map[string]any{"$maxKey": 1}
	default:
		return fmt.Sprintf("%v", x)
	}
}

// DocToJSONString formats an ordered Doc as JSON preserving key order.
func DocToJSONString(doc Doc, indent bool) string {
	var sb strings.Builder
	writeOrderedJSONDoc(&sb, doc, indent, 0)
	return sb.String()
}

func writeOrderedJSONDoc(sb *strings.Builder, doc Doc, indent bool, level int) {
	if len(doc) == 0 {
		sb.WriteString("{}")
		return
	}
	sb.WriteByte('{')
	for i, e := range doc {
		if i > 0 {
			sb.WriteByte(',')
		}
		if indent {
			sb.WriteByte('\n')
			sb.WriteString(strings.Repeat("  ", level+1))
		}
		kb, _ := json.Marshal(e.Key)
		sb.Write(kb)
		if indent {
			sb.WriteString(": ")
		} else {
			sb.WriteByte(':')
		}
		writeOrderedJSONValue(sb, e.Value, indent, level+1)
	}
	if indent {
		sb.WriteByte('\n')
		sb.WriteString(strings.Repeat("  ", level))
	}
	sb.WriteByte('}')
}

func writeOrderedJSONValue(sb *strings.Builder, v any, indent bool, level int) {
	switch x := v.(type) {
	case Doc:
		writeOrderedJSONDoc(sb, x, indent, level)
	case []any:
		if len(x) == 0 {
			sb.WriteString("[]")
			return
		}
		sb.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				sb.WriteByte(',')
			}
			if indent {
				sb.WriteByte('\n')
				sb.WriteString(strings.Repeat("  ", level+1))
			}
			writeOrderedJSONValue(sb, item, indent, level+1)
		}
		if indent {
			sb.WriteByte('\n')
			sb.WriteString(strings.Repeat("  ", level))
		}
		sb.WriteByte(']')
	default:
		b, _ := json.Marshal(ValueToJSONSafe(v, true))
		sb.Write(b)
	}
}

func previewDoc(doc Doc, maxLen int) string {
	s := DocToJSONString(doc, false)
	if maxLen > 0 && len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func previewText(s string, maxLen int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	if maxLen > 0 && len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
