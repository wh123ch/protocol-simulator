// Package redis implements a pure-Go RESP2/RESP3 Redis server and client
// simulator over plain TCP (default port 6379).
package redis

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	// ProtocolID uniquely identifies the Redis plugin in ProtoSim.
	ProtocolID = "redis"
	// DefaultPort is the standard plain-TCP Redis port.
	DefaultPort = 6379
	// RedactedPlaceholder masks passwords in FrameLog RawHex, Summary, and Fields.
	RedactedPlaceholder = "***REDACTED***"
	// DefaultMaxBulkLen caps a single RESP bulk/blob/verbatim string payload (16 MiB).
	DefaultMaxBulkLen = 16 * 1024 * 1024
	// MaxLineLen caps a single RESP simple/header/inline line (64 KiB).
	MaxLineLen = 64 * 1024
	// MaxArrayLen caps elements in a RESP array/map/set/push/attribute aggregate.
	MaxArrayLen = 65536
	// MaxNestDepth caps recursive aggregate nesting.
	MaxNestDepth = 16
	// maxWireCapture bounds raw byte capture kept for FrameLog HEX previews.
	maxWireCapture = 4096
)

// Kind identifies the RESP2/RESP3 wire type prefix byte.
type Kind byte

const (
	KindSimpleString Kind = '+' // RESP2/3 simple string
	KindError        Kind = '-' // RESP2/3 simple error
	KindInteger      Kind = ':' // RESP2/3 signed 64-bit integer
	KindBulkString   Kind = '$' // RESP2/3 binary-safe bulk string (Null=true => $-1)
	KindArray        Kind = '*' // RESP2/3 array (Null=true => *-1)
	KindNull         Kind = '_' // RESP3 explicit null
	KindBool         Kind = '#' // RESP3 boolean (#t / #f)
	KindDouble       Kind = ',' // RESP3 IEEE 754 float64 (supports inf/-inf/nan)
	KindBigNumber    Kind = '(' // RESP3 arbitrary-precision signed integer
	KindBlobError    Kind = '!' // RESP3 binary-safe error
	KindVerbatim     Kind = '=' // RESP3 verbatim string (3-byte format + ':')
	KindMap          Kind = '%' // RESP3 map (ordered KV pairs)
	KindSet          Kind = '~' // RESP3 unordered set
	KindPush         Kind = '>' // RESP3 out-of-band push frame
	KindAttribute    Kind = '|' // RESP3 attribute metadata map
)

// Pair is an ordered key-value entry used in RESP3 maps and attributes.
type Pair struct {
	Key Value
	Val Value
}

// Value represents any decoded or outgoing RESP2/RESP3 value.
type Value struct {
	Kind       Kind
	Null       bool
	Str        string
	Int        int64
	Float      float64
	FloatRaw   string
	Bool       bool
	Big        string
	VerbFormat string // 3-byte format tag for KindVerbatim, e.g. "txt", "mkd", "bin"
	Array      []Value
	KV         []Pair
	Attrs      []Pair
}

// PairView is a JSON-safe key-value pair for UI/RPC responses (zero []byte).
type PairView struct {
	Key ValueView `json:"key"`
	Val ValueView `json:"val"`
}

// ValueView is a JSON-safe representation of a RESP2/RESP3 Value (zero []byte).
type ValueView struct {
	Type       string      `json:"type"`
	Prefix     string      `json:"prefix"`
	Null       bool        `json:"null,omitempty"`
	Str        string      `json:"str,omitempty"`
	Int        int64       `json:"int,omitempty"`
	Float      string      `json:"float,omitempty"`
	Bool       bool        `json:"bool,omitempty"`
	VerbFormat string      `json:"verbFormat,omitempty"`
	Array      []ValueView `json:"array,omitempty"`
	Entries    []PairView  `json:"entries,omitempty"`
	Attrs      []PairView  `json:"attrs,omitempty"`
	Display    string      `json:"display"`
}

// Constructors for RESP2/RESP3 values.
func SimpleStr(s string) Value {
	return Value{Kind: KindSimpleString, Str: sanitizeLine(s)}
}
func ErrVal(s string) Value {
	return Value{Kind: KindError, Str: sanitizeLine(s)}
}
func IntVal(n int64) Value {
	return Value{Kind: KindInteger, Int: n}
}
func BulkStr(s string) Value {
	return Value{Kind: KindBulkString, Str: s}
}
func NullBulk(proto int) Value {
	if proto >= 3 {
		return Value{Kind: KindNull, Null: true}
	}
	return Value{Kind: KindBulkString, Null: true}
}
func NullArray(proto int) Value {
	if proto >= 3 {
		return Value{Kind: KindNull, Null: true}
	}
	return Value{Kind: KindArray, Null: true}
}
func NullVal() Value {
	return Value{Kind: KindNull, Null: true}
}
func ArrayVal(items ...Value) Value {
	if items == nil {
		items = []Value{}
	}
	return Value{Kind: KindArray, Array: items}
}
func BoolVal(b bool) Value {
	return Value{Kind: KindBool, Bool: b}
}
func DoubleVal(f float64) Value {
	return Value{Kind: KindDouble, Float: f, FloatRaw: formatRESPFloat(f)}
}
func BigNumVal(digits string) Value {
	return Value{Kind: KindBigNumber, Big: sanitizeLine(digits)}
}
func BlobErr(s string) Value {
	return Value{Kind: KindBlobError, Str: s}
}
func VerbatimStr(format, s string) Value {
	if len(format) != 3 {
		format = "txt"
	}
	return Value{Kind: KindVerbatim, VerbFormat: format, Str: s}
}
func MapVal(pairs ...Pair) Value {
	if pairs == nil {
		pairs = []Pair{}
	}
	return Value{Kind: KindMap, KV: pairs}
}
func SetVal(items ...Value) Value {
	if items == nil {
		items = []Value{}
	}
	return Value{Kind: KindSet, Array: items}
}
func PushVal(items ...Value) Value {
	if items == nil {
		items = []Value{}
	}
	return Value{Kind: KindPush, Array: items}
}
func AttrVal(pairs ...Pair) Value {
	if pairs == nil {
		pairs = []Pair{}
	}
	return Value{Kind: KindAttribute, KV: pairs}
}

func sanitizeLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func formatRESPFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	default:
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
}

// KindName returns a readable name for a RESP prefix byte.
func KindName(k Kind) string {
	switch k {
	case KindSimpleString:
		return "SimpleString"
	case KindError:
		return "SimpleError"
	case KindInteger:
		return "Integer"
	case KindBulkString:
		return "BulkString"
	case KindArray:
		return "Array"
	case KindNull:
		return "Null"
	case KindBool:
		return "Boolean"
	case KindDouble:
		return "Double"
	case KindBigNumber:
		return "BigNumber"
	case KindBlobError:
		return "BlobError"
	case KindVerbatim:
		return "VerbatimString"
	case KindMap:
		return "Map"
	case KindSet:
		return "Set"
	case KindPush:
		return "Push"
	case KindAttribute:
		return "Attribute"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", byte(k))
	}
}

// IsErrorValue reports whether v is a RESP error (`-` or `!`).
func (v Value) IsErrorValue() bool {
	return v.Kind == KindError || v.Kind == KindBlobError
}

// IsNull reports whether v represents null (`_`, `$-1`, or `*-1`).
func (v Value) IsNull() bool {
	return v.Kind == KindNull || v.Null
}

// ToView converts a Value to a JSON-safe ValueView.
func (v Value) ToView() ValueView {
	out := ValueView{
		Type:    KindName(v.Kind),
		Prefix:  string(byte(v.Kind)),
		Null:    v.IsNull(),
		Display: FormatValueCompact(v),
	}
	if len(v.Attrs) > 0 {
		out.Attrs = make([]PairView, len(v.Attrs))
		for i, kv := range v.Attrs {
			out.Attrs[i] = PairView{Key: kv.Key.ToView(), Val: kv.Val.ToView()}
		}
	}
	switch v.Kind {
	case KindSimpleString, KindError, KindBulkString, KindBlobError:
		if !v.Null {
			out.Str = v.Str
		}
	case KindVerbatim:
		out.VerbFormat = v.VerbFormat
		out.Str = v.Str
	case KindInteger:
		out.Int = v.Int
	case KindBool:
		out.Bool = v.Bool
	case KindDouble:
		if v.FloatRaw != "" {
			out.Float = v.FloatRaw
		} else {
			out.Float = formatRESPFloat(v.Float)
		}
	case KindBigNumber:
		out.Str = v.Big
	case KindArray, KindSet, KindPush:
		if !v.Null && len(v.Array) > 0 {
			out.Array = make([]ValueView, len(v.Array))
			for i, el := range v.Array {
				out.Array[i] = el.ToView()
			}
		}
	case KindMap, KindAttribute:
		if len(v.KV) > 0 {
			out.Entries = make([]PairView, len(v.KV))
			for i, kv := range v.KV {
				out.Entries[i] = PairView{Key: kv.Key.ToView(), Val: kv.Val.ToView()}
			}
		}
	}
	return out
}

// FormatValueCompact formats a Value into a concise human-readable string.
func FormatValueCompact(v Value) string {
	return formatValueCompactDepth(v, 0)
}

func formatValueCompactDepth(v Value, depth int) string {
	if depth > 4 {
		return "..."
	}
	switch v.Kind {
	case KindNull:
		return "(nil)"
	case KindSimpleString:
		return v.Str
	case KindError:
		return "-" + v.Str
	case KindBlobError:
		return "!" + sanitizeLine(v.Str)
	case KindInteger:
		return strconv.FormatInt(v.Int, 10)
	case KindBool:
		if v.Bool {
			return "true"
		}
		return "false"
	case KindDouble:
		if v.FloatRaw != "" {
			return v.FloatRaw
		}
		return formatRESPFloat(v.Float)
	case KindBigNumber:
		return v.Big
	case KindBulkString:
		if v.Null {
			return "(nil)"
		}
		return truncateStr(v.Str, 120)
	case KindVerbatim:
		return fmt.Sprintf("%s:%s", v.VerbFormat, truncateStr(v.Str, 120))
	case KindArray, KindSet, KindPush:
		if v.Null {
			return "(nil)"
		}
		limit := len(v.Array)
		if limit > 8 {
			limit = 8
		}
		parts := make([]string, 0, limit+1)
		for i := 0; i < limit; i++ {
			parts = append(parts, formatValueCompactDepth(v.Array[i], depth+1))
		}
		if len(v.Array) > limit {
			parts = append(parts, fmt.Sprintf("...(+%d)", len(v.Array)-limit))
		}
		switch v.Kind {
		case KindSet:
			return "{" + strings.Join(parts, ", ") + "}"
		case KindPush:
			return "push[" + strings.Join(parts, ", ") + "]"
		default:
			return "[" + strings.Join(parts, ", ") + "]"
		}
	case KindMap, KindAttribute:
		limit := len(v.KV)
		if limit > 8 {
			limit = 8
		}
		parts := make([]string, 0, limit+1)
		for i := 0; i < limit; i++ {
			parts = append(parts, fmt.Sprintf("%s=%s",
				formatValueCompactDepth(v.KV[i].Key, depth+1),
				formatValueCompactDepth(v.KV[i].Val, depth+1)))
		}
		if len(v.KV) > limit {
			parts = append(parts, fmt.Sprintf("...(+%d)", len(v.KV)-limit))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	default:
		return "(unknown)"
	}
}

func truncateStr(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}

// Encode serializes v into its exact RESP2/RESP3 wire representation.
func Encode(v Value) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeInto(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeInto(buf *bytes.Buffer, v Value, depth int) error {
	if depth > MaxNestDepth {
		return errors.New(core.Tr("RESP 编码嵌套过深", "RESP encode nesting too deep"))
	}
	if len(v.Attrs) > 0 && v.Kind != KindAttribute {
		buf.WriteByte(byte(KindAttribute))
		buf.WriteString(strconv.Itoa(len(v.Attrs)))
		buf.WriteString("\r\n")
		for _, kv := range v.Attrs {
			if err := encodeInto(buf, kv.Key, depth+1); err != nil {
				return err
			}
			if err := encodeInto(buf, kv.Val, depth+1); err != nil {
				return err
			}
		}
	}
	switch v.Kind {
	case KindSimpleString:
		buf.WriteByte('+')
		buf.WriteString(sanitizeLine(v.Str))
		buf.WriteString("\r\n")
	case KindError:
		buf.WriteByte('-')
		buf.WriteString(sanitizeLine(v.Str))
		buf.WriteString("\r\n")
	case KindInteger:
		buf.WriteByte(':')
		buf.WriteString(strconv.FormatInt(v.Int, 10))
		buf.WriteString("\r\n")
	case KindBulkString:
		if v.Null {
			buf.WriteString("$-1\r\n")
			return nil
		}
		buf.WriteByte('$')
		buf.WriteString(strconv.Itoa(len(v.Str)))
		buf.WriteString("\r\n")
		buf.WriteString(v.Str)
		buf.WriteString("\r\n")
	case KindBlobError:
		buf.WriteByte('!')
		buf.WriteString(strconv.Itoa(len(v.Str)))
		buf.WriteString("\r\n")
		buf.WriteString(v.Str)
		buf.WriteString("\r\n")
	case KindVerbatim:
		tag := v.VerbFormat
		if len(tag) != 3 {
			tag = "txt"
		}
		total := 4 + len(v.Str)
		buf.WriteByte('=')
		buf.WriteString(strconv.Itoa(total))
		buf.WriteString("\r\n")
		buf.WriteString(tag)
		buf.WriteByte(':')
		buf.WriteString(v.Str)
		buf.WriteString("\r\n")
	case KindNull:
		buf.WriteString("_\r\n")
	case KindBool:
		if v.Bool {
			buf.WriteString("#t\r\n")
		} else {
			buf.WriteString("#f\r\n")
		}
	case KindDouble:
		buf.WriteByte(',')
		if v.FloatRaw != "" {
			buf.WriteString(sanitizeLine(v.FloatRaw))
		} else {
			buf.WriteString(formatRESPFloat(v.Float))
		}
		buf.WriteString("\r\n")
	case KindBigNumber:
		if v.Big == "" {
			return errors.New(core.Tr("RESP BigNumber 不能为空", "RESP BigNumber cannot be empty"))
		}
		buf.WriteByte('(')
		buf.WriteString(sanitizeLine(v.Big))
		buf.WriteString("\r\n")
	case KindArray:
		if v.Null {
			buf.WriteString("*-1\r\n")
			return nil
		}
		buf.WriteByte('*')
		buf.WriteString(strconv.Itoa(len(v.Array)))
		buf.WriteString("\r\n")
		for _, el := range v.Array {
			if err := encodeInto(buf, el, depth+1); err != nil {
				return err
			}
		}
	case KindSet:
		buf.WriteByte('~')
		buf.WriteString(strconv.Itoa(len(v.Array)))
		buf.WriteString("\r\n")
		for _, el := range v.Array {
			if err := encodeInto(buf, el, depth+1); err != nil {
				return err
			}
		}
	case KindPush:
		buf.WriteByte('>')
		buf.WriteString(strconv.Itoa(len(v.Array)))
		buf.WriteString("\r\n")
		for _, el := range v.Array {
			if err := encodeInto(buf, el, depth+1); err != nil {
				return err
			}
		}
	case KindMap, KindAttribute:
		buf.WriteByte(byte(v.Kind))
		buf.WriteString(strconv.Itoa(len(v.KV)))
		buf.WriteString("\r\n")
		for _, kv := range v.KV {
			if err := encodeInto(buf, kv.Key, depth+1); err != nil {
				return err
			}
			if err := encodeInto(buf, kv.Val, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf(core.Tr("不支持的 RESP 类型前缀: 0x%02X", "Unsupported RESP type prefix: 0x%02X"), byte(v.Kind))
	}
	return nil
}

// EncodeCommand encodes a Redis command as a RESP2 array of bulk strings.
func EncodeCommand(args ...string) []byte {
	var buf bytes.Buffer
	buf.WriteByte('*')
	buf.WriteString(strconv.Itoa(len(args)))
	buf.WriteString("\r\n")
	for _, a := range args {
		buf.WriteByte('$')
		buf.WriteString(strconv.Itoa(len(a)))
		buf.WriteString("\r\n")
		buf.WriteString(a)
		buf.WriteString("\r\n")
	}
	return buf.Bytes()
}

type wireRecorder struct {
	buf bytes.Buffer
}

func (w *wireRecorder) record(b []byte) {
	rem := maxWireCapture - w.buf.Len()
	if rem <= 0 || len(b) == 0 {
		return
	}
	if len(b) > rem {
		w.buf.Write(b[:rem])
		return
	}
	w.buf.Write(b)
}

func (w *wireRecorder) bytes() []byte {
	return w.buf.Bytes()
}

func readCRLFLine(br *bufio.Reader, maxLen int, rec *wireRecorder) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			if rec != nil {
				rec.record(frag)
			}
			if len(line)+len(frag) > maxLen {
				return nil, fmt.Errorf(core.Tr("协议错误：单行长度超过上限 %d", "Protocol error: line length exceeds limit %d"), maxLen)
			}
			line = append(line, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return nil, err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return nil, errors.New(core.Tr("协议错误：期望 CRLF 行尾", "Protocol error: expected CRLF line ending"))
	}
	return line[:len(line)-2], nil
}

// ReadValue decodes a single RESP2/RESP3 value from br using io.ReadFull for
// length-prefixed payloads. Leading RESP3 attribute frames (`|`) are attached
// to the returned primary Value.Attrs.
func ReadValue(br *bufio.Reader, maxBulkLen int) (Value, []byte, error) {
	if maxBulkLen <= 0 {
		maxBulkLen = DefaultMaxBulkLen
	}
	rec := &wireRecorder{}
	val, err := readValueInto(br, maxBulkLen, 0, rec)
	return val, rec.bytes(), err
}

func readValueInto(br *bufio.Reader, maxBulkLen, depth int, rec *wireRecorder) (Value, error) {
	if depth > MaxNestDepth {
		return Value{}, errors.New(core.Tr("协议错误：RESP 嵌套层数超限", "Protocol error: RESP nesting depth exceeded"))
	}
	var attrs []Pair
	for {
		line, err := readCRLFLine(br, MaxLineLen, rec)
		if err != nil {
			return Value{}, err
		}
		if len(line) == 0 {
			return Value{}, errors.New(core.Tr("协议错误：空 RESP 行", "Protocol error: empty RESP line"))
		}
		prefix := Kind(line[0])
		rest := string(line[1:])
		switch prefix {
		case KindAttribute:
			n, perr := strconv.Atoi(rest)
			if perr != nil || n < 0 || n > MaxArrayLen {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法属性长度 %q", "Protocol error: invalid attribute length %q"), rest)
			}
			for i := 0; i < n; i++ {
				k, kerr := readValueInto(br, maxBulkLen, depth+1, rec)
				if kerr != nil {
					return Value{}, kerr
				}
				v, verr := readValueInto(br, maxBulkLen, depth+1, rec)
				if verr != nil {
					return Value{}, verr
				}
				attrs = append(attrs, Pair{Key: k, Val: v})
			}
			continue

		case KindSimpleString:
			return Value{Kind: KindSimpleString, Str: rest, Attrs: attrs}, nil

		case KindError:
			return Value{Kind: KindError, Str: rest, Attrs: attrs}, nil

		case KindInteger:
			n, perr := strconv.ParseInt(rest, 10, 64)
			if perr != nil {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法整数 %q", "Protocol error: invalid integer %q"), rest)
			}
			return Value{Kind: KindInteger, Int: n, Attrs: attrs}, nil

		case KindNull:
			if rest != "" {
				return Value{}, fmt.Errorf(core.Tr("协议错误：Null 后存在多余字符 %q", "Protocol error: unexpected data after null %q"), rest)
			}
			return Value{Kind: KindNull, Null: true, Attrs: attrs}, nil

		case KindBool:
			switch rest {
			case "t":
				return Value{Kind: KindBool, Bool: true, Attrs: attrs}, nil
			case "f":
				return Value{Kind: KindBool, Bool: false, Attrs: attrs}, nil
			default:
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法布尔值 %q", "Protocol error: invalid boolean %q"), rest)
			}

		case KindDouble:
			f, perr := parseRESPFloat(rest)
			if perr != nil {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法浮点数 %q", "Protocol error: invalid double %q"), rest)
			}
			return Value{Kind: KindDouble, Float: f, FloatRaw: rest, Attrs: attrs}, nil

		case KindBigNumber:
			if !isValidBigNumber(rest) {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法大整数 %q", "Protocol error: invalid big number %q"), rest)
			}
			return Value{Kind: KindBigNumber, Big: rest, Attrs: attrs}, nil

		case KindBulkString, KindBlobError, KindVerbatim:
			n, perr := strconv.Atoi(rest)
			if perr != nil {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法块长度 %q", "Protocol error: invalid bulk length %q"), rest)
			}
			if prefix == KindBulkString && n == -1 {
				return Value{Kind: KindBulkString, Null: true, Attrs: attrs}, nil
			}
			if n < 0 {
				return Value{}, fmt.Errorf(core.Tr("协议错误：负块长度 %d", "Protocol error: negative bulk length %d"), n)
			}
			if n > maxBulkLen {
				return Value{}, fmt.Errorf(core.Tr("协议错误：块长度 %d 超过上限 %d", "Protocol error: invalid bulk length %d exceeds max %d"), n, maxBulkLen)
			}
			payload := make([]byte, n+2)
			if _, rerr := io.ReadFull(br, payload); rerr != nil {
				return Value{}, rerr
			}
			rec.record(payload)
			if payload[n] != '\r' || payload[n+1] != '\n' {
				return Value{}, errors.New(core.Tr("协议错误：块载荷缺少结尾 CRLF", "Protocol error: bulk payload missing trailing CRLF"))
			}
			data := payload[:n]
			if prefix == KindVerbatim {
				if n < 4 || data[3] != ':' {
					return Value{}, errors.New(core.Tr("协议错误：Verbatim 字符串缺少 3 字节格式前缀与冒号", "Protocol error: verbatim string missing 3-byte format tag and colon"))
				}
				return Value{Kind: KindVerbatim, VerbFormat: string(data[:3]), Str: string(data[4:]), Attrs: attrs}, nil
			}
			return Value{Kind: prefix, Str: string(data), Attrs: attrs}, nil

		case KindArray, KindSet, KindPush:
			n, perr := strconv.Atoi(rest)
			if perr != nil {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法集合长度 %q", "Protocol error: invalid multibulk length %q"), rest)
			}
			if prefix == KindArray && n == -1 {
				return Value{Kind: KindArray, Null: true, Attrs: attrs}, nil
			}
			if n < 0 || n > MaxArrayLen {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法集合长度 %d", "Protocol error: invalid multibulk length %d"), n)
			}
			items := make([]Value, n)
			for i := 0; i < n; i++ {
				el, eerr := readValueInto(br, maxBulkLen, depth+1, rec)
				if eerr != nil {
					return Value{}, eerr
				}
				items[i] = el
			}
			return Value{Kind: prefix, Array: items, Attrs: attrs}, nil

		case KindMap:
			n, perr := strconv.Atoi(rest)
			if perr != nil || n < 0 || n > MaxArrayLen {
				return Value{}, fmt.Errorf(core.Tr("协议错误：非法映射长度 %q", "Protocol error: invalid map length %q"), rest)
			}
			pairs := make([]Pair, n)
			for i := 0; i < n; i++ {
				k, kerr := readValueInto(br, maxBulkLen, depth+1, rec)
				if kerr != nil {
					return Value{}, kerr
				}
				v, verr := readValueInto(br, maxBulkLen, depth+1, rec)
				if verr != nil {
					return Value{}, verr
				}
				pairs[i] = Pair{Key: k, Val: v}
			}
			return Value{Kind: KindMap, KV: pairs, Attrs: attrs}, nil

		default:
			return Value{}, fmt.Errorf(core.Tr("协议错误：未知 RESP 类型字节 0x%02X", "Protocol error: unknown RESP type byte 0x%02X"), byte(prefix))
		}
	}
}

func parseRESPFloat(s string) (float64, error) {
	switch strings.ToLower(s) {
	case "inf", "+inf":
		return math.Inf(1), nil
	case "-inf":
		return math.Inf(-1), nil
	case "nan":
		return math.NaN(), nil
	default:
		return strconv.ParseFloat(s, 64)
	}
}

func isValidBigNumber(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' || s[0] == '+' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ReadCommand reads either a RESP multibulk command (*N...) or an inline command
// line from br. Empty inline lines return nil args with nil error.
func ReadCommand(br *bufio.Reader, maxBulkLen int) (args []string, inline bool, rawWire []byte, err error) {
	if maxBulkLen <= 0 {
		maxBulkLen = DefaultMaxBulkLen
	}
	head, err := br.Peek(1)
	if err != nil {
		return nil, false, nil, err
	}
	rec := &wireRecorder{}
	if head[0] == '*' {
		val, rerr := readValueInto(br, maxBulkLen, 0, rec)
		if rerr != nil {
			return nil, false, rec.bytes(), rerr
		}
		if val.Kind != KindArray || val.Null {
			return nil, false, rec.bytes(), errors.New(core.Tr("协议错误：命令必须为非空数组", "Protocol error: command must be non-null multibulk array"))
		}
		out := make([]string, 0, len(val.Array))
		for _, el := range val.Array {
			switch el.Kind {
			case KindBulkString:
				if el.Null {
					return nil, false, rec.bytes(), errors.New(core.Tr("协议错误：命令参数不能为 null", "Protocol error: null bulk argument"))
				}
				out = append(out, el.Str)
			case KindSimpleString, KindVerbatim:
				out = append(out, el.Str)
			default:
				return nil, false, rec.bytes(), fmt.Errorf(core.Tr("协议错误：期望块字符串参数，收到 %s", "Protocol error: expected '$' bulk argument, got %s"), KindName(el.Kind))
			}
		}
		return out, false, rec.bytes(), nil
	}

	// Inline command: allow CRLF (preferred) or bare LF.
	var line []byte
	for {
		frag, rerr := br.ReadSlice('\n')
		if len(frag) > 0 {
			rec.record(frag)
			if len(line)+len(frag) > MaxLineLen {
				return nil, true, rec.bytes(), fmt.Errorf(core.Tr("协议错误：内联命令长度超过上限 %d", "Protocol error: inline command length exceeds %d"), MaxLineLen)
			}
			line = append(line, frag...)
		}
		if rerr == nil {
			break
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		return nil, true, rec.bytes(), rerr
	}
	trimmed := bytes.TrimRight(line, "\r\n")
	if len(bytes.TrimSpace(trimmed)) == 0 {
		return nil, true, rec.bytes(), nil
	}
	parsed, perr := ParseInlineArgs(string(trimmed))
	if perr != nil {
		return nil, true, rec.bytes(), perr
	}
	return parsed, true, rec.bytes(), nil
}

// ParseInlineArgs splits a Redis inline command line honoring single and double quotes.
func ParseInlineArgs(s string) ([]string, error) {
	var args []string
	i, n := 0, len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		var tok bytes.Buffer
		for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
			switch s[i] {
			case '"':
				i++
				closed := false
				for i < n {
					c := s[i]
					if c == '"' {
						i++
						closed = true
						break
					}
					if c == '\\' && i+1 < n {
						i++
						switch s[i] {
						case 'n':
							tok.WriteByte('\n')
						case 'r':
							tok.WriteByte('\r')
						case 't':
							tok.WriteByte('\t')
						case 'b':
							tok.WriteByte('\b')
						case 'a':
							tok.WriteByte('\a')
						case 'x':
							if i+2 < n {
								if b, err := hex.DecodeString(s[i+1 : i+3]); err == nil && len(b) == 1 {
									tok.WriteByte(b[0])
									i += 2
									break
								}
							}
							tok.WriteByte('x')
						default:
							tok.WriteByte(s[i])
						}
						i++
						continue
					}
					tok.WriteByte(c)
					i++
				}
				if !closed {
					return nil, errors.New(core.Tr("协议错误：双引号未闭合", "Protocol error: unbalanced quotes in request"))
				}
			case '\'':
				i++
				closed := false
				for i < n {
					c := s[i]
					if c == '\'' {
						i++
						closed = true
						break
					}
					if c == '\\' && i+1 < n && s[i+1] == '\'' {
						tok.WriteByte('\'')
						i += 2
						continue
					}
					tok.WriteByte(c)
					i++
				}
				if !closed {
					return nil, errors.New(core.Tr("协议错误：单引号未闭合", "Protocol error: unbalanced quotes in request"))
				}
			default:
				tok.WriteByte(s[i])
				i++
			}
		}
		args = append(args, tok.String())
	}
	return args, nil
}

// QuoteInline formats args into a readable inline command string (used for logs/UI).
func QuoteInline(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\r\n\"") {
			parts[i] = strconv.Quote(a)
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

// BytesToHex renders up to 256 bytes as uppercase space-separated hex.
func BytesToHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	truncated := false
	if len(b) > 256 {
		b = b[:256]
		truncated = true
	}
	s := core.FormatHexBytes(b)
	if truncated {
		return s + " ..."
	}
	return s
}

// EncodeInline returns CRLF-terminated inline wire bytes for masked logs.
func EncodeInline(args []string) []byte {
	return []byte(QuoteInline(args) + "\r\n")
}
