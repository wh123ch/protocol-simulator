package sqlserver

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// TABULAR_RESULT token IDs (MS-TDS 2.2.4.2).
const (
	TokReturnStatus  uint8 = 0x79
	TokColMetadata   uint8 = 0x81
	TokTabName       uint8 = 0xA4
	TokColInfo       uint8 = 0xA5
	TokOrder         uint8 = 0xA9
	TokError         uint8 = 0xAA
	TokInfo          uint8 = 0xAB
	TokReturnValue   uint8 = 0xAC
	TokLoginAck      uint8 = 0xAD
	TokFeatureExtAck uint8 = 0xAE
	TokRow           uint8 = 0xD1
	TokNBCRow        uint8 = 0xD2
	TokEnvChange     uint8 = 0xE3
	TokSSPI          uint8 = 0xED
	TokFedAuthInfo   uint8 = 0xEE
	TokDone          uint8 = 0xFD
	TokDoneProc      uint8 = 0xFE
	TokDoneInProc    uint8 = 0xFF
)

// DONE token status flags (MS-TDS 2.2.7.6).
const (
	DoneFinal    uint16 = 0x0000
	DoneMore     uint16 = 0x0001
	DoneError    uint16 = 0x0002
	DoneInXact   uint16 = 0x0004
	DoneCount    uint16 = 0x0010
	DoneAttn     uint16 = 0x0020
	DoneSrvError uint16 = 0x0100
)

// Common CurCmd values in DONE tokens.
const (
	CmdNone   uint16 = 0x0000
	CmdSelect uint16 = 0x00C1
	CmdInsert uint16 = 0x00C3
	CmdDelete uint16 = 0x00C4
	CmdUpdate uint16 = 0x00C5
	CmdProc   uint16 = 0x00E0
)

// ENVCHANGE types (MS-TDS 2.2.7.9).
const (
	EnvDatabase     uint8 = 1
	EnvLanguage     uint8 = 2
	EnvCharset      uint8 = 3
	EnvPacketSize   uint8 = 4
	EnvSqlCollation uint8 = 7
	EnvBeginTran    uint8 = 8
	EnvCommitTran   uint8 = 9
	EnvRollbackTran uint8 = 10
	EnvResetConnAck uint8 = 18
)

// TDS data type IDs (MS-TDS 2.2.5.4).
const (
	TypeNull       uint8 = 0x1F
	TypeGUID       uint8 = 0x24
	TypeIntN       uint8 = 0x26
	TypeVarChar    uint8 = 0x27
	TypeDateN      uint8 = 0x28
	TypeTimeN      uint8 = 0x29
	TypeDateTime2N uint8 = 0x2A
	TypeChar       uint8 = 0x2F
	TypeInt1       uint8 = 0x30
	TypeBit        uint8 = 0x32
	TypeInt2       uint8 = 0x34
	TypeInt4       uint8 = 0x38
	TypeDateTime4  uint8 = 0x3A
	TypeFlt4       uint8 = 0x3B
	TypeMoney      uint8 = 0x3C
	TypeDateTime   uint8 = 0x3D
	TypeFlt8       uint8 = 0x3E
	TypeBitN       uint8 = 0x68
	TypeDecimalN   uint8 = 0x6A
	TypeNumericN   uint8 = 0x6C
	TypeFltN       uint8 = 0x6D
	TypeMoneyN     uint8 = 0x6E
	TypeDateTimeN  uint8 = 0x6F
	TypeInt8       uint8 = 0x7F
	TypeBigVarBin  uint8 = 0xA5
	TypeBigVarChar uint8 = 0xA7
	TypeBigBinary  uint8 = 0xAD
	TypeBigChar    uint8 = 0xAF
	TypeNVarChar   uint8 = 0xE7
	TypeNChar      uint8 = 0xEF
)

// Column flags.
const (
	ColFlagNullable uint16 = 0x0001
)

// Internal stored procedure IDs for RPC_REQUEST.
const (
	ProcIDExecuteSQL uint16 = 10
)

// RPC option flags and parameter status flags.
const (
	RPCOptWithRecomp     uint16 = 0x0001
	RPCOptNoMetadata     uint16 = 0x0002
	RPCOptReuseMetadata  uint16 = 0x0004
	RPCParamStatusByRef  uint8  = 0x01
	RPCParamStatusDefVal uint8  = 0x02
)

// DefaultCollation is SQL_Latin1_General_CP1_CI_AS (5 bytes).
var DefaultCollation = [5]byte{0x09, 0x04, 0xD0, 0x00, 0x34}

var sqlEpoch = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)

// ColumnMeta describes a column in COLMETADATA (0x81).
type ColumnMeta struct {
	Name      string
	UserType  uint32
	Flags     uint16
	TypeID    uint8
	MaxLen    uint16
	Precision uint8
	Scale     uint8
	Collation [5]byte
}

// DoneToken represents DONE (0xFD), DONEPROC (0xFE), or DONEINPROC (0xFF).
type DoneToken struct {
	TokenID  uint8
	Status   uint16
	CurCmd   uint16
	RowCount uint64
}

// EnvChangeToken represents ENVCHANGE (0xE3).
type EnvChangeToken struct {
	Type     uint8
	NewValue string
	OldValue string
	NewBytes []byte
}

// LoginAckToken represents LOGINACK (0xAD).
type LoginAckToken struct {
	Interface  uint8
	TDSVersion uint32
	ProgName   string
	ProgVer    [4]byte
}

// MessageToken represents ERROR (0xAA) or INFO (0xAB).
type MessageToken struct {
	IsError    bool
	Number     int32
	State      uint8
	Class      uint8
	Message    string
	ServerName string
	ProcName   string
	LineNo     int32
}

// RPCParam describes a typed RPC_REQUEST parameter.
type RPCParam struct {
	Name      string
	Status    uint8
	TypeID    uint8
	MaxLen    uint16
	Precision uint8
	Scale     uint8
	Collation [5]byte
	IsNull    bool
	Value     any
}

// RPCRequest describes a decoded RPC_REQUEST (0x03) payload.
type RPCRequest struct {
	Headers     AllHeaderInfo
	UseProcID   bool
	ProcID      uint16
	ProcName    string
	OptionFlags uint16
	Params      []RPCParam
}

// ParsedTokenStream collects all decoded tokens from a TABULAR_RESULT payload.
type ParsedTokenStream struct {
	ReturnStatus *int32
	Columns      []ColumnMeta
	Rows         [][]any
	Done         []DoneToken
	EnvChanges   []EnvChangeToken
	LoginAck     *LoginAckToken
	Errors       []MessageToken
	Infos        []MessageToken
	TokenOrder   []uint8
}

func writeBVarChar(w *bytes.Buffer, s string) {
	b := encodeUTF16LE(s)
	n := len(b) / 2
	if n > 255 {
		n = 255
		b = b[:510]
	}
	w.WriteByte(uint8(n))
	w.Write(b)
}

func readBVarChar(r *bytes.Reader) (string, error) {
	n, err := r.ReadByte()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	b := make([]byte, int(n)*2)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return decodeUTF16LE(b), nil
}

func writeUsVarChar(w *bytes.Buffer, s string) {
	b := encodeUTF16LE(s)
	n := len(b) / 2
	if n > 0xFFFF {
		n = 0xFFFF
		b = b[:0xFFFF*2]
	}
	_ = binary.Write(w, binary.LittleEndian, uint16(n))
	w.Write(b)
}

func readUsVarChar(r *bytes.Reader) (string, error) {
	var n uint16
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	b := make([]byte, int(n)*2)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return decodeUTF16LE(b), nil
}

func readBVarByte(r *bytes.Reader) ([]byte, error) {
	n, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, int(n))
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func encodeEnvChangeString(envType uint8, newVal, oldVal string) []byte {
	var inner bytes.Buffer
	inner.WriteByte(envType)
	writeBVarChar(&inner, newVal)
	writeBVarChar(&inner, oldVal)

	var out bytes.Buffer
	out.WriteByte(TokEnvChange)
	_ = binary.Write(&out, binary.LittleEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

func encodeEnvChangeCollation(coll [5]byte) []byte {
	var inner bytes.Buffer
	inner.WriteByte(EnvSqlCollation)
	inner.WriteByte(5)
	inner.Write(coll[:])
	inner.WriteByte(0)

	var out bytes.Buffer
	out.WriteByte(TokEnvChange)
	_ = binary.Write(&out, binary.LittleEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

func encodeEnvChangeResetConnAck() []byte {
	var inner bytes.Buffer
	inner.WriteByte(EnvResetConnAck)
	inner.WriteByte(0)
	inner.WriteByte(0)

	var out bytes.Buffer
	out.WriteByte(TokEnvChange)
	_ = binary.Write(&out, binary.LittleEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

// encodeLoginAck writes LOGINACK (0xAD). Note TDSVersion is Big-Endian per MS-TDS 2.2.7.13.
func encodeLoginAck(tdsVer uint32, progName string, progVer [4]byte) []byte {
	var inner bytes.Buffer
	inner.WriteByte(0x01) // T-SQL interface
	_ = binary.Write(&inner, binary.BigEndian, tdsVer)
	writeBVarChar(&inner, progName)
	inner.Write(progVer[:])

	var out bytes.Buffer
	out.WriteByte(TokLoginAck)
	_ = binary.Write(&out, binary.LittleEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

func encodeMsgToken(tokID uint8, number int32, state, class uint8, msg, serverName, procName string, lineNo int32) []byte {
	var inner bytes.Buffer
	_ = binary.Write(&inner, binary.LittleEndian, number)
	inner.WriteByte(state)
	inner.WriteByte(class)
	writeUsVarChar(&inner, msg)
	writeBVarChar(&inner, serverName)
	writeBVarChar(&inner, procName)
	_ = binary.Write(&inner, binary.LittleEndian, lineNo)

	var out bytes.Buffer
	out.WriteByte(tokID)
	_ = binary.Write(&out, binary.LittleEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

func encodeErrorToken(number int32, state, class uint8, msg, serverName, procName string, lineNo int32) []byte {
	return encodeMsgToken(TokError, number, state, class, msg, serverName, procName, lineNo)
}

func encodeInfoToken(number int32, state, class uint8, msg, serverName, procName string, lineNo int32) []byte {
	return encodeMsgToken(TokInfo, number, state, class, msg, serverName, procName, lineNo)
}

func encodeReturnStatus(status int32) []byte {
	var b [5]byte
	b[0] = TokReturnStatus
	binary.LittleEndian.PutUint32(b[1:5], uint32(status))
	return b[:]
}

func encodeDoneToken(tokID uint8, status, curCmd uint16, rowCount uint64) []byte {
	var b [13]byte
	b[0] = tokID
	binary.LittleEndian.PutUint16(b[1:3], status)
	binary.LittleEndian.PutUint16(b[3:5], curCmd)
	binary.LittleEndian.PutUint64(b[5:13], rowCount)
	return b[:]
}

func writeTypeInfo(buf *bytes.Buffer, col ColumnMeta) {
	buf.WriteByte(col.TypeID)
	switch col.TypeID {
	case TypeInt1, TypeBit, TypeInt2, TypeInt4, TypeInt8, TypeFlt4, TypeFlt8, TypeDateTime, TypeDateTime4, TypeMoney, TypeNull:
		// fixed-length, no extra metadata
	case TypeGUID:
		buf.WriteByte(16)
	case TypeIntN:
		ml := byte(col.MaxLen)
		if ml != 1 && ml != 2 && ml != 4 && ml != 8 {
			ml = 8
		}
		buf.WriteByte(ml)
	case TypeBitN:
		buf.WriteByte(1)
	case TypeFltN:
		ml := byte(col.MaxLen)
		if ml != 4 && ml != 8 {
			ml = 8
		}
		buf.WriteByte(ml)
	case TypeDateTimeN:
		ml := byte(col.MaxLen)
		if ml != 4 && ml != 8 {
			ml = 8
		}
		buf.WriteByte(ml)
	case TypeMoneyN:
		ml := byte(col.MaxLen)
		if ml != 4 && ml != 8 {
			ml = 8
		}
		buf.WriteByte(ml)
	case TypeDecimalN, TypeNumericN:
		ml := byte(col.MaxLen)
		if ml == 0 {
			ml = 17
		}
		prec := col.Precision
		if prec == 0 {
			prec = 18
		}
		buf.WriteByte(ml)
		buf.WriteByte(prec)
		buf.WriteByte(col.Scale)
	case TypeVarChar, TypeChar:
		ml := byte(col.MaxLen)
		if ml == 0 {
			ml = 255
		}
		buf.WriteByte(ml)
	case TypeBigVarChar, TypeBigChar, TypeNVarChar, TypeNChar:
		ml := col.MaxLen
		if ml == 0 {
			ml = 4000
		}
		_ = binary.Write(buf, binary.LittleEndian, ml)
		coll := col.Collation
		if coll == ([5]byte{}) {
			coll = DefaultCollation
		}
		buf.Write(coll[:])
	case TypeBigVarBin, TypeBigBinary:
		ml := col.MaxLen
		if ml == 0 {
			ml = 4000
		}
		_ = binary.Write(buf, binary.LittleEndian, ml)
	default:
		// fallback to NVARCHAR
		buf.Truncate(buf.Len() - 1)
		buf.WriteByte(TypeNVarChar)
		_ = binary.Write(buf, binary.LittleEndian, uint16(4000))
		buf.Write(DefaultCollation[:])
	}
}

func readTypeInfo(r *bytes.Reader) (ColumnMeta, error) {
	tid, err := r.ReadByte()
	if err != nil {
		return ColumnMeta{}, err
	}
	col := ColumnMeta{TypeID: tid}
	switch tid {
	case TypeInt1, TypeBit, TypeInt2, TypeInt4, TypeInt8, TypeFlt4, TypeFlt8, TypeDateTime, TypeDateTime4, TypeMoney, TypeNull, TypeDateN:
		return col, nil
	case TypeGUID, TypeIntN, TypeBitN, TypeFltN, TypeDateTimeN, TypeMoneyN, TypeVarChar, TypeChar:
		b, err := r.ReadByte()
		if err != nil {
			return ColumnMeta{}, err
		}
		col.MaxLen = uint16(b)
		return col, nil
	case TypeDecimalN, TypeNumericN:
		var meta [3]byte
		if _, err := io.ReadFull(r, meta[:]); err != nil {
			return ColumnMeta{}, err
		}
		col.MaxLen = uint16(meta[0])
		col.Precision = meta[1]
		col.Scale = meta[2]
		return col, nil
	case TypeBigVarChar, TypeBigChar, TypeNVarChar, TypeNChar:
		if err := binary.Read(r, binary.LittleEndian, &col.MaxLen); err != nil {
			return ColumnMeta{}, err
		}
		if _, err := io.ReadFull(r, col.Collation[:]); err != nil {
			return ColumnMeta{}, err
		}
		return col, nil
	case TypeBigVarBin, TypeBigBinary:
		if err := binary.Read(r, binary.LittleEndian, &col.MaxLen); err != nil {
			return ColumnMeta{}, err
		}
		return col, nil
	case TypeTimeN, TypeDateTime2N:
		b, err := r.ReadByte()
		if err != nil {
			return ColumnMeta{}, err
		}
		col.Scale = b
		return col, nil
	default:
		return ColumnMeta{}, fmt.Errorf(core.Tr("不支持的 TDS 数据类型: 0x%02X", "Unsupported TDS data type: 0x%02X"), tid)
	}
}

func encodeColMetadata(cols []ColumnMeta) []byte {
	var buf bytes.Buffer
	buf.WriteByte(TokColMetadata)
	if len(cols) == 0 {
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0xFFFF))
		return buf.Bytes()
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(cols)))
	for _, c := range cols {
		_ = binary.Write(&buf, binary.LittleEndian, c.UserType)
		flags := c.Flags
		if flags == 0 {
			flags = ColFlagNullable
		}
		_ = binary.Write(&buf, binary.LittleEndian, flags)
		writeTypeInfo(&buf, c)
		writeBVarChar(&buf, c.Name)
	}
	return buf.Bytes()
}

func encodeUUIDMixedEndian(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, errors.New(core.Tr("GUID 长度无效", "Invalid GUID length"))
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return out, err
	}
	// SQL Server mixed-endian: 4B LE, 2B LE, 2B LE, 8B BE
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:16], raw[8:16])
	return out, nil
}

func decodeUUIDMixedEndian(b []byte) string {
	if len(b) != 16 {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		b[3], b[2], b[1], b[0],
		b[5], b[4],
		b[7], b[6],
		b[8], b[9],
		b[10], b[11], b[12], b[13], b[14], b[15])
}

func encodeDateTime(t time.Time) [8]byte {
	utc := t.UTC()
	dayStart := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	days := int32(dayStart.Sub(sqlEpoch).Hours() / 24)
	secs := utc.Hour()*3600 + utc.Minute()*60 + utc.Second()
	ticks := uint32(secs*300 + (utc.Nanosecond()*300)/1e9)
	var b [8]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(days))
	binary.LittleEndian.PutUint32(b[4:8], ticks)
	return b
}

func decodeDateTime(b []byte) time.Time {
	if len(b) != 8 {
		return time.Time{}
	}
	days := int32(binary.LittleEndian.Uint32(b[0:4]))
	ticks := binary.LittleEndian.Uint32(b[4:8])
	t := sqlEpoch.Add(time.Duration(days) * 24 * time.Hour)
	ms := int64(ticks) * 1000 / 300
	return t.Add(time.Duration(ms) * time.Millisecond)
}

func encodeDecimal(s string, maxLen, scale uint8) ([]byte, error) {
	str := strings.TrimSpace(s)
	sign := uint8(1) // 1 = positive, 0 = negative
	if strings.HasPrefix(str, "-") {
		sign = 0
		str = str[1:]
	} else if strings.HasPrefix(str, "+") {
		str = str[1:]
	}
	intPart, fracPart := str, ""
	if idx := strings.IndexByte(str, '.'); idx >= 0 {
		intPart = str[:idx]
		fracPart = str[idx+1:]
	}
	for len(fracPart) < int(scale) {
		fracPart += "0"
	}
	if len(fracPart) > int(scale) {
		fracPart = fracPart[:int(scale)]
	}
	digits := intPart + fracPart
	if digits == "" {
		digits = "0"
	}
	bi, ok := new(big.Int).SetString(digits, 10)
	if !ok {
		return nil, fmt.Errorf(core.Tr("非法 DECIMAL 值: %s", "Invalid DECIMAL value: %s"), s)
	}
	if maxLen < 5 {
		maxLen = 17
	}
	numBytes := int(maxLen) - 1
	mag := make([]byte, numBytes)
	be := bi.Bytes()
	for i := 0; i < len(be) && i < numBytes; i++ {
		mag[i] = be[len(be)-1-i]
	}
	out := make([]byte, 1+numBytes)
	out[0] = sign
	copy(out[1:], mag)
	return out, nil
}

func decodeDecimal(b []byte, scale uint8) string {
	if len(b) == 0 {
		return ""
	}
	sign := b[0]
	mag := b[1:]
	be := make([]byte, len(mag))
	for i := range mag {
		be[len(mag)-1-i] = mag[i]
	}
	bi := new(big.Int).SetBytes(be)
	s := bi.String()
	if scale > 0 {
		sc := int(scale)
		for len(s) <= sc {
			s = "0" + s
		}
		s = s[:len(s)-sc] + "." + s[len(s)-sc:]
	}
	if sign == 0 && bi.Sign() != 0 {
		s = "-" + s
	}
	return s
}

func asInt64(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int8:
		return int64(x)
	case int16:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return x
	case uint8:
		return int64(x)
	case uint16:
		return int64(x)
	case uint32:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}

func asFloat64(v any) float64 {
	switch x := v.(type) {
	case float32:
		return float64(x)
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	default:
		return 0
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		return s == "1" || s == "true" || s == "yes" || s == "on"
	default:
		return false
	}
}

func writeTypedValue(buf *bytes.Buffer, col ColumnMeta, v any) {
	switch col.TypeID {
	case TypeInt1:
		buf.WriteByte(uint8(asInt64(v)))
	case TypeBit:
		if asBool(v) {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
	case TypeInt2:
		_ = binary.Write(buf, binary.LittleEndian, int16(asInt64(v)))
	case TypeInt4:
		_ = binary.Write(buf, binary.LittleEndian, int32(asInt64(v)))
	case TypeInt8:
		_ = binary.Write(buf, binary.LittleEndian, asInt64(v))
	case TypeFlt4:
		_ = binary.Write(buf, binary.LittleEndian, float32(asFloat64(v)))
	case TypeFlt8:
		_ = binary.Write(buf, binary.LittleEndian, asFloat64(v))
	case TypeDateTime:
		var t time.Time
		switch x := v.(type) {
		case time.Time:
			t = x
		case string:
			t = parseFlexibleTime(x)
		}
		dt := encodeDateTime(t)
		buf.Write(dt[:])
	case TypeIntN:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		ml := col.MaxLen
		if ml != 1 && ml != 2 && ml != 4 && ml != 8 {
			ml = 4
		}
		buf.WriteByte(byte(ml))
		n := asInt64(v)
		switch ml {
		case 1:
			buf.WriteByte(byte(n))
		case 2:
			_ = binary.Write(buf, binary.LittleEndian, int16(n))
		case 4:
			_ = binary.Write(buf, binary.LittleEndian, int32(n))
		case 8:
			_ = binary.Write(buf, binary.LittleEndian, n)
		}
	case TypeBitN:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		buf.WriteByte(1)
		if asBool(v) {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
	case TypeFltN:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		ml := col.MaxLen
		if ml != 4 && ml != 8 {
			ml = 8
		}
		buf.WriteByte(byte(ml))
		f := asFloat64(v)
		if ml == 4 {
			_ = binary.Write(buf, binary.LittleEndian, float32(f))
		} else {
			_ = binary.Write(buf, binary.LittleEndian, f)
		}
	case TypeDateTimeN:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		var t time.Time
		switch x := v.(type) {
		case time.Time:
			t = x
		case string:
			t = parseFlexibleTime(x)
		}
		dt := encodeDateTime(t)
		buf.WriteByte(8)
		buf.Write(dt[:])
	case TypeGUID:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		var g [16]byte
		switch x := v.(type) {
		case [16]byte:
			g = x
		case []byte:
			copy(g[:], x)
		case string:
			parsed, err := encodeUUIDMixedEndian(x)
			if err != nil {
				buf.WriteByte(0)
				return
			}
			g = parsed
		default:
			buf.WriteByte(0)
			return
		}
		buf.WriteByte(16)
		buf.Write(g[:])
	case TypeDecimalN, TypeNumericN:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		ml := byte(col.MaxLen)
		if ml == 0 {
			ml = 17
		}
		enc, err := encodeDecimal(fmt.Sprint(v), ml, col.Scale)
		if err != nil {
			buf.WriteByte(0)
			return
		}
		buf.WriteByte(byte(len(enc)))
		buf.Write(enc)
	case TypeVarChar, TypeChar:
		if v == nil {
			buf.WriteByte(0)
			return
		}
		b := []byte(fmt.Sprint(v))
		if len(b) > 255 {
			b = b[:255]
		}
		buf.WriteByte(byte(len(b)))
		buf.Write(b)
	case TypeBigVarChar, TypeBigChar:
		if v == nil {
			_ = binary.Write(buf, binary.LittleEndian, uint16(0xFFFF))
			return
		}
		b := []byte(fmt.Sprint(v))
		if len(b) > 0xFFFE {
			b = b[:0xFFFE]
		}
		_ = binary.Write(buf, binary.LittleEndian, uint16(len(b)))
		buf.Write(b)
	case TypeNVarChar, TypeNChar:
		if v == nil {
			_ = binary.Write(buf, binary.LittleEndian, uint16(0xFFFF))
			return
		}
		b := encodeUTF16LE(fmt.Sprint(v))
		if len(b) > 0xFFFE {
			b = b[:0xFFFE]
		}
		_ = binary.Write(buf, binary.LittleEndian, uint16(len(b)))
		buf.Write(b)
	case TypeBigVarBin, TypeBigBinary:
		if v == nil {
			_ = binary.Write(buf, binary.LittleEndian, uint16(0xFFFF))
			return
		}
		var b []byte
		switch x := v.(type) {
		case []byte:
			b = x
		default:
			b = []byte(fmt.Sprint(v))
		}
		if len(b) > 0xFFFE {
			b = b[:0xFFFE]
		}
		_ = binary.Write(buf, binary.LittleEndian, uint16(len(b)))
		buf.Write(b)
	default:
		if v == nil {
			_ = binary.Write(buf, binary.LittleEndian, uint16(0xFFFF))
			return
		}
		b := encodeUTF16LE(fmt.Sprint(v))
		_ = binary.Write(buf, binary.LittleEndian, uint16(len(b)))
		buf.Write(b)
	}
}

func readTypedValue(r *bytes.Reader, col ColumnMeta) (any, bool, error) {
	switch col.TypeID {
	case TypeNull:
		return nil, true, nil
	case TypeInt1:
		b, err := r.ReadByte()
		return int64(b), false, err
	case TypeBit:
		b, err := r.ReadByte()
		return b != 0, false, err
	case TypeInt2:
		var v int16
		err := binary.Read(r, binary.LittleEndian, &v)
		return int64(v), false, err
	case TypeInt4:
		var v int32
		err := binary.Read(r, binary.LittleEndian, &v)
		return int64(v), false, err
	case TypeInt8:
		var v int64
		err := binary.Read(r, binary.LittleEndian, &v)
		return v, false, err
	case TypeFlt4:
		var v float32
		err := binary.Read(r, binary.LittleEndian, &v)
		return float64(v), false, err
	case TypeFlt8:
		var v float64
		err := binary.Read(r, binary.LittleEndian, &v)
		return v, false, err
	case TypeDateTime:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, false, err
		}
		return decodeDateTime(b[:]), false, nil
	case TypeDateTime4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, false, err
		}
		days := int(binary.LittleEndian.Uint16(b[0:2]))
		mins := int(binary.LittleEndian.Uint16(b[2:4]))
		return sqlEpoch.Add(time.Duration(days)*24*time.Hour + time.Duration(mins)*time.Minute), false, nil
	case TypeMoney:
		var hi int32
		var lo uint32
		if err := binary.Read(r, binary.LittleEndian, &hi); err != nil {
			return nil, false, err
		}
		if err := binary.Read(r, binary.LittleEndian, &lo); err != nil {
			return nil, false, err
		}
		raw := (int64(hi) << 32) | int64(lo)
		return fmt.Sprintf("%.4f", float64(raw)/10000.0), false, nil
	case TypeGUID:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		if len(b) == 0 {
			return nil, true, nil
		}
		return decodeUUIDMixedEndian(b), false, nil
	case TypeIntN:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		switch len(b) {
		case 0:
			return nil, true, nil
		case 1:
			return int64(b[0]), false, nil
		case 2:
			return int64(int16(binary.LittleEndian.Uint16(b))), false, nil
		case 4:
			return int64(int32(binary.LittleEndian.Uint32(b))), false, nil
		case 8:
			return int64(binary.LittleEndian.Uint64(b)), false, nil
		default:
			return nil, false, fmt.Errorf(core.Tr("非法 INTN 长度: %d", "Invalid INTN length: %d"), len(b))
		}
	case TypeBitN:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		if len(b) == 0 {
			return nil, true, nil
		}
		return b[0] != 0, false, nil
	case TypeFltN:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		switch len(b) {
		case 0:
			return nil, true, nil
		case 4:
			return float64(math.Float32frombits(binary.LittleEndian.Uint32(b))), false, nil
		case 8:
			return math.Float64frombits(binary.LittleEndian.Uint64(b)), false, nil
		default:
			return nil, false, fmt.Errorf(core.Tr("非法 FLTN 长度: %d", "Invalid FLTN length: %d"), len(b))
		}
	case TypeDateTimeN:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		if len(b) == 0 {
			return nil, true, nil
		}
		if len(b) == 4 {
			days := int(binary.LittleEndian.Uint16(b[0:2]))
			mins := int(binary.LittleEndian.Uint16(b[2:4]))
			return sqlEpoch.Add(time.Duration(days)*24*time.Hour + time.Duration(mins)*time.Minute), false, nil
		}
		return decodeDateTime(b), false, nil
	case TypeDecimalN, TypeNumericN:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		if len(b) == 0 {
			return nil, true, nil
		}
		return decodeDecimal(b, col.Scale), false, nil
	case TypeVarChar, TypeChar:
		b, err := readBVarByte(r)
		if err != nil {
			return nil, false, err
		}
		if b == nil {
			return nil, true, nil
		}
		return string(b), false, nil
	case TypeBigVarChar, TypeBigChar:
		var n uint16
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return nil, false, err
		}
		if n == 0xFFFF {
			return nil, true, nil
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, false, err
		}
		return string(b), false, nil
	case TypeNVarChar, TypeNChar:
		var n uint16
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return nil, false, err
		}
		if n == 0xFFFF {
			return nil, true, nil
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, false, err
		}
		return decodeUTF16LE(b), false, nil
	case TypeBigVarBin, TypeBigBinary:
		var n uint16
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return nil, false, err
		}
		if n == 0xFFFF {
			return nil, true, nil
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, false, err
		}
		return b, false, nil
	default:
		return nil, false, fmt.Errorf(core.Tr("无法读取 TDS 类型 0x%02X", "Cannot read TDS type 0x%02X"), col.TypeID)
	}
}

func encodeRow(cols []ColumnMeta, values []any) []byte {
	var buf bytes.Buffer
	buf.WriteByte(TokRow)
	for i, c := range cols {
		var v any
		if i < len(values) {
			v = values[i]
		}
		writeTypedValue(&buf, c, v)
	}
	return buf.Bytes()
}

func encodeLoginSuccessStream(db, lang, serverName string, packetSize uint32, tdsVer uint32) []byte {
	var out bytes.Buffer
	if db == "" {
		db = "master"
	}
	if lang == "" {
		lang = "us_english"
	}
	if tdsVer == 0 {
		tdsVer = TDSVer74
	}
	if packetSize == 0 {
		packetSize = DefaultPacketSize
	}
	out.Write(encodeEnvChangeString(EnvDatabase, db, "master"))
	out.Write(encodeInfoToken(5701, 2, 0, fmt.Sprintf("Changed database context to '%s'.", db), serverName, "", 1))
	out.Write(encodeEnvChangeCollation(DefaultCollation))
	out.Write(encodeEnvChangeString(EnvLanguage, lang, ""))
	out.Write(encodeInfoToken(5703, 1, 0, fmt.Sprintf("Changed language setting to %s.", lang), serverName, "", 1))
	out.Write(encodeEnvChangeString(EnvPacketSize, strconv.Itoa(int(packetSize)), strconv.Itoa(DefaultPacketSize)))
	out.Write(encodeLoginAck(tdsVer, "Microsoft SQL Server", [4]byte{15, 0, 0x0F, 0xA0}))
	out.Write(encodeDoneToken(TokDone, DoneFinal, CmdNone, 0))
	return out.Bytes()
}

func encodeRPCRequest(procName string, procID uint16, useProcID bool, params []RPCParam, transDescr uint64) []byte {
	var buf bytes.Buffer
	buf.Write(encodeAllHeadersTransDescr(transDescr, 1))
	if useProcID {
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0xFFFF))
		_ = binary.Write(&buf, binary.LittleEndian, procID)
	} else {
		writeUsVarChar(&buf, procName)
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // OptionFlags
	for _, p := range params {
		writeBVarChar(&buf, p.Name)
		buf.WriteByte(p.Status)
		col := ColumnMeta{
			TypeID:    p.TypeID,
			MaxLen:    p.MaxLen,
			Precision: p.Precision,
			Scale:     p.Scale,
			Collation: p.Collation,
		}
		if col.TypeID == 0 {
			col.TypeID = TypeNVarChar
			col.MaxLen = 4000
			col.Collation = DefaultCollation
		}
		writeTypeInfo(&buf, col)
		if p.IsNull {
			writeTypedValue(&buf, col, nil)
		} else {
			writeTypedValue(&buf, col, p.Value)
		}
	}
	return buf.Bytes()
}

func decodeRPCRequest(payload []byte) (RPCRequest, error) {
	hdr := parseAllHeaders(payload)
	r := bytes.NewReader(payload[hdr.BodyOffset:])
	req := RPCRequest{Headers: hdr}

	var nameLen uint16
	if err := binary.Read(r, binary.LittleEndian, &nameLen); err != nil {
		return RPCRequest{}, errors.New(core.Tr("RPC_REQUEST 缺少过程名长度", "RPC_REQUEST missing procedure name length"))
	}
	if nameLen == 0xFFFF {
		req.UseProcID = true
		if err := binary.Read(r, binary.LittleEndian, &req.ProcID); err != nil {
			return RPCRequest{}, errors.New(core.Tr("RPC_REQUEST 缺少 ProcID", "RPC_REQUEST missing ProcID"))
		}
	} else if nameLen > 0 {
		b := make([]byte, int(nameLen)*2)
		if _, err := io.ReadFull(r, b); err != nil {
			return RPCRequest{}, errors.New(core.Tr("RPC_REQUEST 过程名截断", "RPC_REQUEST procedure name truncated"))
		}
		req.ProcName = decodeUTF16LE(b)
	}
	if err := binary.Read(r, binary.LittleEndian, &req.OptionFlags); err != nil {
		return RPCRequest{}, errors.New(core.Tr("RPC_REQUEST 缺少 OptionFlags", "RPC_REQUEST missing OptionFlags"))
	}
	for r.Len() > 0 {
		peek, err := r.ReadByte()
		if err != nil {
			break
		}
		// BatchFlag (0x80) or NoExecFlag (0xFF) terminates RPC section.
		if peek == 0x80 || peek == 0xFF {
			break
		}
		_ = r.UnreadByte()
		pName, err := readBVarChar(r)
		if err != nil {
			return req, err
		}
		status, err := r.ReadByte()
		if err != nil {
			return req, err
		}
		meta, err := readTypeInfo(r)
		if err != nil {
			return req, err
		}
		val, isNull, err := readTypedValue(r, meta)
		if err != nil {
			return req, err
		}
		req.Params = append(req.Params, RPCParam{
			Name:      pName,
			Status:    status,
			TypeID:    meta.TypeID,
			MaxLen:    meta.MaxLen,
			Precision: meta.Precision,
			Scale:     meta.Scale,
			Collation: meta.Collation,
			IsNull:    isNull,
			Value:     val,
		})
	}
	return req, nil
}

func parseTokenStream(payload []byte) (ParsedTokenStream, error) {
	var res ParsedTokenStream
	r := bytes.NewReader(payload)
	for r.Len() > 0 {
		tok, err := r.ReadByte()
		if err != nil {
			break
		}
		res.TokenOrder = append(res.TokenOrder, tok)
		switch tok {
		case TokReturnStatus:
			var st int32
			if err := binary.Read(r, binary.LittleEndian, &st); err != nil {
				return res, err
			}
			res.ReturnStatus = &st
		case TokColMetadata:
			var count uint16
			if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
				return res, err
			}
			if count == 0xFFFF {
				res.Columns = nil
				continue
			}
			cols := make([]ColumnMeta, 0, count)
			for i := 0; i < int(count); i++ {
				var userType uint32
				var flags uint16
				if err := binary.Read(r, binary.LittleEndian, &userType); err != nil {
					return res, err
				}
				if err := binary.Read(r, binary.LittleEndian, &flags); err != nil {
					return res, err
				}
				meta, err := readTypeInfo(r)
				if err != nil {
					return res, err
				}
				name, err := readBVarChar(r)
				if err != nil {
					return res, err
				}
				meta.UserType = userType
				meta.Flags = flags
				meta.Name = name
				cols = append(cols, meta)
			}
			res.Columns = cols
		case TokRow:
			row := make([]any, len(res.Columns))
			for i, col := range res.Columns {
				v, isNull, err := readTypedValue(r, col)
				if err != nil {
					return res, err
				}
				if isNull {
					row[i] = nil
				} else {
					row[i] = v
				}
			}
			res.Rows = append(res.Rows, row)
		case TokNBCRow:
			bmLen := (len(res.Columns) + 7) / 8
			bm := make([]byte, bmLen)
			if _, err := io.ReadFull(r, bm); err != nil {
				return res, err
			}
			row := make([]any, len(res.Columns))
			for i, col := range res.Columns {
				if bm[i/8]&(1<<(uint(i)%8)) != 0 {
					row[i] = nil
					continue
				}
				v, isNull, err := readTypedValue(r, col)
				if err != nil {
					return res, err
				}
				if isNull {
					row[i] = nil
				} else {
					row[i] = v
				}
			}
			res.Rows = append(res.Rows, row)
		case TokDone, TokDoneProc, TokDoneInProc:
			var d DoneToken
			d.TokenID = tok
			if err := binary.Read(r, binary.LittleEndian, &d.Status); err != nil {
				return res, err
			}
			if err := binary.Read(r, binary.LittleEndian, &d.CurCmd); err != nil {
				return res, err
			}
			if err := binary.Read(r, binary.LittleEndian, &d.RowCount); err != nil {
				return res, err
			}
			res.Done = append(res.Done, d)
		case TokEnvChange:
			var sz uint16
			if err := binary.Read(r, binary.LittleEndian, &sz); err != nil {
				return res, err
			}
			chunk := make([]byte, int(sz))
			if _, err := io.ReadFull(r, chunk); err != nil {
				return res, err
			}
			ec := parseEnvChangeChunk(chunk)
			res.EnvChanges = append(res.EnvChanges, ec...)
		case TokLoginAck:
			var sz uint16
			if err := binary.Read(r, binary.LittleEndian, &sz); err != nil {
				return res, err
			}
			chunk := make([]byte, int(sz))
			if _, err := io.ReadFull(r, chunk); err != nil {
				return res, err
			}
			if len(chunk) >= 10 {
				lr := bytes.NewReader(chunk)
				iface, _ := lr.ReadByte()
				var ver uint32
				_ = binary.Read(lr, binary.BigEndian, &ver)
				prog, _ := readBVarChar(lr)
				var pv [4]byte
				copy(pv[:], chunk[len(chunk)-4:])
				res.LoginAck = &LoginAckToken{Interface: iface, TDSVersion: ver, ProgName: prog, ProgVer: pv}
			}
		case TokError, TokInfo:
			var sz uint16
			if err := binary.Read(r, binary.LittleEndian, &sz); err != nil {
				return res, err
			}
			chunk := make([]byte, int(sz))
			if _, err := io.ReadFull(r, chunk); err != nil {
				return res, err
			}
			mr := bytes.NewReader(chunk)
			mt := MessageToken{IsError: tok == TokError}
			_ = binary.Read(mr, binary.LittleEndian, &mt.Number)
			mt.State, _ = mr.ReadByte()
			mt.Class, _ = mr.ReadByte()
			mt.Message, _ = readUsVarChar(mr)
			mt.ServerName, _ = readBVarChar(mr)
			mt.ProcName, _ = readBVarChar(mr)
			_ = binary.Read(mr, binary.LittleEndian, &mt.LineNo)
			if tok == TokError {
				res.Errors = append(res.Errors, mt)
			} else {
				res.Infos = append(res.Infos, mt)
			}
		case TokTabName, TokColInfo, TokOrder, TokSSPI:
			var sz uint16
			if err := binary.Read(r, binary.LittleEndian, &sz); err != nil {
				return res, err
			}
			_, _ = io.CopyN(io.Discard, r, int64(sz))
		case TokFeatureExtAck:
			for {
				fid, err := r.ReadByte()
				if err != nil || fid == 0xFF {
					break
				}
				var flen uint32
				if err := binary.Read(r, binary.LittleEndian, &flen); err != nil {
					return res, err
				}
				_, _ = io.CopyN(io.Discard, r, int64(flen))
			}
		case TokFedAuthInfo:
			var sz uint32
			if err := binary.Read(r, binary.LittleEndian, &sz); err != nil {
				return res, err
			}
			_, _ = io.CopyN(io.Discard, r, int64(sz))
		default:
			return res, fmt.Errorf(core.Tr("未知 TDS Token: 0x%02X", "Unknown TDS token: 0x%02X"), tok)
		}
	}
	return res, nil
}

func parseEnvChangeChunk(chunk []byte) []EnvChangeToken {
	var out []EnvChangeToken
	r := bytes.NewReader(chunk)
	for r.Len() > 0 {
		et, err := r.ReadByte()
		if err != nil {
			break
		}
		ec := EnvChangeToken{Type: et}
		switch et {
		case EnvDatabase, EnvLanguage, EnvCharset, EnvPacketSize:
			ec.NewValue, _ = readBVarChar(r)
			ec.OldValue, _ = readBVarChar(r)
		case EnvSqlCollation:
			ec.NewBytes, _ = readBVarByte(r)
			_, _ = readBVarByte(r)
		case EnvBeginTran, EnvCommitTran, EnvRollbackTran:
			ec.NewBytes, _ = readBVarByte(r)
			_, _ = readBVarByte(r)
		case EnvResetConnAck:
			_, _ = readBVarByte(r)
			_, _ = readBVarByte(r)
		default:
			out = append(out, ec)
			return out
		}
		out = append(out, ec)
	}
	return out
}

func formatTokenValue(v any) string {
	if v == nil {
		return "NULL"
	}
	switch x := v.(type) {
	case time.Time:
		if x.IsZero() {
			return ""
		}
		return x.UTC().Format("2006-01-02 15:04:05")
	case []byte:
		return core.FormatHexBytes(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

func parseFlexibleTime(s string) time.Time {
	s = strings.TrimSpace(s)
	layouts := []string{
		"2006-01-02 15:04:05",
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

func tokenName(tok uint8) string {
	switch tok {
	case TokReturnStatus:
		return "RETURNSTATUS"
	case TokColMetadata:
		return "COLMETADATA"
	case TokTabName:
		return "TABNAME"
	case TokColInfo:
		return "COLINFO"
	case TokOrder:
		return "ORDER"
	case TokError:
		return "ERROR"
	case TokInfo:
		return "INFO"
	case TokReturnValue:
		return "RETURNVALUE"
	case TokLoginAck:
		return "LOGINACK"
	case TokFeatureExtAck:
		return "FEATUREEXTACK"
	case TokRow:
		return "ROW"
	case TokNBCRow:
		return "NBCROW"
	case TokEnvChange:
		return "ENVCHANGE"
	case TokSSPI:
		return "SSPI"
	case TokFedAuthInfo:
		return "FEDAUTHINFO"
	case TokDone:
		return "DONE"
	case TokDoneProc:
		return "DONEPROC"
	case TokDoneInProc:
		return "DONEINPROC"
	default:
		return fmt.Sprintf("TOKEN_0x%02X", tok)
	}
}

func dataTypeName(dt uint8) string {
	switch dt {
	case TypeNull:
		return "NULL"
	case TypeInt1:
		return "INT1(tinyint)"
	case TypeBit:
		return "BIT"
	case TypeInt2:
		return "INT2(smallint)"
	case TypeInt4:
		return "INT4(int)"
	case TypeInt8:
		return "INT8(bigint)"
	case TypeFlt4:
		return "FLT4(real)"
	case TypeFlt8:
		return "FLT8(float)"
	case TypeDateTime:
		return "DATETIME"
	case TypeDateTime4:
		return "SMALLDATETIME"
	case TypeMoney:
		return "MONEY"
	case TypeGUID:
		return "UNIQUEIDENTIFIER"
	case TypeIntN:
		return "INTN"
	case TypeBitN:
		return "BITN"
	case TypeFltN:
		return "FLTN"
	case TypeDecimalN:
		return "DECIMALN"
	case TypeNumericN:
		return "NUMERICN"
	case TypeDateTimeN:
		return "DATETIMEN"
	case TypeVarChar:
		return "VARCHAR"
	case TypeBigVarChar:
		return "BIGVARCHR"
	case TypeChar:
		return "CHAR"
	case TypeBigChar:
		return "BIGCHAR"
	case TypeNVarChar:
		return "NVARCHAR"
	case TypeNChar:
		return "NCHAR"
	case TypeBigVarBin:
		return "BIGVARBIN"
	default:
		return fmt.Sprintf("TYPE_0x%02X", dt)
	}
}

func envChangeTypeName(t uint8) string {
	switch t {
	case EnvDatabase:
		return "DATABASE"
	case EnvLanguage:
		return "LANGUAGE"
	case EnvCharset:
		return "CHARSET"
	case EnvPacketSize:
		return "PACKET_SIZE"
	case EnvSqlCollation:
		return "SQL_COLLATION"
	case EnvBeginTran:
		return "BEGIN_TRAN"
	case EnvCommitTran:
		return "COMMIT_TRAN"
	case EnvRollbackTran:
		return "ROLLBACK_TRAN"
	case EnvResetConnAck:
		return "RESET_CONN_ACK"
	default:
		return fmt.Sprintf("ENV_%d", t)
	}
}

func doneStatusDesc(st uint16) string {
	if st == 0 {
		return "FINAL"
	}
	var parts []string
	if st&DoneMore != 0 {
		parts = append(parts, "MORE")
	}
	if st&DoneError != 0 {
		parts = append(parts, "ERROR")
	}
	if st&DoneInXact != 0 {
		parts = append(parts, "INXACT")
	}
	if st&DoneCount != 0 {
		parts = append(parts, "COUNT")
	}
	if st&DoneAttn != 0 {
		parts = append(parts, "ATTN")
	}
	if st&DoneSrvError != 0 {
		parts = append(parts, "SRVERROR")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%04X", st)
	}
	return strings.Join(parts, "|")
}

func rpcProcDisplay(req RPCRequest) string {
	if !req.UseProcID {
		return req.ProcName
	}
	switch req.ProcID {
	case ProcIDExecuteSQL:
		return "sp_executesql(10)"
	default:
		return fmt.Sprintf("ProcID(%d)", req.ProcID)
	}
}
