package postgresql

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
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
	DefaultPort = 5432

	// Protocol version & special startup request codes (big-endian Int32).
	ProtoVersion30   uint32 = 0x00030000 // 196608 (3.0)
	SSLRequestCode   uint32 = 80877103   // 0x04D2162F (1234 << 16 | 5679)
	CancelReqCode    uint32 = 80877102   // 0x04D2162E (1234 << 16 | 5678)
	GSSENCReqCode    uint32 = 80877104   // 0x04D21630 (1234 << 16 | 5680)
	MaxMessageLength int    = 32 * 1024 * 1024

	// Authentication response codes (inside 'R' Authentication* messages).
	AuthOK                uint32 = 0
	AuthCleartextPassword uint32 = 3
	AuthMD5Password       uint32 = 5

	// Transaction status indicators (ReadyForQuery 'Z').
	TxIdle   byte = 'I'
	TxInTx   byte = 'T'
	TxFailed byte = 'E'

	// Frontend message type bytes.
	MsgPassword  byte = 'p'
	MsgQuery     byte = 'Q'
	MsgParse     byte = 'P'
	MsgBind      byte = 'B'
	MsgDescribe  byte = 'D'
	MsgExecute   byte = 'E'
	MsgSync      byte = 'S'
	MsgFlush     byte = 'H'
	MsgClose     byte = 'C'
	MsgTerminate byte = 'X'

	// Backend message type bytes.
	MsgAuth            byte = 'R'
	MsgParamStatus     byte = 'S'
	MsgBackendKeyData  byte = 'K'
	MsgReadyForQuery   byte = 'Z'
	MsgRowDescription  byte = 'T'
	MsgDataRow         byte = 'D'
	MsgCommandComplete byte = 'C'
	MsgEmptyQuery      byte = 'I'
	MsgErrorResponse   byte = 'E'
	MsgNoticeResponse  byte = 'N'
	MsgParseComplete   byte = '1'
	MsgBindComplete    byte = '2'
	MsgCloseComplete   byte = '3'
	MsgNoData          byte = 'n'
	MsgPortalSuspended byte = 's'
	MsgParamDesc       byte = 't'

	// PostgreSQL built-in type OIDs.
	OIDBool        uint32 = 16
	OIDInt8        uint32 = 20
	OIDInt4        uint32 = 23
	OIDText        uint32 = 25
	OIDFloat8      uint32 = 701
	OIDVarchar     uint32 = 1043
	OIDTimestampTZ uint32 = 1184
	OIDNumeric     uint32 = 1700

	// Format codes.
	FormatText   int16 = 0
	FormatBinary int16 = 1

	RedactedPlaceholder = "[REDACTED]"
)

// Message represents a decoded standard PostgreSQL v3 typed message.
type Message struct {
	Type    byte
	Payload []byte // body excluding 1B type and 4B length
	Raw     []byte // complete wire bytes: type + length(incl self) + payload
}

// StartupKind classifies an untyped initial client packet.
type StartupKind uint8

const (
	StartupKindInit StartupKind = iota + 1
	StartupKindSSLRequest
	StartupKindGSSENCRequest
	StartupKindCancelRequest
)

// StartupPacket represents a StartupMessage, SSLRequest, GSSENCRequest, or CancelRequest.
type StartupPacket struct {
	Kind      StartupKind
	Code      uint32
	Params    map[string]string
	ParamKeys []string // preserves wire order
	PID       uint32
	SecretKey []byte
	Raw       []byte
}

// ColumnDesc represents one field in a RowDescription ('T') message.
type ColumnDesc struct {
	Name        string
	TableOID    uint32
	AttrNum     int16
	TypeOID     uint32
	TypeLen     int16
	TypeMod     int32
	FormatCode  int16
}

// ErrorField represents a single code/value pair in ErrorResponse ('E') or NoticeResponse ('N').
type ErrorField struct {
	Code  byte
	Value string
}

// ParsedError holds parsed fields from ErrorResponse or NoticeResponse.
type ParsedError struct {
	Severity  string
	SeverityV string
	Code      string
	Message   string
	Detail    string
	Hint      string
	Position  string
	Fields    []ErrorField
}

// Format returns a concise display string for the error/notice.
func (e ParsedError) Format() string {
	sev := e.SeverityV
	if sev == "" {
		sev = e.Severity
	}
	if e.Code != "" {
		return fmt.Sprintf("%s [%s]: %s", sev, e.Code, e.Message)
	}
	if sev != "" {
		return fmt.Sprintf("%s: %s", sev, e.Message)
	}
	return e.Message
}

// BindParam carries one bound parameter value in a Bind ('B') message.
type BindParam struct {
	IsNull bool
	Data   []byte
	Format int16
}

// ParseMsg represents a decoded Parse ('P') message.
type ParseMsg struct {
	StmtName  string
	Query     string
	ParamOIDs []uint32
}

// BindMsg represents a decoded Bind ('B') message.
type BindMsg struct {
	PortalName   string
	StmtName     string
	ParamFormats []int16
	Params       []BindParam
	ResultFmts   []int16
}

// DescribeMsg represents a decoded Describe ('D') message.
type DescribeMsg struct {
	Target byte // 'S' or 'P'
	Name   string
}

// ExecuteMsg represents a decoded Execute ('E') message.
type ExecuteMsg struct {
	PortalName string
	MaxRows    int32
}

// CloseMsg represents a decoded Close ('C') message.
type CloseMsg struct {
	Target byte // 'S' or 'P'
	Name   string
}

// EncodeMessage encodes a typed PostgreSQL v3 message (1B type + 4B BE len incl. self + payload).
func EncodeMessage(msgType byte, payload []byte) Message {
	msgLen := 4 + len(payload)
	raw := make([]byte, 1+msgLen)
	raw[0] = msgType
	binary.BigEndian.PutUint32(raw[1:5], uint32(msgLen))
	copy(raw[5:], payload)
	cp := make([]byte, len(payload))
	copy(cp, payload)
	return Message{Type: msgType, Payload: cp, Raw: raw}
}

// ReadMessage reads a single standard typed PostgreSQL v3 message via io.ReadFull.
func ReadMessage(r io.Reader) (Message, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Message{}, err
	}
	msgLen := int(binary.BigEndian.Uint32(hdr[1:5]))
	if msgLen < 4 || msgLen > MaxMessageLength {
		return Message{}, fmt.Errorf(core.Tr("非法的 PostgreSQL 消息长度: %d (type=%q)", "Invalid PostgreSQL message length: %d (type=%q)"), msgLen, hdr[0])
	}
	bodyLen := msgLen - 4
	raw := make([]byte, 5+bodyLen)
	copy(raw[:5], hdr[:])
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, raw[5:]); err != nil {
			return Message{}, err
		}
	}
	payload := make([]byte, bodyLen)
	copy(payload, raw[5:])
	return Message{Type: hdr[0], Payload: payload, Raw: raw}, nil
}

// ReadStartupPacket reads an untyped initial packet (StartupMessage, SSLRequest,
// GSSENCRequest, or CancelRequest) strictly via io.ReadFull.
func ReadStartupPacket(r io.Reader) (StartupPacket, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return StartupPacket{}, err
	}
	msgLen := int(binary.BigEndian.Uint32(hdr[0:4]))
	code := binary.BigEndian.Uint32(hdr[4:8])
	if msgLen < 8 || msgLen > 64*1024 {
		return StartupPacket{}, fmt.Errorf(core.Tr("非法的启动包长度: %d", "Invalid startup packet length: %d"), msgLen)
	}
	raw := make([]byte, msgLen)
	copy(raw[:8], hdr[:])
	if msgLen > 8 {
		if _, err := io.ReadFull(r, raw[8:]); err != nil {
			return StartupPacket{}, err
		}
	}
	sp := StartupPacket{
		Code:   code,
		Params: make(map[string]string),
		Raw:    raw,
	}
	switch code {
	case SSLRequestCode:
		if msgLen != 8 {
			return sp, fmt.Errorf(core.Tr("SSLRequest 长度应为 8，实际 %d", "SSLRequest length must be 8, got %d"), msgLen)
		}
		sp.Kind = StartupKindSSLRequest
		return sp, nil
	case GSSENCReqCode:
		if msgLen != 8 {
			return sp, fmt.Errorf(core.Tr("GSSENCRequest 长度应为 8，实际 %d", "GSSENCRequest length must be 8, got %d"), msgLen)
		}
		sp.Kind = StartupKindGSSENCRequest
		return sp, nil
	case CancelReqCode:
		if msgLen < 16 || msgLen > 4+4+4+256 {
			return sp, fmt.Errorf(core.Tr("非法的 CancelRequest 长度: %d", "Invalid CancelRequest length: %d"), msgLen)
		}
		sp.Kind = StartupKindCancelRequest
		sp.PID = binary.BigEndian.Uint32(raw[8:12])
		sp.SecretKey = append([]byte(nil), raw[12:]...)
		return sp, nil
	default:
		sp.Kind = StartupKindInit
		body := raw[8:]
		idx := 0
		for idx < len(body) {
			if body[idx] == 0 {
				break
			}
			kEnd := bytes.IndexByte(body[idx:], 0)
			if kEnd < 0 {
				return sp, errors.New(core.Tr("StartupMessage 参数名缺少结尾 NUL", "StartupMessage parameter key missing NUL terminator"))
			}
			k := string(body[idx : idx+kEnd])
			idx += kEnd + 1
			vEnd := bytes.IndexByte(body[idx:], 0)
			if vEnd < 0 {
				return sp, errors.New(core.Tr("StartupMessage 参数值缺少结尾 NUL", "StartupMessage parameter value missing NUL terminator"))
			}
			v := string(body[idx : idx+vEnd])
			idx += vEnd + 1
			sp.Params[k] = v
			sp.ParamKeys = append(sp.ParamKeys, k)
		}
		return sp, nil
	}
}

// EncodeStartupMessage builds a v3.0 StartupMessage without a type byte.
func EncodeStartupMessage(params map[string]string, keyOrder ...string) StartupPacket {
	var body bytes.Buffer
	var keys []string
	seen := make(map[string]bool)
	for _, k := range keyOrder {
		if v, ok := params[k]; ok {
			body.WriteString(k)
			body.WriteByte(0)
			body.WriteString(v)
			body.WriteByte(0)
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for k, v := range params {
		if seen[k] {
			continue
		}
		body.WriteString(k)
		body.WriteByte(0)
		body.WriteString(v)
		body.WriteByte(0)
		keys = append(keys, k)
	}
	body.WriteByte(0)

	totalLen := 8 + body.Len()
	raw := make([]byte, totalLen)
	binary.BigEndian.PutUint32(raw[0:4], uint32(totalLen))
	binary.BigEndian.PutUint32(raw[4:8], ProtoVersion30)
	copy(raw[8:], body.Bytes())

	cp := make(map[string]string, len(params))
	for k, v := range params {
		cp[k] = v
	}
	return StartupPacket{
		Kind:      StartupKindInit,
		Code:      ProtoVersion30,
		Params:    cp,
		ParamKeys: keys,
		Raw:       raw,
	}
}

// EncodeSSLRequest encodes the fixed 8-byte SSLRequest message.
func EncodeSSLRequest() StartupPacket {
	raw := make([]byte, 8)
	binary.BigEndian.PutUint32(raw[0:4], 8)
	binary.BigEndian.PutUint32(raw[4:8], SSLRequestCode)
	return StartupPacket{Kind: StartupKindSSLRequest, Code: SSLRequestCode, Raw: raw}
}

// EncodeGSSENCRequest encodes the fixed 8-byte GSSENCRequest message.
func EncodeGSSENCRequest() StartupPacket {
	raw := make([]byte, 8)
	binary.BigEndian.PutUint32(raw[0:4], 8)
	binary.BigEndian.PutUint32(raw[4:8], GSSENCReqCode)
	return StartupPacket{Kind: StartupKindGSSENCRequest, Code: GSSENCReqCode, Raw: raw}
}

// EncodeCancelRequest encodes a CancelRequest targeting pid with secretKey.
func EncodeCancelRequest(pid uint32, secretKey []byte) StartupPacket {
	if len(secretKey) == 0 {
		secretKey = make([]byte, 4)
	}
	totalLen := 12 + len(secretKey)
	raw := make([]byte, totalLen)
	binary.BigEndian.PutUint32(raw[0:4], uint32(totalLen))
	binary.BigEndian.PutUint32(raw[4:8], CancelReqCode)
	binary.BigEndian.PutUint32(raw[8:12], pid)
	copy(raw[12:], secretKey)
	return StartupPacket{
		Kind:      StartupKindCancelRequest,
		Code:      CancelReqCode,
		PID:       pid,
		SecretKey: append([]byte(nil), secretKey...),
		Raw:       raw,
	}
}

// --- Authentication & MD5 ---

func ComputeMD5Password(user, password string, salt [4]byte) string {
	inner := md5.Sum([]byte(password + user))
	innerHex := hex.EncodeToString(inner[:])
	buf := make([]byte, len(innerHex)+4)
	copy(buf, innerHex)
	copy(buf[len(innerHex):], salt[:])
	outer := md5.Sum(buf)
	return "md5" + hex.EncodeToString(outer[:])
}

func EncodeAuthOK() Message {
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], AuthOK)
	return EncodeMessage(MsgAuth, p[:])
}

func EncodeAuthCleartext() Message {
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], AuthCleartextPassword)
	return EncodeMessage(MsgAuth, p[:])
}

func EncodeAuthMD5(salt [4]byte) Message {
	var p [8]byte
	binary.BigEndian.PutUint32(p[0:4], AuthMD5Password)
	copy(p[4:8], salt[:])
	return EncodeMessage(MsgAuth, p[:])
}

func DecodeAuthPayload(payload []byte) (code uint32, salt [4]byte, hasSalt bool, err error) {
	if len(payload) < 4 {
		return 0, salt, false, errors.New(core.Tr("Authentication 消息负载过短", "Authentication payload too short"))
	}
	code = binary.BigEndian.Uint32(payload[0:4])
	if code == AuthMD5Password {
		if len(payload) < 8 {
			return code, salt, false, errors.New(core.Tr("AuthenticationMD5Password 缺少 4 字节 salt", "AuthenticationMD5Password missing 4-byte salt"))
		}
		copy(salt[:], payload[4:8])
		hasSalt = true
	}
	return code, salt, hasSalt, nil
}

func EncodePasswordMessage(pw string) Message {
	b := make([]byte, len(pw)+1)
	copy(b, pw)
	return EncodeMessage(MsgPassword, b)
}

func DecodeCString(b []byte) (s string, rest []byte, err error) {
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return "", nil, errors.New(core.Tr("字符串缺少 NUL 终止符", "String missing NUL terminator"))
	}
	return string(b[:idx]), b[idx+1:], nil
}

func DecodePasswordPayload(payload []byte) string {
	s, _, err := DecodeCString(payload)
	if err != nil {
		return string(payload)
	}
	return s
}

// --- Session & Control Messages ---

func EncodeParameterStatus(name, value string) Message {
	var buf bytes.Buffer
	buf.WriteString(name)
	buf.WriteByte(0)
	buf.WriteString(value)
	buf.WriteByte(0)
	return EncodeMessage(MsgParamStatus, buf.Bytes())
}

func DecodeParameterStatus(payload []byte) (name, value string, err error) {
	name, rest, err := DecodeCString(payload)
	if err != nil {
		return "", "", err
	}
	value, _, err = DecodeCString(rest)
	return name, value, err
}

func EncodeBackendKeyData(pid uint32, secretKey []byte) Message {
	if len(secretKey) == 0 {
		secretKey = make([]byte, 4)
	}
	p := make([]byte, 4+len(secretKey))
	binary.BigEndian.PutUint32(p[0:4], pid)
	copy(p[4:], secretKey)
	return EncodeMessage(MsgBackendKeyData, p)
}

func DecodeBackendKeyData(payload []byte) (pid uint32, secretKey []byte, err error) {
	if len(payload) < 8 {
		return 0, nil, errors.New(core.Tr("BackendKeyData 负载过短", "BackendKeyData payload too short"))
	}
	pid = binary.BigEndian.Uint32(payload[0:4])
	secretKey = append([]byte(nil), payload[4:]...)
	return pid, secretKey, nil
}

func EncodeReadyForQuery(status byte) Message {
	return EncodeMessage(MsgReadyForQuery, []byte{status})
}

func EncodeTerminate() Message       { return EncodeMessage(MsgTerminate, nil) }
func EncodeSync() Message            { return EncodeMessage(MsgSync, nil) }
func EncodeFlush() Message           { return EncodeMessage(MsgFlush, nil) }
func EncodeEmptyQuery() Message      { return EncodeMessage(MsgEmptyQuery, nil) }
func EncodeParseComplete() Message   { return EncodeMessage(MsgParseComplete, nil) }
func EncodeBindComplete() Message    { return EncodeMessage(MsgBindComplete, nil) }
func EncodeCloseComplete() Message   { return EncodeMessage(MsgCloseComplete, nil) }
func EncodeNoData() Message          { return EncodeMessage(MsgNoData, nil) }
func EncodePortalSuspended() Message { return EncodeMessage(MsgPortalSuspended, nil) }

// --- Query / Extended Query Messages ---

func EncodeQuery(sql string) Message {
	b := make([]byte, len(sql)+1)
	copy(b, sql)
	return EncodeMessage(MsgQuery, b)
}

func EncodeCommandComplete(tag string) Message {
	b := make([]byte, len(tag)+1)
	copy(b, tag)
	return EncodeMessage(MsgCommandComplete, b)
}

func EncodeParse(stmtName, query string, paramOIDs []uint32) Message {
	var buf bytes.Buffer
	buf.WriteString(stmtName)
	buf.WriteByte(0)
	buf.WriteString(query)
	buf.WriteByte(0)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(paramOIDs)))
	buf.Write(u16[:])
	var u32 [4]byte
	for _, oid := range paramOIDs {
		binary.BigEndian.PutUint32(u32[:], oid)
		buf.Write(u32[:])
	}
	return EncodeMessage(MsgParse, buf.Bytes())
}

func DecodeParse(payload []byte) (ParseMsg, error) {
	var m ParseMsg
	var err error
	rest := payload
	m.StmtName, rest, err = DecodeCString(rest)
	if err != nil {
		return m, err
	}
	m.Query, rest, err = DecodeCString(rest)
	if err != nil {
		return m, err
	}
	if len(rest) < 2 {
		return m, errors.New(core.Tr("Parse 缺少参数类型数量", "Parse missing parameter type count"))
	}
	n := int(binary.BigEndian.Uint16(rest[0:2]))
	rest = rest[2:]
	if len(rest) < n*4 {
		return m, errors.New(core.Tr("Parse 参数 OID 数组长度不足", "Parse parameter OID array truncated"))
	}
	if n > 0 {
		m.ParamOIDs = make([]uint32, n)
		for i := 0; i < n; i++ {
			m.ParamOIDs[i] = binary.BigEndian.Uint32(rest[i*4 : i*4+4])
		}
	}
	return m, nil
}

func EncodeBind(portalName, stmtName string, paramFmts []int16, params []BindParam, resultFmts []int16) Message {
	var buf bytes.Buffer
	buf.WriteString(portalName)
	buf.WriteByte(0)
	buf.WriteString(stmtName)
	buf.WriteByte(0)
	var u16 [2]byte
	var u32 [4]byte

	binary.BigEndian.PutUint16(u16[:], uint16(len(paramFmts)))
	buf.Write(u16[:])
	for _, f := range paramFmts {
		binary.BigEndian.PutUint16(u16[:], uint16(f))
		buf.Write(u16[:])
	}

	binary.BigEndian.PutUint16(u16[:], uint16(len(params)))
	buf.Write(u16[:])
	for _, p := range params {
		if p.IsNull {
			binary.BigEndian.PutUint32(u32[:], 0xFFFFFFFF)
			buf.Write(u32[:])
		} else {
			binary.BigEndian.PutUint32(u32[:], uint32(len(p.Data)))
			buf.Write(u32[:])
			buf.Write(p.Data)
		}
	}

	binary.BigEndian.PutUint16(u16[:], uint16(len(resultFmts)))
	buf.Write(u16[:])
	for _, f := range resultFmts {
		binary.BigEndian.PutUint16(u16[:], uint16(f))
		buf.Write(u16[:])
	}
	return EncodeMessage(MsgBind, buf.Bytes())
}

func DecodeBind(payload []byte) (BindMsg, error) {
	var m BindMsg
	var err error
	rest := payload
	m.PortalName, rest, err = DecodeCString(rest)
	if err != nil {
		return m, err
	}
	m.StmtName, rest, err = DecodeCString(rest)
	if err != nil {
		return m, err
	}
	if len(rest) < 2 {
		return m, errors.New(core.Tr("Bind 缺少参数格式码数量", "Bind missing parameter format count"))
	}
	nPFmt := int(binary.BigEndian.Uint16(rest[0:2]))
	rest = rest[2:]
	if len(rest) < nPFmt*2 {
		return m, errors.New(core.Tr("Bind 参数格式码截断", "Bind parameter format codes truncated"))
	}
	if nPFmt > 0 {
		m.ParamFormats = make([]int16, nPFmt)
		for i := 0; i < nPFmt; i++ {
			m.ParamFormats[i] = int16(binary.BigEndian.Uint16(rest[i*2 : i*2+2]))
		}
		rest = rest[nPFmt*2:]
	}
	if len(rest) < 2 {
		return m, errors.New(core.Tr("Bind 缺少参数数量", "Bind missing parameter count"))
	}
	nParams := int(binary.BigEndian.Uint16(rest[0:2]))
	rest = rest[2:]
	if nParams > 0 {
		m.Params = make([]BindParam, nParams)
		for i := 0; i < nParams; i++ {
			if len(rest) < 4 {
				return m, errors.New(core.Tr("Bind 参数长度字段截断", "Bind parameter length truncated"))
			}
			l := int32(binary.BigEndian.Uint32(rest[0:4]))
			rest = rest[4:]
			var fmtCode int16
			if len(m.ParamFormats) == 1 {
				fmtCode = m.ParamFormats[0]
			} else if i < len(m.ParamFormats) {
				fmtCode = m.ParamFormats[i]
			}
			if l < 0 {
				m.Params[i] = BindParam{IsNull: true, Format: fmtCode}
				continue
			}
			if len(rest) < int(l) {
				return m, errors.New(core.Tr("Bind 参数值数据截断", "Bind parameter value truncated"))
			}
			data := make([]byte, int(l))
			copy(data, rest[:int(l)])
			rest = rest[int(l):]
			m.Params[i] = BindParam{Data: data, Format: fmtCode}
		}
	}
	if len(rest) < 2 {
		return m, errors.New(core.Tr("Bind 缺少结果列格式码数量", "Bind missing result format count"))
	}
	nRFmt := int(binary.BigEndian.Uint16(rest[0:2]))
	rest = rest[2:]
	if len(rest) < nRFmt*2 {
		return m, errors.New(core.Tr("Bind 结果列格式码截断", "Bind result format codes truncated"))
	}
	if nRFmt > 0 {
		m.ResultFmts = make([]int16, nRFmt)
		for i := 0; i < nRFmt; i++ {
			m.ResultFmts[i] = int16(binary.BigEndian.Uint16(rest[i*2 : i*2+2]))
		}
	}
	return m, nil
}

func EncodeDescribe(target byte, name string) Message {
	var buf bytes.Buffer
	buf.WriteByte(target)
	buf.WriteString(name)
	buf.WriteByte(0)
	return EncodeMessage(MsgDescribe, buf.Bytes())
}

func DecodeDescribe(payload []byte) (DescribeMsg, error) {
	if len(payload) < 2 {
		return DescribeMsg{}, errors.New(core.Tr("Describe 负载过短", "Describe payload too short"))
	}
	name, _, err := DecodeCString(payload[1:])
	return DescribeMsg{Target: payload[0], Name: name}, err
}

func EncodeExecute(portalName string, maxRows int32) Message {
	var buf bytes.Buffer
	buf.WriteString(portalName)
	buf.WriteByte(0)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(maxRows))
	buf.Write(u32[:])
	return EncodeMessage(MsgExecute, buf.Bytes())
}

func DecodeExecute(payload []byte) (ExecuteMsg, error) {
	name, rest, err := DecodeCString(payload)
	if err != nil {
		return ExecuteMsg{}, err
	}
	if len(rest) < 4 {
		return ExecuteMsg{}, errors.New(core.Tr("Execute 缺少 maxRows 字段", "Execute missing maxRows field"))
	}
	return ExecuteMsg{PortalName: name, MaxRows: int32(binary.BigEndian.Uint32(rest[0:4]))}, nil
}

func EncodeClose(target byte, name string) Message {
	var buf bytes.Buffer
	buf.WriteByte(target)
	buf.WriteString(name)
	buf.WriteByte(0)
	return EncodeMessage(MsgClose, buf.Bytes())
}

func DecodeClose(payload []byte) (CloseMsg, error) {
	if len(payload) < 2 {
		return CloseMsg{}, errors.New(core.Tr("Close 负载过短", "Close payload too short"))
	}
	name, _, err := DecodeCString(payload[1:])
	return CloseMsg{Target: payload[0], Name: name}, err
}

func EncodeParameterDescription(oids []uint32) Message {
	p := make([]byte, 2+len(oids)*4)
	binary.BigEndian.PutUint16(p[0:2], uint16(len(oids)))
	for i, oid := range oids {
		binary.BigEndian.PutUint32(p[2+i*4:2+i*4+4], oid)
	}
	return EncodeMessage(MsgParamDesc, p)
}

func DecodeParameterDescription(payload []byte) ([]uint32, error) {
	if len(payload) < 2 {
		return nil, errors.New(core.Tr("ParameterDescription 负载过短", "ParameterDescription payload too short"))
	}
	n := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+n*4 {
		return nil, errors.New(core.Tr("ParameterDescription OID 数组截断", "ParameterDescription OIDs truncated"))
	}
	out := make([]uint32, n)
	for i := 0; i < n; i++ {
		out[i] = binary.BigEndian.Uint32(payload[2+i*4 : 2+i*4+4])
	}
	return out, nil
}

func EncodeRowDescription(cols []ColumnDesc) Message {
	var buf bytes.Buffer
	var u16 [2]byte
	var u32 [4]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(cols)))
	buf.Write(u16[:])
	for _, c := range cols {
		buf.WriteString(c.Name)
		buf.WriteByte(0)
		binary.BigEndian.PutUint32(u32[:], c.TableOID)
		buf.Write(u32[:])
		binary.BigEndian.PutUint16(u16[:], uint16(c.AttrNum))
		buf.Write(u16[:])
		binary.BigEndian.PutUint32(u32[:], c.TypeOID)
		buf.Write(u32[:])
		binary.BigEndian.PutUint16(u16[:], uint16(c.TypeLen))
		buf.Write(u16[:])
		binary.BigEndian.PutUint32(u32[:], uint32(c.TypeMod))
		buf.Write(u32[:])
		binary.BigEndian.PutUint16(u16[:], uint16(c.FormatCode))
		buf.Write(u16[:])
	}
	return EncodeMessage(MsgRowDescription, buf.Bytes())
}

func DecodeRowDescription(payload []byte) ([]ColumnDesc, error) {
	if len(payload) < 2 {
		return nil, errors.New(core.Tr("RowDescription 负载过短", "RowDescription payload too short"))
	}
	n := int(binary.BigEndian.Uint16(payload[0:2]))
	rest := payload[2:]
	cols := make([]ColumnDesc, 0, n)
	for i := 0; i < n; i++ {
		name, next, err := DecodeCString(rest)
		if err != nil {
			return nil, err
		}
		if len(next) < 18 {
			return nil, errors.New(core.Tr("RowDescription 列元数据截断", "RowDescription column metadata truncated"))
		}
		cols = append(cols, ColumnDesc{
			Name:       name,
			TableOID:   binary.BigEndian.Uint32(next[0:4]),
			AttrNum:    int16(binary.BigEndian.Uint16(next[4:6])),
			TypeOID:    binary.BigEndian.Uint32(next[6:10]),
			TypeLen:    int16(binary.BigEndian.Uint16(next[10:12])),
			TypeMod:    int32(binary.BigEndian.Uint32(next[12:16])),
			FormatCode: int16(binary.BigEndian.Uint16(next[16:18])),
		})
		rest = next[18:]
	}
	return cols, nil
}

// DataRowCell encodes a single DataRow column value (IsNull -> length -1).
type DataRowCell struct {
	IsNull bool
	Data   []byte
}

func EncodeDataRow(cells []DataRowCell) Message {
	var buf bytes.Buffer
	var u16 [2]byte
	var u32 [4]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(cells)))
	buf.Write(u16[:])
	for _, c := range cells {
		if c.IsNull {
			binary.BigEndian.PutUint32(u32[:], 0xFFFFFFFF)
			buf.Write(u32[:])
		} else {
			binary.BigEndian.PutUint32(u32[:], uint32(len(c.Data)))
			buf.Write(u32[:])
			buf.Write(c.Data)
		}
	}
	return EncodeMessage(MsgDataRow, buf.Bytes())
}

func DecodeDataRow(payload []byte) ([]DataRowCell, error) {
	if len(payload) < 2 {
		return nil, errors.New(core.Tr("DataRow 负载过短", "DataRow payload too short"))
	}
	n := int(binary.BigEndian.Uint16(payload[0:2]))
	rest := payload[2:]
	cells := make([]DataRowCell, n)
	for i := 0; i < n; i++ {
		if len(rest) < 4 {
			return nil, errors.New(core.Tr("DataRow 列长度截断", "DataRow column length truncated"))
		}
		l := int32(binary.BigEndian.Uint32(rest[0:4]))
		rest = rest[4:]
		if l < 0 {
			cells[i] = DataRowCell{IsNull: true}
			continue
		}
		if len(rest) < int(l) {
			return nil, errors.New(core.Tr("DataRow 列数据截断", "DataRow column value truncated"))
		}
		cp := make([]byte, int(l))
		copy(cp, rest[:int(l)])
		rest = rest[int(l):]
		cells[i] = DataRowCell{Data: cp}
	}
	return cells, nil
}

func encodeErrorNotice(msgType byte, severity, sqlstate, message, detail, hint string) Message {
	var buf bytes.Buffer
	writeField := func(code byte, val string) {
		if val == "" {
			return
		}
		buf.WriteByte(code)
		buf.WriteString(val)
		buf.WriteByte(0)
	}
	writeField('S', severity)
	writeField('V', severity)
	writeField('C', sqlstate)
	writeField('M', message)
	writeField('D', detail)
	writeField('H', hint)
	buf.WriteByte(0)
	return EncodeMessage(msgType, buf.Bytes())
}

func EncodeErrorResponse(severity, sqlstate, message, detail, hint string) Message {
	if severity == "" {
		severity = "ERROR"
	}
	if sqlstate == "" {
		sqlstate = "XX000"
	}
	return encodeErrorNotice(MsgErrorResponse, severity, sqlstate, message, detail, hint)
}

func EncodeNoticeResponse(severity, sqlstate, message string) Message {
	if severity == "" {
		severity = "NOTICE"
	}
	if sqlstate == "" {
		sqlstate = "00000"
	}
	return encodeErrorNotice(MsgNoticeResponse, severity, sqlstate, message, "", "")
}

func DecodeErrorNotice(payload []byte) ParsedError {
	var pe ParsedError
	rest := payload
	for len(rest) > 0 {
		code := rest[0]
		rest = rest[1:]
		if code == 0 {
			break
		}
		val, next, err := DecodeCString(rest)
		if err != nil {
			pe.Fields = append(pe.Fields, ErrorField{Code: code, Value: string(rest)})
			break
		}
		rest = next
		pe.Fields = append(pe.Fields, ErrorField{Code: code, Value: val})
		switch code {
		case 'S':
			pe.Severity = val
		case 'V':
			pe.SeverityV = val
		case 'C':
			pe.Code = val
		case 'M':
			pe.Message = val
		case 'D':
			pe.Detail = val
		case 'H':
			pe.Hint = val
		case 'P':
			pe.Position = val
		}
	}
	return pe
}

// --- Helpers for type/name formatting & binary parameter decoding ---

func oidName(oid uint32) string {
	switch oid {
	case 0:
		return "unspecified"
	case OIDBool:
		return "bool"
	case OIDInt8:
		return "int8"
	case OIDInt4:
		return "int4"
	case OIDText:
		return "text"
	case OIDFloat8:
		return "float8"
	case OIDVarchar:
		return "varchar"
	case OIDTimestampTZ:
		return "timestamptz"
	case OIDNumeric:
		return "numeric"
	default:
		return fmt.Sprintf("oid:%d", oid)
	}
}

func oidTypeLen(oid uint32) int16 {
	switch oid {
	case OIDBool:
		return 1
	case OIDInt4:
		return 4
	case OIDInt8, OIDFloat8, OIDTimestampTZ:
		return 8
	default:
		return -1
	}
}

func decodeParamAsString(p BindParam, hintOID uint32) string {
	if p.IsNull {
		return ""
	}
	if p.Format == FormatBinary {
		switch len(p.Data) {
		case 1:
			if hintOID == OIDBool {
				if p.Data[0] != 0 {
					return "true"
				}
				return "false"
			}
		case 2:
			return strconv.FormatInt(int64(int16(binary.BigEndian.Uint16(p.Data))), 10)
		case 4:
			if hintOID == 700 { // float4
				return strconv.FormatFloat(float64(math.Float32frombits(binary.BigEndian.Uint32(p.Data))), 'g', -1, 32)
			}
			return strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(p.Data))), 10)
		case 8:
			if hintOID == OIDFloat8 {
				return strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(p.Data)), 'g', -1, 64)
			}
			return strconv.FormatInt(int64(binary.BigEndian.Uint64(p.Data)), 10)
		}
	}
	return string(p.Data)
}

func encodeCellBytes(val any, oid uint32, fmtCode int16) DataRowCell {
	if val == nil {
		return DataRowCell{IsNull: true}
	}
	if fmtCode == FormatBinary {
		switch oid {
		case OIDBool:
			var b byte
			if toBool(val) {
				b = 1
			}
			return DataRowCell{Data: []byte{b}}
		case OIDInt4:
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(int32(toInt64(val))))
			return DataRowCell{Data: b[:]}
		case OIDInt8:
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], uint64(toInt64(val)))
			return DataRowCell{Data: b[:]}
		case OIDFloat8:
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], math.Float64bits(toFloat64(val)))
			return DataRowCell{Data: b[:]}
		}
	}
	return DataRowCell{Data: []byte(formatPGText(val, oid))}
}

func formatPGText(val any, oid uint32) string {
	if val == nil {
		return ""
	}
	switch v := val.(type) {
	case bool:
		if v {
			return "t"
		}
		return "f"
	case int:
		return strconv.Itoa(v)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		if oid == OIDNumeric {
			return strconv.FormatFloat(v, 'f', 2, 64)
		}
		return strconv.FormatFloat(v, 'g', -1, 64)
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

func formatDisplayValue(cell DataRowCell, col ColumnDesc) string {
	if cell.IsNull {
		return "NULL"
	}
	if col.FormatCode == FormatBinary {
		switch col.TypeOID {
		case OIDBool:
			if len(cell.Data) > 0 && cell.Data[0] != 0 {
				return "t"
			}
			return "f"
		case OIDInt4:
			if len(cell.Data) == 4 {
				return strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(cell.Data))), 10)
			}
		case OIDInt8:
			if len(cell.Data) == 8 {
				return strconv.FormatInt(int64(binary.BigEndian.Uint64(cell.Data)), 10)
			}
		case OIDFloat8:
			if len(cell.Data) == 8 {
				return strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(cell.Data)), 'g', -1, 64)
			}
		}
	}
	return string(cell.Data)
}

func formatHexLimit(b []byte) string {
	const maxDump = 256
	if len(b) <= maxDump {
		return core.FormatHexBytes(b)
	}
	return core.FormatHexBytes(b[:maxDump]) + fmt.Sprintf(" ... (%d B total)", len(b))
}

func txStatusDesc(st byte) string {
	switch st {
	case TxIdle:
		return core.Tr("I (空闲/无事务)", "I (idle)")
	case TxInTx:
		return core.Tr("T (事务块中)", "T (in transaction)")
	case TxFailed:
		return core.Tr("E (失败事务块)", "E (failed transaction)")
	default:
		return fmt.Sprintf("0x%02X (%q)", st, st)
	}
}

func authCodeName(code uint32) string {
	switch code {
	case AuthOK:
		return "AuthenticationOk (0)"
	case AuthCleartextPassword:
		return "AuthenticationCleartextPassword (3)"
	case AuthMD5Password:
		return "AuthenticationMD5Password (5)"
	case 2:
		return "AuthenticationKerberosV5 (2)"
	case 7:
		return "AuthenticationGSS (7)"
	case 10:
		return "AuthenticationSASL (10)"
	default:
		return fmt.Sprintf("Auth(%d)", code)
	}
}

func errorFieldName(code byte) string {
	switch code {
	case 'S':
		return "Severity(S)"
	case 'V':
		return "SeverityNonLocal(V)"
	case 'C':
		return "SQLSTATE(C)"
	case 'M':
		return "Message(M)"
	case 'D':
		return "Detail(D)"
	case 'H':
		return "Hint(H)"
	case 'P':
		return "Position(P)"
	case 'W':
		return "Where(W)"
	case 's':
		return "Schema(s)"
	case 't':
		return "Table(t)"
	case 'c':
		return "Column(c)"
	default:
		return fmt.Sprintf("Field(%q)", code)
	}
}

func frontendTypeName(t byte) string {
	switch t {
	case MsgPassword:
		return "PasswordMessage('p')"
	case MsgQuery:
		return "Query('Q')"
	case MsgParse:
		return "Parse('P')"
	case MsgBind:
		return "Bind('B')"
	case MsgDescribe:
		return "Describe('D')"
	case MsgExecute:
		return "Execute('E')"
	case MsgSync:
		return "Sync('S')"
	case MsgFlush:
		return "Flush('H')"
	case MsgClose:
		return "Close('C')"
	case MsgTerminate:
		return "Terminate('X')"
	default:
		return fmt.Sprintf("Frontend(0x%02X/%q)", t, t)
	}
}

func backendTypeName(t byte) string {
	switch t {
	case MsgAuth:
		return "Authentication('R')"
	case MsgParamStatus:
		return "ParameterStatus('S')"
	case MsgBackendKeyData:
		return "BackendKeyData('K')"
	case MsgReadyForQuery:
		return "ReadyForQuery('Z')"
	case MsgRowDescription:
		return "RowDescription('T')"
	case MsgDataRow:
		return "DataRow('D')"
	case MsgCommandComplete:
		return "CommandComplete('C')"
	case MsgEmptyQuery:
		return "EmptyQueryResponse('I')"
	case MsgErrorResponse:
		return "ErrorResponse('E')"
	case MsgNoticeResponse:
		return "NoticeResponse('N')"
	case MsgParseComplete:
		return "ParseComplete('1')"
	case MsgBindComplete:
		return "BindComplete('2')"
	case MsgCloseComplete:
		return "CloseComplete('3')"
	case MsgNoData:
		return "NoData('n')"
	case MsgPortalSuspended:
		return "PortalSuspended('s')"
	case MsgParamDesc:
		return "ParameterDescription('t')"
	default:
		return fmt.Sprintf("Backend(0x%02X/%q)", t, t)
	}
}

func previewText(s string, maxLen int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}

func toBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case float64:
		return x != 0
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		return s == "t" || s == "true" || s == "1" || s == "yes" || s == "y" || s == "on"
	default:
		return false
	}
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err == nil {
			return n
		}
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return int64(f)
	default:
		return 0
	}
}

func toFloat64(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int32:
		return float64(x)
	case int64:
		return float64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	default:
		return 0
	}
}
