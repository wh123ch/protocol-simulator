package mysql

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	"protosim/core"
)

const (
	DefaultPort         = 3306
	ProtocolVersionV10  = 0x0A
	MaxPacketPayload    = 0xFFFFFF // 16,777,215 bytes (16 MiB - 1)
	MaxMessageLimit     = 64 * 1024 * 1024
	MaxHexLogBytes      = 2048
	PacketHeaderLen     = 4
	DefaultCharsetID    = 45 // utf8mb4_general_ci (widely supported in MySQL 5.7/8.0 & MariaDB)
	DefaultAuthPlugin   = "mysql_native_password"
	RedactedPlaceholder = "[REDACTED]"
)

// Packet header indicator bytes.
const (
	PktOK           byte = 0x00
	PktAuthMoreData byte = 0x01
	PktLocalInFile  byte = 0xFB
	PktEOF          byte = 0xFE
	PktERR          byte = 0xFF
)

// Capability flags (little-endian uint32). CLIENT_SSL (0x00000800) is deliberately NOT advertised.
const (
	CapLongPassword                uint32 = 1 << 0
	CapFoundRows                   uint32 = 1 << 1
	CapLongFlag                    uint32 = 1 << 2
	CapConnectWithDB               uint32 = 1 << 3
	CapNoSchema                    uint32 = 1 << 4
	CapCompress                    uint32 = 1 << 5
	CapODBC                        uint32 = 1 << 6
	CapLocalFiles                  uint32 = 1 << 7
	CapIgnoreSpace                 uint32 = 1 << 8
	CapProtocol41                  uint32 = 1 << 9
	CapInteractive                 uint32 = 1 << 10
	CapSSL                         uint32 = 1 << 11
	CapIgnoreSIGPIPE               uint32 = 1 << 12
	CapTransactions                uint32 = 1 << 13
	CapReserved                    uint32 = 1 << 14
	CapSecureConnection            uint32 = 1 << 15
	CapMultiStatements             uint32 = 1 << 16
	CapMultiResults                uint32 = 1 << 17
	CapPSMultiResults              uint32 = 1 << 18
	CapPluginAuth                  uint32 = 1 << 19
	CapConnectAttrs                uint32 = 1 << 20
	CapPluginAuthLenEncClientData  uint32 = 1 << 21
	CapCanHandleExpiredPasswords   uint32 = 1 << 22
	CapSessionTrack                uint32 = 1 << 23
	CapDeprecateEOF                uint32 = 1 << 24
	CapOptionalResultsetMetadata   uint32 = 1 << 25
	CapZstdCompression             uint32 = 1 << 26
)

// Server status flags (little-endian uint16).
const (
	StatusInTrans           uint16 = 0x0001
	StatusAutocommit        uint16 = 0x0002
	StatusMoreResultsExists uint16 = 0x0008
	StatusNoGoodIndexUsed   uint16 = 0x0010
	StatusNoIndexUsed       uint16 = 0x0020
	StatusCursorExists      uint16 = 0x0040
	StatusLastRowSent       uint16 = 0x0080
	StatusDBDropped         uint16 = 0x0100
	StatusNoBackslashEscape uint16 = 0x0200
	StatusMetadataChanged   uint16 = 0x0400
)

// Command bytes (Command Phase).
const (
	ComQuit        byte = 0x01
	ComInitDB      byte = 0x02
	ComQuery       byte = 0x03
	ComFieldList   byte = 0x04
	ComStatistics  byte = 0x09
	ComPing        byte = 0x0E
	ComChangeUser  byte = 0x11
	ComStmtPrepare byte = 0x16
	ComStmtExecute byte = 0x17
	ComStmtSendLD  byte = 0x18
	ComStmtClose   byte = 0x19
	ComStmtReset   byte = 0x1A
	ComSetOption   byte = 0x1B
	ComStmtFetch   byte = 0x1C
)

// Column types (Protocol::ColumnType).
const (
	FieldTypeDecimal    byte = 0x00
	FieldTypeTiny       byte = 0x01
	FieldTypeShort      byte = 0x02
	FieldTypeLong       byte = 0x03
	FieldTypeFloat      byte = 0x04
	FieldTypeDouble     byte = 0x05
	FieldTypeNULL       byte = 0x06
	FieldTypeTimestamp  byte = 0x07
	FieldTypeLongLong   byte = 0x08
	FieldTypeInt24      byte = 0x09
	FieldTypeDate       byte = 0x0A
	FieldTypeTime       byte = 0x0B
	FieldTypeDateTime   byte = 0x0C
	FieldTypeYear       byte = 0x0D
	FieldTypeVarChar    byte = 0x0F
	FieldTypeBit        byte = 0x10
	FieldTypeJSON       byte = 0xF5
	FieldTypeNewDecimal byte = 0xF6
	FieldTypeTinyBLOB   byte = 0xF9
	FieldTypeMediumBLOB byte = 0xFA
	FieldTypeLongBLOB   byte = 0xFB
	FieldTypeBLOB       byte = 0xFC
	FieldTypeVarString  byte = 0xFD
	FieldTypeString     byte = 0xFE
)

// Column flags.
const (
	FlagNotNULL       uint16 = 1 << 0
	FlagPriKey        uint16 = 1 << 1
	FlagUniqueKey     uint16 = 1 << 2
	FlagMultipleKey   uint16 = 1 << 3
	FlagBLOB          uint16 = 1 << 4
	FlagUnsigned      uint16 = 1 << 5
	FlagZeroFill      uint16 = 1 << 6
	FlagBinary        uint16 = 1 << 7
	FlagAutoIncrement uint16 = 1 << 9
)

// Common MySQL error codes.
const (
	ErrUnknownCommand uint16 = 1047
	ErrAccessDenied   uint16 = 1045
	ErrBadDB          uint16 = 1049
	ErrTableExists    uint16 = 1050
	ErrBadField       uint16 = 1054
	ErrParseError     uint16 = 1064
	ErrNoSuchTable    uint16 = 1146
	ErrLockWait       uint16 = 1205
	ErrUnknownStmt    uint16 = 1243
	ErrNoDBSelected   uint16 = 1046
	ErrParamCount     uint16 = 1210
)

// Packet represents a single logical MySQL packet (possibly reassembled from >= 16 MiB chunks).
type Packet struct {
	SeqID   byte
	Payload []byte
	Raw     []byte // wire bytes including 4B header(s)
	Chunks  int    // number of physical frames combined
}

// HandshakeV10 models the initial server greeting packet.
type HandshakeV10 struct {
	ProtocolVersion byte
	ServerVersion   string
	ConnectionID    uint32
	AuthPluginData  [20]byte
	CapabilityFlags uint32
	CharacterSet    byte
	StatusFlags     uint16
	AuthPluginName  string
}

// HandshakeResponse41 models the client login response packet (with auth byte range for redaction).
type HandshakeResponse41 struct {
	CapabilityFlags uint32
	MaxPacketSize   uint32
	CharacterSet    byte
	User            string
	AuthResponse    []byte
	Database        string
	AuthPluginName  string
	ConnectAttrs    map[string]string

	AuthOffset int // offset inside payload
	AuthLen    int // byte length inside payload
}

// AuthSwitchRequest models server-to-client 0xFE AuthSwitchRequest.
type AuthSwitchRequest struct {
	PluginName string
	AuthData   []byte
}

// OKPacket models an OK_Packet (header 0x00 or 0xFE when CLIENT_DEPRECATE_EOF is set).
type OKPacket struct {
	Header       byte
	AffectedRows uint64
	LastInsertID uint64
	StatusFlags  uint16
	Warnings     uint16
	Info         string
}

// ERRPacket models an ERR_Packet (header 0xFF).
type ERRPacket struct {
	ErrorCode      uint16
	SQLStateMarker byte
	SQLState       string
	Message        string
}

// EOFPacket models a classic 5-byte EOF_Packet (header 0xFE).
type EOFPacket struct {
	Warnings    uint16
	StatusFlags uint16
}

// ColumnDef models Protocol::ColumnDefinition41.
type ColumnDef struct {
	Catalog   string
	Schema    string
	Table     string
	OrgTable  string
	Name      string
	OrgName   string
	Charset   uint16
	Length    uint32
	Type      byte
	Flags     uint16
	Decimals  byte
	Friendly  string
}

// StmtPrepareOK models COM_STMT_PREPARE_OK.
type StmtPrepareOK struct {
	StmtID     uint32
	NumColumns uint16
	NumParams  uint16
	Warnings   uint16
}

// StmtParam represents a decoded binary parameter in COM_STMT_EXECUTE.
type StmtParam struct {
	Type     byte
	Unsigned bool
	IsNull   bool
	Value    any
}

// Packet framing helpers (uint24 little-endian).
func putUint24(dst []byte, n int) {
	dst[0] = byte(n)
	dst[1] = byte(n >> 8)
	dst[2] = byte(n >> 16)
}

func getUint24(src []byte) int {
	return int(src[0]) | int(src[1])<<8 | int(src[2])<<16
}

// EncodePacketFrames splits payload into MySQL wire frames using maxChunk (typically MaxPacketPayload).
// When len(payload) is an exact non-zero multiple of maxChunk, a trailing 0-length terminator packet is appended.
func EncodePacketFrames(seq byte, payload []byte, maxChunk int) (raw []byte, nextSeq byte) {
	if maxChunk <= 0 || maxChunk > MaxPacketPayload {
		maxChunk = MaxPacketPayload
	}
	nextSeq = seq
	if len(payload) == 0 {
		hdr := [PacketHeaderLen]byte{0, 0, 0, nextSeq}
		return hdr[:], nextSeq + 1
	}
	off := 0
	for {
		rem := len(payload) - off
		size := rem
		if size > maxChunk {
			size = maxChunk
		}
		var hdr [PacketHeaderLen]byte
		putUint24(hdr[:3], size)
		hdr[3] = nextSeq
		nextSeq++
		raw = append(raw, hdr[:]...)
		if size > 0 {
			raw = append(raw, payload[off:off+size]...)
			off += size
		}
		if size < maxChunk {
			break
		}
		if off == len(payload) {
			// Exact multiple of maxChunk: append zero-length terminator packet.
			var term [PacketHeaderLen]byte
			term[3] = nextSeq
			nextSeq++
			raw = append(raw, term[:]...)
			break
		}
	}
	return raw, nextSeq
}

// EncodePacket encodes a single logical packet with the standard 0xFFFFFF max chunk size.
func EncodePacket(seq byte, payload []byte) ([]byte, byte) {
	return EncodePacketFrames(seq, payload, MaxPacketPayload)
}

// MakePacket constructs a Packet value for logging and writing.
func MakePacket(seq byte, payload []byte) (Packet, byte) {
	raw, next := EncodePacket(seq, payload)
	chunks := 1
	if len(payload) >= MaxPacketPayload {
		chunks = len(payload)/MaxPacketPayload + 1
	}
	return Packet{
		SeqID:   seq,
		Payload: append([]byte(nil), payload...),
		Raw:     raw,
		Chunks:  chunks,
	}, next
}

// ReadPacket reads one logical MySQL packet from r using io.ReadFull.
// Automatically handles TCP coalescing, byte-by-byte fragmentation, and >= 0xFFFFFF multi-packet reassembly.
func ReadPacket(r io.Reader) (Packet, error) {
	return readPacketWithLimit(r, MaxPacketPayload)
}

func readPacketWithLimit(r io.Reader, maxChunk int) (Packet, error) {
	if maxChunk <= 0 || maxChunk > MaxPacketPayload {
		maxChunk = MaxPacketPayload
	}
	var hdr [PacketHeaderLen]byte
	var out Packet
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return Packet{}, err
		}
		pktLen := getUint24(hdr[:3])
		if out.Chunks == 0 {
			out.SeqID = hdr[3]
		}
		if len(out.Payload)+pktLen > MaxMessageLimit {
			return Packet{}, fmt.Errorf(core.Tr("MySQL 报文重组超过上限 %d 字节", "MySQL packet exceeds max limit %d bytes"), MaxMessageLimit)
		}
		var body []byte
		if pktLen > 0 {
			body = make([]byte, pktLen)
			if _, err := io.ReadFull(r, body); err != nil {
				return Packet{}, err
			}
			out.Payload = append(out.Payload, body...)
		}
		out.Raw = append(out.Raw, hdr[:]...)
		if pktLen > 0 {
			out.Raw = append(out.Raw, body...)
		}
		out.Chunks++
		if pktLen < maxChunk {
			return out, nil
		}
	}
}

// Length-Encoded Integer & String helpers.

// AppendLenEncInt encodes n as a MySQL length-encoded integer.
func AppendLenEncInt(dst []byte, n uint64) []byte {
	switch {
	case n <= 250:
		return append(dst, byte(n))
	case n <= 0xFFFF:
		dst = append(dst, 0xFC)
		return binary.LittleEndian.AppendUint16(dst, uint16(n))
	case n <= 0xFFFFFF:
		return append(dst, 0xFD, byte(n), byte(n>>8), byte(n>>16))
	default:
		dst = append(dst, 0xFE)
		return binary.LittleEndian.AppendUint64(dst, n)
	}
}

// ReadLenEncInt decodes a MySQL length-encoded integer.
// Returns (value, isNull, bytesConsumed, err).
func ReadLenEncInt(b []byte) (uint64, bool, int, error) {
	if len(b) == 0 {
		return 0, false, 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case 0xFB:
		return 0, true, 1, nil
	case 0xFC:
		if len(b) < 3 {
			return 0, false, 0, errors.New(core.Tr("lenenc 整数 (0xFC) 截断", "Truncated lenenc integer (0xFC)"))
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), false, 3, nil
	case 0xFD:
		if len(b) < 4 {
			return 0, false, 0, errors.New(core.Tr("lenenc 整数 (0xFD) 截断", "Truncated lenenc integer (0xFD)"))
		}
		return uint64(getUint24(b[1:4])), false, 4, nil
	case 0xFE:
		if len(b) < 9 {
			return 0, false, 0, errors.New(core.Tr("lenenc 整数 (0xFE) 截断", "Truncated lenenc integer (0xFE)"))
		}
		return binary.LittleEndian.Uint64(b[1:9]), false, 9, nil
	default:
		return uint64(b[0]), false, 1, nil
	}
}

// AppendLenEncString encodes s as a length-encoded string.
func AppendLenEncString(dst []byte, s string) []byte {
	dst = AppendLenEncInt(dst, uint64(len(s)))
	return append(dst, s...)
}

// AppendLenEncBytes encodes raw bytes as a length-encoded string.
func AppendLenEncBytes(dst, raw []byte) []byte {
	dst = AppendLenEncInt(dst, uint64(len(raw)))
	return append(dst, raw...)
}

// ReadLenEncBytes decodes a length-encoded byte slice (supports 0xFB NULL).
func ReadLenEncBytes(b []byte) ([]byte, bool, int, error) {
	length, isNull, n, err := ReadLenEncInt(b)
	if err != nil {
		return nil, false, 0, err
	}
	if isNull {
		return nil, true, n, nil
	}
	if uint64(len(b)-n) < length {
		return nil, false, 0, errors.New(core.Tr("lenenc 字符串负载截断", "Truncated lenenc string payload"))
	}
	end := n + int(length)
	cp := make([]byte, int(length))
	copy(cp, b[n:end])
	return cp, false, end, nil
}

// ReadLenEncString decodes a length-encoded string.
func ReadLenEncString(b []byte) (string, bool, int, error) {
	raw, isNull, n, err := ReadLenEncBytes(b)
	if err != nil || isNull {
		return "", isNull, n, err
	}
	return string(raw), false, n, nil
}

// Auth scramble helpers (mysql_native_password, SHA-1 double-hash XOR).

// GenerateSalt creates a 20-byte non-zero random challenge salt.
func GenerateSalt() [20]byte {
	var salt [20]byte
	_, _ = rand.Read(salt[:])
	// Replace 0x00 bytes with non-zero printable bytes so legacy NUL-delimited parsers never split early.
	for i := range salt {
		if salt[i] == 0x00 {
			salt[i] = byte('!' + (i % 60))
		}
	}
	return salt
}

// ScrambleNativePassword computes SHA1(password) XOR SHA1(salt[0:20] + SHA1(SHA1(password))).
// Matches go-sql-driver/mysql auth_mysql_native.go.
func ScrambleNativePassword(salt []byte, password string) []byte {
	if len(password) == 0 {
		return nil
	}
	if len(salt) > 20 {
		salt = salt[:20]
	}
	h := sha1.New()
	h.Write([]byte(password))
	stage1 := h.Sum(nil) // SHA1(pw)

	h.Reset()
	h.Write(stage1)
	stage2 := h.Sum(nil) // SHA1(SHA1(pw))

	h.Reset()
	h.Write(salt)
	h.Write(stage2)
	scramble := h.Sum(nil) // SHA1(salt + stage2)

	for i := range scramble {
		scramble[i] ^= stage1[i]
	}
	return scramble
}

// VerifyNativePassword verifies a client mysql_native_password auth response against expected password.
func VerifyNativePassword(salt []byte, password string, response []byte) bool {
	if password == "" {
		return len(response) == 0
	}
	if len(response) != sha1.Size || len(salt) < 20 {
		return false
	}
	expected := ScrambleNativePassword(salt[:20], password)
	if len(expected) != len(response) {
		return false
	}
	var diff byte
	for i := range expected {
		diff |= expected[i] ^ response[i]
	}
	return diff == 0
}

// DefaultServerCapabilities returns server capability flags WITHOUT CLIENT_SSL.
func DefaultServerCapabilities(deprecateEOF bool) uint32 {
	caps := CapLongPassword |
		CapFoundRows |
		CapLongFlag |
		CapConnectWithDB |
		CapProtocol41 |
		CapTransactions |
		CapSecureConnection |
		CapMultiResults |
		CapPSMultiResults |
		CapPluginAuth |
		CapPluginAuthLenEncClientData
	if deprecateEOF {
		caps |= CapDeprecateEOF
	}
	return caps
}

// EncodeHandshakeV10 encodes Protocol::HandshakeV10.
func EncodeHandshakeV10(h HandshakeV10) []byte {
	ver := h.ProtocolVersion
	if ver == 0 {
		ver = ProtocolVersionV10
	}
	plugin := h.AuthPluginName
	if plugin == "" {
		plugin = DefaultAuthPlugin
	}
	charset := h.CharacterSet
	if charset == 0 {
		charset = DefaultCharsetID
	}
	caps := h.CapabilityFlags &^ CapSSL // enforce plaintext-only
	var buf bytes.Buffer
	buf.WriteByte(ver)
	buf.WriteString(h.ServerVersion)
	buf.WriteByte(0x00)
	_ = binary.Write(&buf, binary.LittleEndian, h.ConnectionID)
	buf.Write(h.AuthPluginData[:8]) // auth-plugin-data-part-1 (8B)
	buf.WriteByte(0x00)             // filler
	_ = binary.Write(&buf, binary.LittleEndian, uint16(caps&0xFFFF))
	buf.WriteByte(charset)
	_ = binary.Write(&buf, binary.LittleEndian, h.StatusFlags)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(caps>>16))
	if caps&CapPluginAuth != 0 {
		buf.WriteByte(21) // 8 + 12 + 1 terminating NUL
	} else {
		buf.WriteByte(0)
	}
	buf.Write(make([]byte, 10)) // reserved (10 zero bytes)
	// auth-plugin-data-part-2: 12 bytes + terminating 0x00 = 13 bytes.
	buf.Write(h.AuthPluginData[8:20])
	buf.WriteByte(0x00)
	if caps&CapPluginAuth != 0 {
		buf.WriteString(plugin)
		buf.WriteByte(0x00)
	}
	return buf.Bytes()
}

// DecodeHandshakeV10 decodes Protocol::HandshakeV10.
func DecodeHandshakeV10(payload []byte) (HandshakeV10, error) {
	var h HandshakeV10
	if len(payload) < 16 {
		return h, fmt.Errorf(core.Tr("HandshakeV10 过短 (%d B)", "HandshakeV10 too short (%d B)"), len(payload))
	}
	h.ProtocolVersion = payload[0]
	if h.ProtocolVersion != ProtocolVersionV10 {
		return h, fmt.Errorf(core.Tr("不支持的 MySQL 协议版本: 0x%02X (需 0x0A)", "Unsupported MySQL protocol version: 0x%02X (expected 0x0A)"), h.ProtocolVersion)
	}
	end := bytes.IndexByte(payload[1:], 0x00)
	if end < 0 {
		return h, errors.New(core.Tr("HandshakeV10 缺少 server_version NUL 终止符", "HandshakeV10 missing server_version NUL terminator"))
	}
	h.ServerVersion = string(payload[1 : 1+end])
	pos := 1 + end + 1
	if pos+4+8+1+2 > len(payload) {
		return h, errors.New(core.Tr("HandshakeV10 基础字段截断", "HandshakeV10 truncated base fields"))
	}
	h.ConnectionID = binary.LittleEndian.Uint32(payload[pos : pos+4])
	pos += 4
	copy(h.AuthPluginData[:8], payload[pos:pos+8])
	pos += 8 + 1 // skip filler
	capsLow := binary.LittleEndian.Uint16(payload[pos : pos+2])
	h.CapabilityFlags = uint32(capsLow)
	pos += 2
	if len(payload) > pos {
		if pos+1+2+2+1+10 > len(payload) {
			return h, errors.New(core.Tr("HandshakeV10 扩展字段截断", "HandshakeV10 truncated extended fields"))
		}
		h.CharacterSet = payload[pos]
		pos++
		h.StatusFlags = binary.LittleEndian.Uint16(payload[pos : pos+2])
		pos += 2
		capsHigh := binary.LittleEndian.Uint16(payload[pos : pos+2])
		h.CapabilityFlags |= uint32(capsHigh) << 16
		pos += 2
		authLen := int(payload[pos])
		pos++
		pos += 10 // reserved
		if h.CapabilityFlags&CapSecureConnection != 0 {
			part2Len := 13
			if authLen > 8 && authLen-8 > part2Len {
				part2Len = authLen - 8
			}
			if pos+12 > len(payload) {
				return h, errors.New(core.Tr("HandshakeV10 auth-plugin-data-part-2 截断", "HandshakeV10 truncated auth-plugin-data-part-2"))
			}
			copy(h.AuthPluginData[8:20], payload[pos:pos+12])
			pos += part2Len
			if pos > len(payload) {
				pos = len(payload)
			}
		}
		if h.CapabilityFlags&CapPluginAuth != 0 && pos < len(payload) {
			if idx := bytes.IndexByte(payload[pos:], 0x00); idx >= 0 {
				h.AuthPluginName = string(payload[pos : pos+idx])
			} else {
				h.AuthPluginName = string(payload[pos:])
			}
		}
	}
	return h, nil
}

// EncodeHandshakeResponse41 encodes Protocol::HandshakeResponse41.
func EncodeHandshakeResponse41(r HandshakeResponse41) []byte {
	var buf bytes.Buffer
	caps := r.CapabilityFlags | CapProtocol41
	caps &^= CapSSL
	if r.Database != "" {
		caps |= CapConnectWithDB
	}
	if r.AuthPluginName != "" {
		caps |= CapPluginAuth
	}
	maxPkt := r.MaxPacketSize
	if maxPkt == 0 {
		maxPkt = MaxPacketPayload
	}
	charset := r.CharacterSet
	if charset == 0 {
		charset = DefaultCharsetID
	}
	_ = binary.Write(&buf, binary.LittleEndian, caps)
	_ = binary.Write(&buf, binary.LittleEndian, maxPkt)
	buf.WriteByte(charset)
	buf.Write(make([]byte, 23)) // reserved filler
	buf.WriteString(r.User)
	buf.WriteByte(0x00)
	if caps&CapPluginAuthLenEncClientData != 0 {
		buf.Write(AppendLenEncBytes(nil, r.AuthResponse))
	} else if caps&CapSecureConnection != 0 {
		buf.WriteByte(byte(len(r.AuthResponse)))
		buf.Write(r.AuthResponse)
	} else {
		buf.Write(r.AuthResponse)
		buf.WriteByte(0x00)
	}
	if caps&CapConnectWithDB != 0 {
		buf.WriteString(r.Database)
		buf.WriteByte(0x00)
	}
	if caps&CapPluginAuth != 0 {
		buf.WriteString(r.AuthPluginName)
		buf.WriteByte(0x00)
	}
	return buf.Bytes()
}

// DecodeHandshakeResponse41 decodes Protocol::HandshakeResponse41 and records auth-response byte offsets for redaction.
func DecodeHandshakeResponse41(payload []byte) (HandshakeResponse41, error) {
	var r HandshakeResponse41
	if len(payload) < 32 {
		return r, fmt.Errorf(core.Tr("HandshakeResponse41 过短 (%d B)", "HandshakeResponse41 too short (%d B)"), len(payload))
	}
	r.CapabilityFlags = binary.LittleEndian.Uint32(payload[0:4])
	r.MaxPacketSize = binary.LittleEndian.Uint32(payload[4:8])
	r.CharacterSet = payload[8]
	pos := 32 // 4 + 4 + 1 + 23 reserved

	// username (NUL-terminated)
	idx := bytes.IndexByte(payload[pos:], 0x00)
	if idx < 0 {
		return r, errors.New(core.Tr("HandshakeResponse41 缺少用户名终止符", "HandshakeResponse41 missing username NUL terminator"))
	}
	r.User = string(payload[pos : pos+idx])
	pos += idx + 1

	// auth response
	if r.CapabilityFlags&CapPluginAuthLenEncClientData != 0 {
		if pos >= len(payload) {
			return r, errors.New(core.Tr("HandshakeResponse41 缺少 auth_response 长度", "HandshakeResponse41 missing auth_response length"))
		}
		l, _, n, err := ReadLenEncInt(payload[pos:])
		if err != nil {
			return r, err
		}
		pos += n
		if uint64(len(payload)-pos) < l {
			return r, errors.New(core.Tr("HandshakeResponse41 auth_response 截断", "HandshakeResponse41 truncated auth_response"))
		}
		r.AuthOffset = pos
		r.AuthLen = int(l)
		r.AuthResponse = append([]byte(nil), payload[pos:pos+int(l)]...)
		pos += int(l)
	} else if r.CapabilityFlags&CapSecureConnection != 0 {
		if pos >= len(payload) {
			return r, errors.New(core.Tr("HandshakeResponse41 缺少 auth_response 长度", "HandshakeResponse41 missing auth_response length"))
		}
		l := int(payload[pos])
		pos++
		if pos+l > len(payload) {
			return r, errors.New(core.Tr("HandshakeResponse41 auth_response 截断", "HandshakeResponse41 truncated auth_response"))
		}
		r.AuthOffset = pos
		r.AuthLen = l
		r.AuthResponse = append([]byte(nil), payload[pos:pos+l]...)
		pos += l
	} else {
		end := bytes.IndexByte(payload[pos:], 0x00)
		if end < 0 {
			end = len(payload) - pos
		}
		r.AuthOffset = pos
		r.AuthLen = end
		r.AuthResponse = append([]byte(nil), payload[pos:pos+end]...)
		pos += end
		if pos < len(payload) {
			pos++
		}
	}

	if r.CapabilityFlags&CapConnectWithDB != 0 && pos < len(payload) {
		end := bytes.IndexByte(payload[pos:], 0x00)
		if end < 0 {
			r.Database = string(payload[pos:])
			pos = len(payload)
		} else {
			r.Database = string(payload[pos : pos+end])
			pos += end + 1
		}
	}
	if r.CapabilityFlags&CapPluginAuth != 0 && pos < len(payload) {
		end := bytes.IndexByte(payload[pos:], 0x00)
		if end < 0 {
			r.AuthPluginName = string(payload[pos:])
			pos = len(payload)
		} else {
			r.AuthPluginName = string(payload[pos : pos+end])
			pos += end + 1
		}
	}
	if r.CapabilityFlags&CapConnectAttrs != 0 && pos < len(payload) {
		attrLen, _, n, err := ReadLenEncInt(payload[pos:])
		if err == nil && uint64(len(payload)-pos-n) >= attrLen {
			attrsRaw := payload[pos+n : pos+n+int(attrLen)]
			r.ConnectAttrs = make(map[string]string)
			ap := 0
			for ap < len(attrsRaw) {
				k, _, kn, kerr := ReadLenEncString(attrsRaw[ap:])
				if kerr != nil {
					break
				}
				ap += kn
				v, _, vn, verr := ReadLenEncString(attrsRaw[ap:])
				if verr != nil {
					break
				}
				ap += vn
				r.ConnectAttrs[k] = v
			}
		}
	}
	return r, nil
}

// EncodeAuthSwitchRequest builds an AuthSwitchRequest (0xFE).
func EncodeAuthSwitchRequest(plugin string, salt [20]byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(PktEOF)
	buf.WriteString(plugin)
	buf.WriteByte(0x00)
	buf.Write(salt[:])
	buf.WriteByte(0x00)
	return buf.Bytes()
}

// DecodeAuthSwitchRequest parses an AuthSwitchRequest (0xFE).
func DecodeAuthSwitchRequest(payload []byte) (AuthSwitchRequest, error) {
	var req AuthSwitchRequest
	if len(payload) == 0 || payload[0] != PktEOF {
		return req, errors.New(core.Tr("非法的 AuthSwitchRequest 起始字节", "Invalid AuthSwitchRequest header byte"))
	}
	if len(payload) == 1 {
		req.PluginName = "mysql_old_password"
		return req, nil
	}
	end := bytes.IndexByte(payload[1:], 0x00)
	if end < 0 {
		return req, errors.New(core.Tr("AuthSwitchRequest 缺少插件名终止符", "AuthSwitchRequest missing plugin name NUL terminator"))
	}
	req.PluginName = string(payload[1 : 1+end])
	rest := payload[1+end+1:]
	if len(rest) >= 20 {
		req.AuthData = append([]byte(nil), rest[:20]...)
	} else {
		req.AuthData = append([]byte(nil), rest...)
	}
	return req, nil
}

// EncodeOKPacket encodes OK_Packet (header = 0x00 or 0xFE for CLIENT_DEPRECATE_EOF).
func EncodeOKPacket(ok OKPacket) []byte {
	hdr := ok.Header
	if hdr == 0 {
		hdr = PktOK
	}
	var buf bytes.Buffer
	buf.WriteByte(hdr)
	buf.Write(AppendLenEncInt(nil, ok.AffectedRows))
	buf.Write(AppendLenEncInt(nil, ok.LastInsertID))
	_ = binary.Write(&buf, binary.LittleEndian, ok.StatusFlags)
	_ = binary.Write(&buf, binary.LittleEndian, ok.Warnings)
	if ok.Info != "" {
		buf.WriteString(ok.Info)
	}
	return buf.Bytes()
}

// DecodeOKPacket decodes an OK_Packet (0x00 or 0xFE in DEPRECATE_EOF mode).
func DecodeOKPacket(payload []byte) (OKPacket, error) {
	var ok OKPacket
	if len(payload) < 7 || (payload[0] != PktOK && payload[0] != PktEOF) {
		return ok, errors.New(core.Tr("非法的 OK_Packet", "Invalid OK_Packet"))
	}
	ok.Header = payload[0]
	pos := 1
	aff, _, n, err := ReadLenEncInt(payload[pos:])
	if err != nil {
		return ok, err
	}
	ok.AffectedRows = aff
	pos += n
	lid, _, m, err := ReadLenEncInt(payload[pos:])
	if err != nil {
		return ok, err
	}
	ok.LastInsertID = lid
	pos += m
	if pos+4 > len(payload) {
		return ok, errors.New(core.Tr("OK_Packet 状态字段截断", "OK_Packet truncated status fields"))
	}
	ok.StatusFlags = binary.LittleEndian.Uint16(payload[pos : pos+2])
	ok.Warnings = binary.LittleEndian.Uint16(payload[pos+2 : pos+4])
	pos += 4
	if pos < len(payload) {
		ok.Info = string(payload[pos:])
	}
	return ok, nil
}

// EncodeERRPacket encodes ERR_Packet (0xFF).
func EncodeERRPacket(code uint16, sqlState, msg string) []byte {
	if len(sqlState) != 5 {
		sqlState = "HY000"
	}
	var buf bytes.Buffer
	buf.WriteByte(PktERR)
	_ = binary.Write(&buf, binary.LittleEndian, code)
	buf.WriteByte('#')
	buf.WriteString(sqlState)
	buf.WriteString(msg)
	return buf.Bytes()
}

// DecodeERRPacket decodes ERR_Packet (0xFF).
func DecodeERRPacket(payload []byte) (ERRPacket, error) {
	var er ERRPacket
	if len(payload) < 3 || payload[0] != PktERR {
		return er, errors.New(core.Tr("非法的 ERR_Packet", "Invalid ERR_Packet"))
	}
	er.ErrorCode = binary.LittleEndian.Uint16(payload[1:3])
	pos := 3
	if len(payload) >= 9 && payload[3] == '#' {
		er.SQLStateMarker = '#'
		er.SQLState = string(payload[4:9])
		pos = 9
	}
	er.Message = string(payload[pos:])
	return er, nil
}

// EncodeEOFPacket encodes a 5-byte classic EOF_Packet (0xFE).
func EncodeEOFPacket(warnings, statusFlags uint16) []byte {
	var b [5]byte
	b[0] = PktEOF
	binary.LittleEndian.PutUint16(b[1:3], warnings)
	binary.LittleEndian.PutUint16(b[3:5], statusFlags)
	return b[:]
}

// DecodeEOFPacket decodes a 5-byte classic EOF_Packet (0xFE).
func DecodeEOFPacket(payload []byte) (EOFPacket, error) {
	var e EOFPacket
	if len(payload) < 5 || payload[0] != PktEOF {
		return e, errors.New(core.Tr("非法的 EOF_Packet", "Invalid EOF_Packet"))
	}
	e.Warnings = binary.LittleEndian.Uint16(payload[1:3])
	e.StatusFlags = binary.LittleEndian.Uint16(payload[3:5])
	return e, nil
}

// IsClassicEOFPacket distinguishes a 5-byte EOF_Packet from a DEPRECATE_EOF OK_Packet or AuthSwitchRequest.
func IsClassicEOFPacket(payload []byte) bool {
	return len(payload) > 0 && payload[0] == PktEOF && len(payload) < 9
}

// IsTerminatorEOFOrOK reports whether a row-phase packet terminates a resultset.
func IsTerminatorEOFOrOK(payload []byte, deprecateEOF bool) bool {
	if len(payload) == 0 || payload[0] != PktEOF || len(payload) > MaxPacketPayload {
		return false
	}
	if deprecateEOF {
		return len(payload) >= 7
	}
	return len(payload) < 9
}

// EncodeColumnDef41 encodes Protocol::ColumnDefinition41.
func EncodeColumnDef41(c ColumnDef) []byte {
	cat := c.Catalog
	if cat == "" {
		cat = "def"
	}
	charset := c.Charset
	if charset == 0 {
		charset = DefaultCharsetID
	}
	colLen := c.Length
	if colLen == 0 {
		colLen = 255
	}
	var buf bytes.Buffer
	buf.Write(AppendLenEncString(nil, cat))
	buf.Write(AppendLenEncString(nil, c.Schema))
	buf.Write(AppendLenEncString(nil, c.Table))
	buf.Write(AppendLenEncString(nil, c.OrgTable))
	buf.Write(AppendLenEncString(nil, c.Name))
	buf.Write(AppendLenEncString(nil, c.OrgName))
	buf.WriteByte(0x0C) // length of fixed-length fields
	_ = binary.Write(&buf, binary.LittleEndian, charset)
	_ = binary.Write(&buf, binary.LittleEndian, colLen)
	buf.WriteByte(c.Type)
	_ = binary.Write(&buf, binary.LittleEndian, c.Flags)
	buf.WriteByte(c.Decimals)
	buf.Write([]byte{0x00, 0x00}) // filler
	return buf.Bytes()
}

// DecodeColumnDef41 decodes Protocol::ColumnDefinition41.
func DecodeColumnDef41(payload []byte) (ColumnDef, error) {
	var c ColumnDef
	pos := 0
	var err error
	var n int
	if c.Catalog, _, n, err = ReadLenEncString(payload[pos:]); err != nil {
		return c, err
	}
	pos += n
	if c.Schema, _, n, err = ReadLenEncString(payload[pos:]); err != nil {
		return c, err
	}
	pos += n
	if c.Table, _, n, err = ReadLenEncString(payload[pos:]); err != nil {
		return c, err
	}
	pos += n
	if c.OrgTable, _, n, err = ReadLenEncString(payload[pos:]); err != nil {
		return c, err
	}
	pos += n
	if c.Name, _, n, err = ReadLenEncString(payload[pos:]); err != nil {
		return c, err
	}
	pos += n
	if c.OrgName, _, n, err = ReadLenEncString(payload[pos:]); err != nil {
		return c, err
	}
	pos += n
	if pos+1+2+4+1+2+1 > len(payload) {
		return c, errors.New(core.Tr("ColumnDefinition41 定长字段截断", "ColumnDefinition41 truncated fixed fields"))
	}
	pos++ // 0x0C fixed len marker
	c.Charset = binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	c.Length = binary.LittleEndian.Uint32(payload[pos : pos+4])
	pos += 4
	c.Type = payload[pos]
	pos++
	c.Flags = binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	c.Decimals = payload[pos]
	c.Friendly = fieldTypeName(c.Type)
	return c, nil
}

// EncodeTextRow encodes a Text Resultset Row as length-encoded strings (nil => 0xFB NULL).
func EncodeTextRow(values []any) []byte {
	var buf bytes.Buffer
	for _, v := range values {
		if v == nil {
			buf.WriteByte(0xFB)
			continue
		}
		buf.Write(AppendLenEncString(nil, formatMySQLValue(v)))
	}
	return buf.Bytes()
}

// DecodeTextRow decodes a Text Resultset Row into display strings ("NULL" for 0xFB).
func DecodeTextRow(payload []byte, colCount int) ([]string, error) {
	out := make([]string, colCount)
	pos := 0
	for i := 0; i < colCount; i++ {
		if pos >= len(payload) {
			return nil, errors.New(core.Tr("Text Resultset Row 字段截断", "Truncated Text Resultset Row field"))
		}
		s, isNull, n, err := ReadLenEncString(payload[pos:])
		if err != nil {
			return nil, err
		}
		if isNull {
			out[i] = "NULL"
		} else {
			out[i] = s
		}
		pos += n
	}
	return out, nil
}

// EncodeStmtPrepareOK encodes COM_STMT_PREPARE_OK (12 bytes).
func EncodeStmtPrepareOK(ok StmtPrepareOK) []byte {
	var b [12]byte
	b[0] = PktOK
	binary.LittleEndian.PutUint32(b[1:5], ok.StmtID)
	binary.LittleEndian.PutUint16(b[5:7], ok.NumColumns)
	binary.LittleEndian.PutUint16(b[7:9], ok.NumParams)
	b[9] = 0x00 // reserved filler
	binary.LittleEndian.PutUint16(b[10:12], ok.Warnings)
	return b[:]
}

// DecodeStmtPrepareOK decodes COM_STMT_PREPARE_OK.
func DecodeStmtPrepareOK(payload []byte) (StmtPrepareOK, error) {
	var ok StmtPrepareOK
	if len(payload) < 12 || payload[0] != PktOK {
		return ok, errors.New(core.Tr("非法的 COM_STMT_PREPARE_OK", "Invalid COM_STMT_PREPARE_OK"))
	}
	ok.StmtID = binary.LittleEndian.Uint32(payload[1:5])
	ok.NumColumns = binary.LittleEndian.Uint16(payload[5:7])
	ok.NumParams = binary.LittleEndian.Uint16(payload[7:9])
	ok.Warnings = binary.LittleEndian.Uint16(payload[10:12])
	return ok, nil
}

// EncodeStmtExecute builds a COM_STMT_EXECUTE (0x17) command payload.
func EncodeStmtExecute(stmtID uint32, params []StmtParam) []byte {
	var buf bytes.Buffer
	buf.WriteByte(ComStmtExecute)
	_ = binary.Write(&buf, binary.LittleEndian, stmtID)
	buf.WriteByte(0x00) // CURSOR_TYPE_NO_CURSOR
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
	if len(params) == 0 {
		return buf.Bytes()
	}
	maskLen := (len(params) + 7) / 8
	nullMask := make([]byte, maskLen)
	for i, p := range params {
		if p.IsNull || p.Value == nil {
			nullMask[i/8] |= 1 << (uint(i) & 7)
		}
	}
	buf.Write(nullMask)
	buf.WriteByte(0x01) // new_params_bound_flag = 1
	for _, p := range params {
		tp := p.Type
		flag := byte(0x00)
		if p.IsNull || p.Value == nil {
			tp = FieldTypeNULL
		} else if tp == 0 {
			tp = inferBinaryParamType(p.Value)
		}
		if p.Unsigned {
			flag = 0x80
		}
		buf.WriteByte(tp)
		buf.WriteByte(flag)
	}
	for _, p := range params {
		if p.IsNull || p.Value == nil {
			continue
		}
		tp := p.Type
		if tp == 0 {
			tp = inferBinaryParamType(p.Value)
		}
		appendBinaryValue(&buf, tp, p.Value)
	}
	return buf.Bytes()
}

func inferBinaryParamType(v any) byte {
	switch v.(type) {
	case bool:
		return FieldTypeTiny
	case int8, uint8:
		return FieldTypeTiny
	case int16, uint16:
		return FieldTypeShort
	case int32, uint32:
		return FieldTypeLong
	case int, int64, uint64:
		return FieldTypeLongLong
	case float32:
		return FieldTypeFloat
	case float64:
		return FieldTypeDouble
	default:
		return FieldTypeVarString
	}
}

func appendBinaryValue(buf *bytes.Buffer, tp byte, v any) {
	switch tp {
	case FieldTypeTiny:
		buf.WriteByte(byte(asInt64(v)))
	case FieldTypeShort, FieldTypeYear:
		_ = binary.Write(buf, binary.LittleEndian, uint16(asInt64(v)))
	case FieldTypeLong, FieldTypeInt24:
		_ = binary.Write(buf, binary.LittleEndian, uint32(asInt64(v)))
	case FieldTypeLongLong:
		_ = binary.Write(buf, binary.LittleEndian, uint64(asInt64(v)))
	case FieldTypeFloat:
		_ = binary.Write(buf, binary.LittleEndian, math.Float32bits(float32(asFloat64(v))))
	case FieldTypeDouble:
		_ = binary.Write(buf, binary.LittleEndian, math.Float64bits(asFloat64(v)))
	case FieldTypeDateTime, FieldTypeTimestamp, FieldTypeDate:
		t, ok := v.(time.Time)
		if !ok {
			t = parseFlexibleTime(fmt.Sprint(v))
		}
		if t.IsZero() {
			buf.WriteByte(0)
			return
		}
		buf.WriteByte(7)
		_ = binary.Write(buf, binary.LittleEndian, uint16(t.Year()))
		buf.WriteByte(byte(t.Month()))
		buf.WriteByte(byte(t.Day()))
		buf.WriteByte(byte(t.Hour()))
		buf.WriteByte(byte(t.Minute()))
		buf.WriteByte(byte(t.Second()))
	default:
		buf.Write(AppendLenEncString(nil, formatMySQLValue(v)))
	}
}

// DecodeStmtExecute parses COM_STMT_EXECUTE (0x17) using cachedTypes if new_params_bound_flag == 0.
func DecodeStmtExecute(payload []byte, paramCount int, cachedTypes []StmtParam) (stmtID uint32, flags byte, params []StmtParam, err error) {
	if len(payload) < 10 || payload[0] != ComStmtExecute {
		return 0, 0, nil, errors.New(core.Tr("非法的 COM_STMT_EXECUTE 报文", "Invalid COM_STMT_EXECUTE packet"))
	}
	stmtID = binary.LittleEndian.Uint32(payload[1:5])
	flags = payload[5]
	// bytes 6..9: iteration_count (always 1)
	if paramCount <= 0 {
		return stmtID, flags, nil, nil
	}
	pos := 10
	maskLen := (paramCount + 7) / 8
	if pos+maskLen+1 > len(payload) {
		return 0, 0, nil, errors.New(core.Tr("COM_STMT_EXECUTE NULL 位图截断", "COM_STMT_EXECUTE truncated NULL bitmap"))
	}
	nullMask := payload[pos : pos+maskLen]
	pos += maskLen
	newBound := payload[pos]
	pos++
	params = make([]StmtParam, paramCount)
	if newBound == 1 {
		if pos+paramCount*2 > len(payload) {
			return 0, 0, nil, errors.New(core.Tr("COM_STMT_EXECUTE 参数类型表截断", "COM_STMT_EXECUTE truncated parameter types"))
		}
		for i := 0; i < paramCount; i++ {
			params[i].Type = payload[pos+i*2]
			params[i].Unsigned = payload[pos+i*2+1]&0x80 != 0
		}
		pos += paramCount * 2
	} else {
		for i := 0; i < paramCount; i++ {
			if i < len(cachedTypes) {
				params[i].Type = cachedTypes[i].Type
				params[i].Unsigned = cachedTypes[i].Unsigned
			} else {
				params[i].Type = FieldTypeVarString
			}
		}
	}
	for i := 0; i < paramCount; i++ {
		if nullMask[i/8]&(1<<(uint(i)&7)) != 0 || params[i].Type == FieldTypeNULL {
			params[i].IsNull = true
			continue
		}
		val, n, rerr := readBinaryValue(payload[pos:], params[i].Type, params[i].Unsigned)
		if rerr != nil {
			return 0, 0, nil, rerr
		}
		params[i].Value = val
		pos += n
	}
	return stmtID, flags, params, nil
}

func readBinaryValue(b []byte, tp byte, unsigned bool) (any, int, error) {
	switch tp {
	case FieldTypeTiny:
		if len(b) < 1 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		if unsigned {
			return int64(b[0]), 1, nil
		}
		return int64(int8(b[0])), 1, nil
	case FieldTypeShort, FieldTypeYear:
		if len(b) < 2 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		v := binary.LittleEndian.Uint16(b[:2])
		if unsigned {
			return int64(v), 2, nil
		}
		return int64(int16(v)), 2, nil
	case FieldTypeLong, FieldTypeInt24:
		if len(b) < 4 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		v := binary.LittleEndian.Uint32(b[:4])
		if unsigned {
			return int64(v), 4, nil
		}
		return int64(int32(v)), 4, nil
	case FieldTypeLongLong:
		if len(b) < 8 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		v := binary.LittleEndian.Uint64(b[:8])
		if unsigned && v > math.MaxInt64 {
			return strconv.FormatUint(v, 10), 8, nil
		}
		return int64(v), 8, nil
	case FieldTypeFloat:
		if len(b) < 4 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(b[:4]))), 4, nil
	case FieldTypeDouble:
		if len(b) < 8 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(b[:8])), 8, nil
	case FieldTypeDateTime, FieldTypeTimestamp, FieldTypeDate:
		if len(b) < 1 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		l := int(b[0])
		if len(b) < 1+l {
			return nil, 0, io.ErrUnexpectedEOF
		}
		switch l {
		case 0:
			return "0000-00-00 00:00:00", 1, nil
		case 4:
			y := binary.LittleEndian.Uint16(b[1:3])
			return fmt.Sprintf("%04d-%02d-%02d", y, b[3], b[4]), 5, nil
		case 7:
			y := binary.LittleEndian.Uint16(b[1:3])
			return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", y, b[3], b[4], b[5], b[6], b[7]), 8, nil
		case 11:
			y := binary.LittleEndian.Uint16(b[1:3])
			us := binary.LittleEndian.Uint32(b[8:12])
			return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d.%06d", y, b[3], b[4], b[5], b[6], b[7], us), 12, nil
		default:
			return "", 1 + l, fmt.Errorf(core.Tr("非法的二进制 DATETIME 长度: %d", "Invalid binary DATETIME length: %d"), l)
		}
	default:
		s, isNull, n, err := ReadLenEncString(b)
		if err != nil {
			return nil, 0, err
		}
		if isNull {
			return nil, n, nil
		}
		return s, n, nil
	}
}

// EncodeBinaryRow encodes a Binary Protocol Resultset Row (0x00 header, offset=2 NULL bitmap).
func EncodeBinaryRow(cols []ColumnDef, values []any) []byte {
	var buf bytes.Buffer
	buf.WriteByte(PktOK) // binary row packet header = 0x00
	maskLen := (len(cols) + 7 + 2) / 8
	nullMask := make([]byte, maskLen)
	for i := range cols {
		var v any
		if i < len(values) {
			v = values[i]
		}
		if v == nil {
			bit := i + 2
			nullMask[bit/8] |= 1 << (uint(bit) & 7)
		}
	}
	buf.Write(nullMask)
	for i, c := range cols {
		var v any
		if i < len(values) {
			v = values[i]
		}
		if v == nil {
			continue
		}
		appendBinaryValue(&buf, c.Type, v)
	}
	return buf.Bytes()
}

// DecodeBinaryRow decodes a Binary Protocol Resultset Row (offset=2 NULL bitmap) into display strings.
func DecodeBinaryRow(payload []byte, cols []ColumnDef) ([]string, error) {
	if len(payload) < 1 || payload[0] != PktOK {
		return nil, errors.New(core.Tr("非法的 Binary Resultset Row", "Invalid Binary Resultset Row"))
	}
	maskLen := (len(cols) + 7 + 2) / 8
	if len(payload) < 1+maskLen {
		return nil, errors.New(core.Tr("Binary Resultset Row NULL 位图截断", "Binary Resultset Row truncated NULL bitmap"))
	}
	nullMask := payload[1 : 1+maskLen]
	pos := 1 + maskLen
	out := make([]string, len(cols))
	for i, c := range cols {
		bit := i + 2
		if nullMask[bit/8]&(1<<(uint(bit)&7)) != 0 {
			out[i] = "NULL"
			continue
		}
		v, n, err := readBinaryValue(payload[pos:], c.Type, c.Flags&FlagUnsigned != 0)
		if err != nil {
			return nil, err
		}
		out[i] = formatMySQLValue(v)
		pos += n
	}
	return out, nil
}

// Naming & formatting utilities.

func commandName(cmd byte) string {
	switch cmd {
	case ComQuit:
		return "COM_QUIT"
	case ComInitDB:
		return "COM_INIT_DB"
	case ComQuery:
		return "COM_QUERY"
	case ComFieldList:
		return "COM_FIELD_LIST"
	case ComStatistics:
		return "COM_STATISTICS"
	case ComPing:
		return "COM_PING"
	case ComChangeUser:
		return "COM_CHANGE_USER"
	case ComStmtPrepare:
		return "COM_STMT_PREPARE"
	case ComStmtExecute:
		return "COM_STMT_EXECUTE"
	case ComStmtSendLD:
		return "COM_STMT_SEND_LONG_DATA"
	case ComStmtClose:
		return "COM_STMT_CLOSE"
	case ComStmtReset:
		return "COM_STMT_RESET"
	case ComSetOption:
		return "COM_SET_OPTION"
	case ComStmtFetch:
		return "COM_STMT_FETCH"
	default:
		return fmt.Sprintf("COM_0x%02X", cmd)
	}
}

func fieldTypeName(t byte) string {
	switch t {
	case FieldTypeDecimal, FieldTypeNewDecimal:
		return "DECIMAL"
	case FieldTypeTiny:
		return "TINYINT"
	case FieldTypeShort:
		return "SMALLINT"
	case FieldTypeLong:
		return "INT"
	case FieldTypeInt24:
		return "MEDIUMINT"
	case FieldTypeLongLong:
		return "BIGINT"
	case FieldTypeFloat:
		return "FLOAT"
	case FieldTypeDouble:
		return "DOUBLE"
	case FieldTypeNULL:
		return "NULL"
	case FieldTypeTimestamp:
		return "TIMESTAMP"
	case FieldTypeDate:
		return "DATE"
	case FieldTypeTime:
		return "TIME"
	case FieldTypeDateTime:
		return "DATETIME"
	case FieldTypeYear:
		return "YEAR"
	case FieldTypeVarChar, FieldTypeVarString:
		return "VARCHAR"
	case FieldTypeString:
		return "CHAR"
	case FieldTypeBit:
		return "BIT"
	case FieldTypeJSON:
		return "JSON"
	case FieldTypeBLOB, FieldTypeTinyBLOB, FieldTypeMediumBLOB, FieldTypeLongBLOB:
		return "TEXT/BLOB"
	default:
		return fmt.Sprintf("TYPE_0x%02X", t)
	}
}

func formatStatusFlags(st uint16) string {
	var parts []string
	if st&StatusInTrans != 0 {
		parts = append(parts, "IN_TRANS")
	}
	if st&StatusAutocommit != 0 {
		parts = append(parts, "AUTOCOMMIT")
	}
	if st&StatusMoreResultsExists != 0 {
		parts = append(parts, "MORE_RESULTS")
	}
	if st&StatusLastRowSent != 0 {
		parts = append(parts, "LAST_ROW_SENT")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	res := parts[0]
	for i := 1; i < len(parts); i++ {
		res += "|" + parts[i]
	}
	return res
}

func formatHexLimit(raw []byte) string {
	if len(raw) <= MaxHexLogBytes {
		return core.FormatHexBytes(raw)
	}
	return core.FormatHexBytes(raw[:MaxHexLogBytes]) + fmt.Sprintf(" ...(+%d B)", len(raw)-MaxHexLogBytes)
}

func formatMySQLValue(v any) string {
	if v == nil {
		return "NULL"
	}
	switch x := v.(type) {
	case bool:
		if x {
			return "1"
		}
		return "0"
	case time.Time:
		return x.Format("2006-01-02 15:04:05")
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(x), 'f', -1, 32)
	default:
		return fmt.Sprint(x)
	}
}

func asInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case uint64:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	default:
		n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64)
		return n
	}
}

func asFloat64(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	default:
		f, _ := strconv.ParseFloat(fmt.Sprint(v), 64)
		return f
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case float64:
		return x != 0
	default:
		s := fmt.Sprint(v)
		return s == "1" || s == "true" || s == "TRUE" || s == "True"
	}
}

func parseFlexibleTime(s string) time.Time {
	layouts := []string{
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC().Truncate(time.Second)
}
