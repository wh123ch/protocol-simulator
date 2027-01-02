package memcached

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

const (
	// ProtocolID uniquely identifies this plugin in the ProtoSim registry.
	ProtocolID = "memcached"
	// DefaultPort is the official Memcached TCP/UDP port.
	DefaultPort = 11211

	// Transport modes.
	TransportTCP  = "tcp"
	TransportUDP  = "udp"
	TransportBoth = "both"

	// Wire protocol modes.
	ProtoASCII  = "ascii"
	ProtoBinary = "binary"

	// Protocol limits.
	MaxKeyLen              = 250
	MaxCmdLineLen          = 8192
	DefaultMaxValueBytes   = 1 << 20 // 1 MiB
	DefaultMaxItems        = 10000
	DefaultUDPDatagramSize = 1400
	UDPHeaderSize          = 8
	BinHeaderSize          = 24
	DefaultVersionString   = "1.6.29-protosim"

	// Relative TTL boundary per doc/protocol.txt §Expiration times (30 days in seconds).
	MaxRelativeTTLSec = 60 * 60 * 24 * 30 // 2592000

	// Special expiration value for Binary incr/decr meaning "do not create if missing".
	BinIncrNoCreateExp uint32 = 0xFFFFFFFF
)

// Binary protocol magic bytes (protocol_binary.h §3.1).
const (
	MagicReq byte = 0x80
	MagicRes byte = 0x81
)

// Binary protocol data types (protocol_binary.h §3.4).
const (
	DataTypeRawBytes byte = 0x00
)

// Binary protocol command opcodes (protocol_binary.h §3.3).
const (
	OpGet        byte = 0x00
	OpSet        byte = 0x01
	OpAdd        byte = 0x02
	OpReplace    byte = 0x03
	OpDelete     byte = 0x04
	OpIncrement  byte = 0x05
	OpDecrement  byte = 0x06
	OpQuit       byte = 0x07
	OpFlush      byte = 0x08
	OpGetQ       byte = 0x09
	OpNoop       byte = 0x0A
	OpVersion    byte = 0x0B
	OpGetK       byte = 0x0C
	OpGetKQ      byte = 0x0D
	OpAppend     byte = 0x0E
	OpPrepend    byte = 0x0F
	OpStat       byte = 0x10
	OpSetQ       byte = 0x11
	OpAddQ       byte = 0x12
	OpReplaceQ   byte = 0x13
	OpDeleteQ    byte = 0x14
	OpIncrementQ byte = 0x15
	OpDecrementQ byte = 0x16
	OpQuitQ      byte = 0x17
	OpFlushQ     byte = 0x18
	OpAppendQ    byte = 0x19
	OpPrependQ   byte = 0x1A
	OpTouch      byte = 0x1C
	OpGAT        byte = 0x1D
	OpGATQ       byte = 0x1E
	OpSASLList   byte = 0x20
	OpSASLAuth   byte = 0x21
	OpSASLStep   byte = 0x22
	OpGATK       byte = 0x23
	OpGATKQ      byte = 0x24
)

// Binary protocol response status codes (protocol_binary.h §3.2 + BinaryProtocolRevamped).
const (
	StatusSuccess          uint16 = 0x0000
	StatusKeyEnoent        uint16 = 0x0001
	StatusKeyEexists       uint16 = 0x0002
	StatusE2Big            uint16 = 0x0003
	StatusEinval           uint16 = 0x0004
	StatusNotStored        uint16 = 0x0005
	StatusDeltaBadVal      uint16 = 0x0006
	StatusNotMyVBucket     uint16 = 0x0007
	StatusAuthError        uint16 = 0x0020
	StatusAuthContinue     uint16 = 0x0021
	StatusUnknownCommand   uint16 = 0x0081
	StatusEnomem           uint16 = 0x0082
	StatusNotSupported     uint16 = 0x0083
	StatusInternalError    uint16 = 0x0084
	StatusBusy             uint16 = 0x0085
	StatusTemporaryFailure uint16 = 0x0086
)

// ErrNotConnected indicates no active transport connection exists.
var ErrNotConnected = errors.New(core.Tr("Memcached 连接未建立", "Memcached connection not established"))

// UDPHeader represents the 8-byte Memcached UDP datagram header (protocol.txt §UDP protocol).
type UDPHeader struct {
	ReqID    uint16
	Seq      uint16
	Total    uint16
	Reserved uint16
}

// EncodeUDPHeader encodes an 8-byte UDP header in big-endian order.
func EncodeUDPHeader(h UDPHeader) []byte {
	buf := make([]byte, UDPHeaderSize)
	binary.BigEndian.PutUint16(buf[0:2], h.ReqID)
	binary.BigEndian.PutUint16(buf[2:4], h.Seq)
	binary.BigEndian.PutUint16(buf[4:6], h.Total)
	binary.BigEndian.PutUint16(buf[6:8], h.Reserved)
	return buf
}

// DecodeUDPHeader parses an 8-byte UDP header and returns the remaining payload.
func DecodeUDPHeader(dgram []byte) (UDPHeader, []byte, error) {
	if len(dgram) < UDPHeaderSize {
		return UDPHeader{}, nil, fmt.Errorf(core.Tr("UDP 数据报过短 (%dB < 8B)", "UDP datagram too short (%dB < 8B)"), len(dgram))
	}
	h := UDPHeader{
		ReqID:    binary.BigEndian.Uint16(dgram[0:2]),
		Seq:      binary.BigEndian.Uint16(dgram[2:4]),
		Total:    binary.BigEndian.Uint16(dgram[4:6]),
		Reserved: binary.BigEndian.Uint16(dgram[6:8]),
	}
	return h, dgram[UDPHeaderSize:], nil
}

// SplitUDPDatagrams splits payload into one or more UDP datagrams with the 8-byte header.
func SplitUDPDatagrams(reqID uint16, payload []byte, maxDatagramBytes int) [][]byte {
	if maxDatagramBytes < UDPHeaderSize+64 {
		maxDatagramBytes = DefaultUDPDatagramSize
	}
	chunkCap := maxDatagramBytes - UDPHeaderSize
	if len(payload) == 0 {
		hdr := EncodeUDPHeader(UDPHeader{ReqID: reqID, Seq: 0, Total: 1, Reserved: 0})
		return [][]byte{hdr}
	}
	total := (len(payload) + chunkCap - 1) / chunkCap
	if total > 65535 {
		total = 65535
	}
	out := make([][]byte, 0, total)
	for seq := 0; seq < total; seq++ {
		start := seq * chunkCap
		end := start + chunkCap
		if end > len(payload) {
			end = len(payload)
		}
		pkt := make([]byte, UDPHeaderSize+(end-start))
		binary.BigEndian.PutUint16(pkt[0:2], reqID)
		binary.BigEndian.PutUint16(pkt[2:4], uint16(seq))
		binary.BigEndian.PutUint16(pkt[4:6], uint16(total))
		binary.BigEndian.PutUint16(pkt[6:8], 0)
		copy(pkt[UDPHeaderSize:], payload[start:end])
		out = append(out, pkt)
	}
	return out
}

// BinPacket represents a decoded Memcached Binary protocol request or response.
type BinPacket struct {
	Magic    byte
	Opcode   byte
	DataType byte
	Status   uint16 // Reserved on request, Status on response
	Opaque   uint32
	CAS      uint64
	Extras   []byte
	Key      []byte
	Value    []byte
}

// Encode serializes BinPacket to wire bytes (24B header + extras + key + value).
func (p BinPacket) Encode() []byte {
	extLen := len(p.Extras)
	keyLen := len(p.Key)
	valLen := len(p.Value)
	bodyLen := extLen + keyLen + valLen
	buf := make([]byte, BinHeaderSize+bodyLen)
	buf[0] = p.Magic
	buf[1] = p.Opcode
	binary.BigEndian.PutUint16(buf[2:4], uint16(keyLen))
	buf[4] = byte(extLen)
	buf[5] = p.DataType
	binary.BigEndian.PutUint16(buf[6:8], p.Status)
	binary.BigEndian.PutUint32(buf[8:12], uint32(bodyLen))
	binary.BigEndian.PutUint32(buf[12:16], p.Opaque)
	binary.BigEndian.PutUint64(buf[16:24], p.CAS)
	off := BinHeaderSize
	copy(buf[off:], p.Extras)
	off += extLen
	copy(buf[off:], p.Key)
	off += keyLen
	copy(buf[off:], p.Value)
	return buf
}

// DecodeBinPacket parses a single complete binary packet from raw bytes.
func DecodeBinPacket(raw []byte) (BinPacket, error) {
	if len(raw) < BinHeaderSize {
		return BinPacket{}, fmt.Errorf(core.Tr("Binary 包过短 (%dB < 24B)", "Binary packet too short (%dB < 24B)"), len(raw))
	}
	magic := raw[0]
	if magic != MagicReq && magic != MagicRes {
		return BinPacket{}, fmt.Errorf(core.Tr("无效的 Binary Magic: 0x%02X", "Invalid Binary Magic: 0x%02X"), magic)
	}
	keyLen := int(binary.BigEndian.Uint16(raw[2:4]))
	extLen := int(raw[4])
	bodyLen := int(binary.BigEndian.Uint32(raw[8:12]))
	if extLen+keyLen > bodyLen {
		return BinPacket{}, fmt.Errorf(core.Tr("Binary 长度字段不一致: ext(%d)+key(%d) > body(%d)", "Binary length mismatch: ext(%d)+key(%d) > body(%d)"), extLen, keyLen, bodyLen)
	}
	if len(raw) < BinHeaderSize+bodyLen {
		return BinPacket{}, fmt.Errorf(core.Tr("Binary 载荷截断: 实际 %dB < 期望 %dB", "Binary body truncated: got %dB < want %dB"), len(raw)-BinHeaderSize, bodyLen)
	}
	body := raw[BinHeaderSize : BinHeaderSize+bodyLen]
	pkt := BinPacket{
		Magic:    magic,
		Opcode:   raw[1],
		DataType: raw[5],
		Status:   binary.BigEndian.Uint16(raw[6:8]),
		Opaque:   binary.BigEndian.Uint32(raw[12:16]),
		CAS:      binary.BigEndian.Uint64(raw[16:24]),
	}
	if extLen > 0 {
		pkt.Extras = append([]byte(nil), body[:extLen]...)
	}
	if keyLen > 0 {
		pkt.Key = append([]byte(nil), body[extLen:extLen+keyLen]...)
	}
	valStart := extLen + keyLen
	if valStart < bodyLen {
		pkt.Value = append([]byte(nil), body[valStart:bodyLen]...)
	}
	return pkt, nil
}

// ReadBinPacket reads one complete Binary packet strictly using io.ReadFull.
func ReadBinPacket(r io.Reader, maxBodyLen int) (BinPacket, []byte, error) {
	if maxBodyLen <= 0 {
		maxBodyLen = DefaultMaxValueBytes + MaxKeyLen + 256
	}
	var hdr [BinHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return BinPacket{}, nil, err
	}
	magic := hdr[0]
	keyLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	extLen := int(hdr[4])
	bodyLen := uint32(binary.BigEndian.Uint32(hdr[8:12]))
	if magic != MagicReq && magic != MagicRes {
		return BinPacket{}, hdr[:], fmt.Errorf(core.Tr("无效的 Binary Magic: 0x%02X", "Invalid Binary Magic: 0x%02X"), magic)
	}
	if uint64(bodyLen) > uint64(maxBodyLen) {
		return BinPacket{}, hdr[:], fmt.Errorf(core.Tr("Binary 载荷长度超出限制 (%dB > %dB)", "Binary body length exceeds limit (%dB > %dB)"), bodyLen, maxBodyLen)
	}
	if extLen+keyLen > int(bodyLen) {
		return BinPacket{}, hdr[:], fmt.Errorf(core.Tr("Binary 长度字段不一致: ext(%d)+key(%d) > body(%d)", "Binary length mismatch: ext(%d)+key(%d) > body(%d)"), extLen, keyLen, bodyLen)
	}
	raw := make([]byte, BinHeaderSize+int(bodyLen))
	copy(raw[:BinHeaderSize], hdr[:])
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, raw[BinHeaderSize:]); err != nil {
			return BinPacket{}, raw[:BinHeaderSize], err
		}
	}
	pkt, err := DecodeBinPacket(raw)
	return pkt, raw, err
}

// OpcodeName returns the canonical name for a binary opcode.
func OpcodeName(op byte) string {
	switch op {
	case OpGet:
		return "Get"
	case OpSet:
		return "Set"
	case OpAdd:
		return "Add"
	case OpReplace:
		return "Replace"
	case OpDelete:
		return "Delete"
	case OpIncrement:
		return "Increment"
	case OpDecrement:
		return "Decrement"
	case OpQuit:
		return "Quit"
	case OpFlush:
		return "Flush"
	case OpGetQ:
		return "GetQ"
	case OpNoop:
		return "Noop"
	case OpVersion:
		return "Version"
	case OpGetK:
		return "GetK"
	case OpGetKQ:
		return "GetKQ"
	case OpAppend:
		return "Append"
	case OpPrepend:
		return "Prepend"
	case OpStat:
		return "Stat"
	case OpSetQ:
		return "SetQ"
	case OpAddQ:
		return "AddQ"
	case OpReplaceQ:
		return "ReplaceQ"
	case OpDeleteQ:
		return "DeleteQ"
	case OpIncrementQ:
		return "IncrementQ"
	case OpDecrementQ:
		return "DecrementQ"
	case OpQuitQ:
		return "QuitQ"
	case OpFlushQ:
		return "FlushQ"
	case OpAppendQ:
		return "AppendQ"
	case OpPrependQ:
		return "PrependQ"
	case OpTouch:
		return "Touch"
	case OpGAT:
		return "GAT"
	case OpGATQ:
		return "GATQ"
	case OpSASLList:
		return "SASLListMechs"
	case OpSASLAuth:
		return "SASLAuth"
	case OpSASLStep:
		return "SASLStep"
	case OpGATK:
		return "GATK"
	case OpGATKQ:
		return "GATKQ"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", op)
	}
}

// IsQuietOpcode reports whether op suppresses normal/hit-miss response per spec.
func IsQuietOpcode(op byte) bool {
	switch op {
	case OpGetQ, OpGetKQ, OpSetQ, OpAddQ, OpReplaceQ, OpDeleteQ,
		OpIncrementQ, OpDecrementQ, OpQuitQ, OpFlushQ,
		OpAppendQ, OpPrependQ, OpGATQ, OpGATKQ:
		return true
	default:
		return false
	}
}

// OpcodeToGovOp maps a binary opcode to the normalized ASCII-style command name used in DisabledOps / FaultRules.
func OpcodeToGovOp(op byte) string {
	switch op {
	case OpGet, OpGetQ, OpGetK, OpGetKQ:
		return "get"
	case OpSet, OpSetQ:
		return "set"
	case OpAdd, OpAddQ:
		return "add"
	case OpReplace, OpReplaceQ:
		return "replace"
	case OpDelete, OpDeleteQ:
		return "delete"
	case OpIncrement, OpIncrementQ:
		return "incr"
	case OpDecrement, OpDecrementQ:
		return "decr"
	case OpQuit, OpQuitQ:
		return "quit"
	case OpFlush, OpFlushQ:
		return "flush_all"
	case OpNoop:
		return "noop"
	case OpVersion:
		return "version"
	case OpAppend, OpAppendQ:
		return "append"
	case OpPrepend, OpPrependQ:
		return "prepend"
	case OpStat:
		return "stats"
	case OpTouch:
		return "touch"
	case OpGAT, OpGATQ, OpGATK, OpGATKQ:
		return "gat"
	default:
		return fmt.Sprintf("0x%02x", op)
	}
}

// StatusName returns the standard name and localized description for a Binary status code.
func StatusName(code uint16) string {
	switch code {
	case StatusSuccess:
		return core.Tr("SUCCESS (无错误)", "SUCCESS (No error)")
	case StatusKeyEnoent:
		return core.Tr("KEY_ENOENT (键不存在)", "KEY_ENOENT (Key not found)")
	case StatusKeyEexists:
		return core.Tr("KEY_EEXISTS (键已存在/CAS不匹配)", "KEY_EEXISTS (Key exists / CAS mismatch)")
	case StatusE2Big:
		return core.Tr("E2BIG (值过大)", "E2BIG (Value too large)")
	case StatusEinval:
		return core.Tr("EINVAL (参数无效)", "EINVAL (Invalid arguments)")
	case StatusNotStored:
		return core.Tr("NOT_STORED (条件未满足未存储)", "NOT_STORED (Item not stored)")
	case StatusDeltaBadVal:
		return core.Tr("DELTA_BADVAL (非数值无法增减)", "DELTA_BADVAL (Incr/Decr on non-numeric value)")
	case StatusNotMyVBucket:
		return core.Tr("NOT_MY_VBUCKET (vBucket 不归属本节点)", "NOT_MY_VBUCKET (vBucket belongs to another server)")
	case StatusAuthError:
		return core.Tr("AUTH_ERROR (认证错误)", "AUTH_ERROR (Authentication error)")
	case StatusAuthContinue:
		return core.Tr("AUTH_CONTINUE (需继续认证)", "AUTH_CONTINUE (Authentication continue)")
	case StatusUnknownCommand:
		return core.Tr("UNKNOWN_COMMAND (未知命令)", "UNKNOWN_COMMAND (Unknown command)")
	case StatusEnomem:
		return core.Tr("ENOMEM (内存不足)", "ENOMEM (Out of memory)")
	case StatusNotSupported:
		return core.Tr("NOT_SUPPORTED (不支持)", "NOT_SUPPORTED (Not supported)")
	case StatusInternalError:
		return core.Tr("INTERNAL_ERROR (内部错误)", "INTERNAL_ERROR (Internal error)")
	case StatusBusy:
		return core.Tr("BUSY (服务忙)", "BUSY (Server busy)")
	case StatusTemporaryFailure:
		return core.Tr("TEMPORARY_FAILURE (临时故障)", "TEMPORARY_FAILURE (Temporary failure)")
	default:
		return fmt.Sprintf(core.Tr("未知状态码 (0x%04X)", "Unknown status (0x%04X)"), code)
	}
}

// ParseStatusCode parses either hex ("0x0001") or decimal status code strings for fault injection.
func ParseStatusCode(s string) (uint16, bool) {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0, false
	}
	if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
		v, err := strconv.ParseUint(t[2:], 16, 16)
		if err != nil {
			return 0, false
		}
		return uint16(v), true
	}
	v, err := strconv.ParseUint(t, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// ValidateASCIIKey checks key length and forbids control chars / whitespace per protocol.txt.
func ValidateASCIIKey(key string) error {
	if len(key) == 0 {
		return errors.New(core.Tr("键不能为空", "Key cannot be empty"))
	}
	if len(key) > MaxKeyLen {
		return fmt.Errorf(core.Tr("键长度超出上限 (%d > %d)", "Key length exceeds max (%d > %d)"), len(key), MaxKeyLen)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c <= 0x20 || c == 0x7F {
			return fmt.Errorf(core.Tr("键包含非法控制或空白字符 (0x%02X)", "Key contains invalid control or whitespace byte (0x%02X)"), c)
		}
	}
	return nil
}

// ValidateBinKey checks binary protocol key length bounds.
func ValidateBinKey(key []byte) error {
	if len(key) == 0 {
		return errors.New(core.Tr("键不能为空", "Key cannot be empty"))
	}
	if len(key) > MaxKeyLen {
		return fmt.Errorf(core.Tr("键长度超出上限 (%d > %d)", "Key length exceeds max (%d > %d)"), len(key), MaxKeyLen)
	}
	return nil
}

// ComputeExpiry converts a Memcached signed exptime into a UnixNano deadline.
// Returns (0, false) for never-expire, (past, true) for immediate expire.
// Per doc/protocol.txt §Expiration times:
//   - 0 => never expires
//   - <0 => immediately expired
//   - 1..2592000 (30d) => relative seconds from now
//   - >2592000 => absolute Unix timestamp in seconds
func ComputeExpiry(exptime int64, now time.Time) (expiresAtNano int64, expired bool) {
	if exptime == 0 {
		return 0, false
	}
	if exptime < 0 {
		return now.Add(-time.Second).UnixNano(), true
	}
	if exptime <= MaxRelativeTTLSec {
		return now.Add(time.Duration(exptime) * time.Second).UnixNano(), false
	}
	target := time.Unix(exptime, 0)
	if !target.After(now) {
		return target.UnixNano(), true
	}
	return target.UnixNano(), false
}

// ComputeExpiryUint32 converts an unsigned 32-bit binary protocol expiration into UnixNano.
func ComputeExpiryUint32(exp uint32, now time.Time) (expiresAtNano int64, expired bool) {
	return ComputeExpiry(int64(exp), now)
}

// ReadBoundedLine reads a line terminated by '\n' up to maxLen bytes (strips trailing \r\n or \n).
func ReadBoundedLine(br *bufio.Reader, maxLen int) (line string, raw []byte, err error) {
	if maxLen <= 0 {
		maxLen = MaxCmdLineLen
	}
	var buf []byte
	for {
		frag, rerr := br.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxLen {
			// Drain until newline if possible to avoid desyncing? Better return error directly.
			if rerr == bufio.ErrBufferFull {
				for rerr == bufio.ErrBufferFull {
					_, rerr = br.ReadSlice('\n')
				}
			}
			return "", buf[:maxLen], errors.New(core.Tr("命令行过长", "Command line too long"))
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		if rerr != nil {
			return "", buf, rerr
		}
		trimmed := strings.TrimSuffix(string(buf), "\n")
		trimmed = strings.TrimSuffix(trimmed, "\r")
		return trimmed, buf, nil
	}
}

// IsASCIIStorageCmd reports whether cmd is one of the 6 ASCII commands carrying a `<bytes>\r\n` data block.
func IsASCIIStorageCmd(cmd string) bool {
	switch cmd {
	case "set", "add", "replace", "append", "prepend", "cas":
		return true
	default:
		return false
	}
}

// ParseUint64Strict parses a decimal uint64 with no sign, whitespace, or non-digits.
func ParseUint64Strict(s string) (uint64, error) {
	if len(s) == 0 {
		return 0, errors.New("empty numeric value")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit byte 0x%02X", s[i])
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

// FormatRawHex formats up to maxBytes of raw bytes as uppercase space-separated hex.
func FormatRawHex(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = 256
	}
	truncated := len(b) > maxBytes
	if truncated {
		b = b[:maxBytes]
	}
	s := core.FormatHexBytes(b)
	if truncated {
		s += " ..."
	}
	return s
}

// FormatValuePreview formats arbitrary value bytes safely for JSON/UI display (zero raw []byte).
func FormatValuePreview(b []byte) (text string, isBinary bool) {
	if len(b) == 0 {
		return "", false
	}
	for _, c := range b {
		if c == 0 || (c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7F {
			isBinary = true
			break
		}
	}
	if isBinary {
		return FormatRawHex(b, 128), true
	}
	return string(b), false
}

// --- JSON-safe DTOs (zero raw []byte slices) ---

// EntryView is a JSON-safe snapshot of a cached item for UI browsing/editing.
type EntryView struct {
	Key          string `json:"key"`
	Value        string `json:"value"`
	ValueHex     string `json:"valueHex,omitempty"`
	IsBinary     bool   `json:"isBinary"`
	Size         int    `json:"size"`
	Flags        uint32 `json:"flags"`
	CAS          uint64 `json:"cas"`
	TTLRemaining int64  `json:"ttlRemaining"` // -1 = never expires, >= 0 seconds remaining
	ExpiresAt    string `json:"expiresAt"`
	UpdatedAt    string `json:"updatedAt"`
}

// StatPair represents a single STAT name/value line.
type StatPair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ItemResult represents a single retrieved value (JSON-safe, zero raw []byte).
type ItemResult struct {
	Key      string `json:"key"`
	Flags    uint32 `json:"flags"`
	Bytes    int    `json:"bytes"`
	CAS      uint64 `json:"cas,omitempty"`
	Value    string `json:"value"`
	ValueHex string `json:"valueHex,omitempty"`
	IsBinary bool   `json:"isBinary"`
	Found    bool   `json:"found"`
}

// OpResult is a JSON-safe structured result for client commands.
type OpResult struct {
	OK          bool         `json:"ok"`
	Protocol    string       `json:"protocol"`
	Transport   string       `json:"transport"`
	Command     string       `json:"command"`
	Status      string       `json:"status"`
	StatusCode  uint16       `json:"statusCode,omitempty"`
	CAS         uint64       `json:"cas,omitempty"`
	Value       string       `json:"value,omitempty"`
	NumValue    *uint64      `json:"numValue,omitempty"`
	Items       []ItemResult `json:"items,omitempty"`
	Stats       []StatPair   `json:"stats,omitempty"`
	RawResponse string       `json:"rawResponse,omitempty"`
	RawHex      string       `json:"rawHex,omitempty"`
	DurationMs  int64        `json:"durationMs"`
	Quiet       bool         `json:"quiet,omitempty"`
	Message     string       `json:"message,omitempty"`
}

// IsASCIIResponseComplete checks whether buf holds a complete self-delimiting ASCII response.
func IsASCIIResponseComplete(buf []byte) bool {
	return len(buf) > 0
}

// ReadASCIIResponse reads one complete self-delimiting ASCII response from br.
// Handles single-line responses (STORED, NOT_STORED, EXISTS, NOT_FOUND, DELETED,
// TOUCHED, OK, VERSION ..., ERROR, CLIENT_ERROR ..., SERVER_ERROR ..., numeric)
// and multi-line responses (VALUE ... END, STAT ... END).
func ReadASCIIResponse(br *bufio.Reader) (raw []byte, lines []string, items []ItemResult, stats []StatPair, err error) {
	var all []byte
	for {
		line, lraw, rerr := ReadBoundedLine(br, MaxCmdLineLen)
		all = append(all, lraw...)
		if rerr != nil {
			return all, lines, items, stats, rerr
		}
		lines = append(lines, line)
		if strings.HasPrefix(line, "VALUE ") {
			parts := strings.Fields(line)
			if len(parts) < 4 {
				return all, lines, items, stats, fmt.Errorf(core.Tr("非法的 VALUE 行: %q", "Invalid VALUE line: %q"), line)
			}
			n, perr := strconv.Atoi(parts[3])
			if perr != nil || n < 0 {
				return all, lines, items, stats, fmt.Errorf(core.Tr("非法的 VALUE 字节数: %q", "Invalid VALUE byte length: %q"), parts[3])
			}
			flags64, _ := strconv.ParseUint(parts[2], 10, 32)
			var cas uint64
			if len(parts) >= 5 {
				cas, _ = strconv.ParseUint(parts[4], 10, 64)
			}
			data := make([]byte, n+2)
			if _, derr := io.ReadFull(br, data); derr != nil {
				all = append(all, data...)
				return all, lines, items, stats, derr
			}
			all = append(all, data...)
			payload := data[:n]
			valStr, isBin := FormatValuePreview(payload)
			items = append(items, ItemResult{
				Key:      parts[1],
				Flags:    uint32(flags64),
				Bytes:    n,
				CAS:      cas,
				Value:    valStr,
				ValueHex: FormatRawHex(payload, 128),
				IsBinary: isBin,
				Found:    true,
			})
			continue
		}
		if strings.HasPrefix(line, "STAT ") {
			rest := strings.TrimPrefix(line, "STAT ")
			sp := strings.SplitN(rest, " ", 2)
			val := ""
			if len(sp) == 2 {
				val = sp[1]
			}
			stats = append(stats, StatPair{Name: sp[0], Value: val})
			continue
		}
		if line == "END" {
			return all, lines, items, stats, nil
		}
		// Any other line terminates a single-line ASCII reply.
		if len(items) == 0 && len(stats) == 0 {
			return all, lines, items, stats, nil
		}
		// Unexpected terminator inside VALUE/STAT block.
		return all, lines, items, stats, nil
	}
}

// ReadBinaryResponse reads one complete Binary response from br.
// For OpStat (0x10) with status 0x0000, concatenates all STAT packets until the empty terminator packet.
func ReadBinaryResponse(br *bufio.Reader, maxBodyLen int) (raw []byte, pkts []BinPacket, err error) {
	for {
		pkt, praw, rerr := ReadBinPacket(br, maxBodyLen)
		raw = append(raw, praw...)
		if rerr != nil {
			return raw, pkts, rerr
		}
		pkts = append(pkts, pkt)
		if pkt.Opcode == OpStat && pkt.Status == StatusSuccess {
			if len(pkt.Key) == 0 && len(pkt.Extras) == 0 && len(pkt.Value) == 0 {
				return raw, pkts, nil
			}
			continue
		}
		return raw, pkts, nil
	}
}

// SplitConcatenatedBinPackets decodes one or more back-to-back binary packets from raw.
func SplitConcatenatedBinPackets(raw []byte) ([]BinPacket, error) {
	var pkts []BinPacket
	off := 0
	for off < len(raw) {
		if len(raw)-off < BinHeaderSize {
			return pkts, fmt.Errorf(core.Tr("Binary 残留字节过短 (%dB < 24B)", "Binary trailing bytes too short (%dB < 24B)"), len(raw)-off)
		}
		bodyLen := int(binary.BigEndian.Uint32(raw[off+8 : off+12]))
		total := BinHeaderSize + bodyLen
		if off+total > len(raw) {
			return pkts, fmt.Errorf(core.Tr("Binary 数据包截断 (%dB < %dB)", "Binary packet truncated (%dB < %dB)"), len(raw)-off, total)
		}
		p, err := DecodeBinPacket(raw[off : off+total])
		if err != nil {
			return pkts, err
		}
		pkts = append(pkts, p)
		off += total
	}
	return pkts, nil
}
