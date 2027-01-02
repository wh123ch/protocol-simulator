package zeromq

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"protosim/core"
)

const (
	// ProtocolID is the ProtoSim registry ID for ZeroMQ (ZMTP 3.0).
	ProtocolID = "zeromq"
	// DefaultPort is the conventional ZeroMQ TCP port.
	DefaultPort = 5555

	// GreetingSize is the fixed ZMTP 3.x greeting length in bytes.
	GreetingSize = 64
	// SigHeader is the first byte of the 10-byte ZMTP signature.
	SigHeader byte = 0xFF
	// SigFooter is the last (10th) byte of the 10-byte ZMTP signature.
	SigFooter byte = 0x7F

	// MajorVersion and MinorVersion identify ZMTP 3.0.
	MajorVersion uint8 = 3
	MinorVersion uint8 = 0

	// Security mechanism names (null-padded to 20 bytes in greeting).
	MechNull  = "NULL"
	MechPlain = "PLAIN"
	MechCurve = "CURVE"

	// ZMTP 3.0 frame flag bits (bit 0 = LSB).
	FlagMore         byte = 0x01
	FlagLong         byte = 0x02
	FlagCommand      byte = 0x04
	FlagReservedMask byte = 0xF8

	// ZMTP 3.0 / 3.1 command names.
	CmdReady     = "READY"
	CmdError     = "ERROR"
	CmdPing      = "PING"
	CmdPong      = "PONG"
	CmdSubscribe = "SUBSCRIBE"
	CmdCancel    = "CANCEL"

	// Default limits.
	DefaultMaxFrameBytes      = 4 * 1024 * 1024
	DefaultMaxMultipartFrames = 64
	MaxPingContextLen         = 16
	MaxCommandNameLen         = 255
	MaxErrorReasonLen         = 255
)

// All RFC 23 ZeroMQ socket types.
const (
	SockREQ    = "REQ"
	SockREP    = "REP"
	SockDEALER = "DEALER"
	SockROUTER = "ROUTER"
	SockPUB    = "PUB"
	SockXPUB   = "XPUB"
	SockSUB    = "SUB"
	SockXSUB   = "XSUB"
	SockPUSH   = "PUSH"
	SockPULL   = "PULL"
	SockPAIR   = "PAIR"
)

// ProtocolError is a structured wire/handshake error carrying captured bytes.
type ProtocolError struct {
	Code    string
	Message string
	Raw     []byte
}

func (e *ProtocolError) Error() string {
	return e.Message
}

// Greeting represents a decoded 64-byte ZMTP 3.x greeting.
type Greeting struct {
	Padding   [8]byte
	Major     uint8
	Minor     uint8
	Mechanism string
	AsServer  byte
	Filler    [31]byte
	Raw       [GreetingSize]byte
}

// NewGreeting constructs a valid 64-byte ZMTP 3.0 greeting.
// Per RFC 23, asServer MUST be 0 for the NULL security mechanism.
func NewGreeting(mechanism string, asServer bool) Greeting {
	var g Greeting
	g.Major = MajorVersion
	g.Minor = MinorVersion
	g.Mechanism = strings.ToUpper(strings.TrimSpace(mechanism))
	if g.Mechanism == "" {
		g.Mechanism = MechNull
	}
	if asServer && g.Mechanism != MechNull {
		g.AsServer = 1
	}
	g.Raw = g.Encode()
	return g
}

// Encode serializes Greeting into its exact 64-byte wire form.
func (g Greeting) Encode() [GreetingSize]byte {
	var buf [GreetingSize]byte
	buf[0] = SigHeader
	copy(buf[1:9], g.Padding[:])
	buf[9] = SigFooter
	buf[10] = g.Major
	buf[11] = g.Minor
	mech := g.Mechanism
	if len(mech) > 20 {
		mech = mech[:20]
	}
	copy(buf[12:32], []byte(mech))
	buf[32] = g.AsServer
	copy(buf[33:64], g.Filler[:])
	return buf
}

// DecodeGreeting parses a 64-byte buffer into a Greeting struct without rejecting
// unsupported version or security mechanism (so callers can log full Fields before rejecting).
func DecodeGreeting(data []byte) (Greeting, error) {
	var g Greeting
	if len(data) != GreetingSize {
		return g, &ProtocolError{
			Code:    "BAD_GREETING_LEN",
			Message: fmt.Sprintf(core.Tr("ZMTP Greeting 长度错误: 期望 64B，收到 %dB", "Invalid ZMTP greeting length: want 64B, got %dB"), len(data)),
			Raw:     append([]byte(nil), data...),
		}
	}
	copy(g.Raw[:], data)
	copy(g.Padding[:], data[1:9])
	g.Major = data[10]
	g.Minor = data[11]
	mechRaw := data[12:32]
	if idx := bytes.IndexByte(mechRaw, 0); idx >= 0 {
		g.Mechanism = string(mechRaw[:idx])
	} else {
		g.Mechanism = string(mechRaw)
	}
	g.AsServer = data[32]
	copy(g.Filler[:], data[33:64])
	return g, nil
}

// ReadGreeting reads exactly 64 bytes from r via io.ReadFull and decodes them.
func ReadGreeting(r io.Reader) (Greeting, []byte, error) {
	var buf [GreetingSize]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return Greeting{}, nil, err
	}
	g, err := DecodeGreeting(buf[:])
	return g, buf[:], err
}

// ValidateGreeting checks signature, ZMTP version (>= 3.0), as-server byte, and NULL mechanism.
func ValidateGreeting(g Greeting) error {
	if g.Raw[0] != SigHeader || g.Raw[9] != SigFooter {
		return &ProtocolError{
			Code:    "BAD_SIGNATURE",
			Message: fmt.Sprintf(core.Tr("ZMTP Greeting 签名非法: 头=0x%02X 尾=0x%02X (期望 0xFF...0x7F)", "Invalid ZMTP greeting signature: head=0x%02X tail=0x%02X (expected 0xFF...0x7F)"), g.Raw[0], g.Raw[9]),
			Raw:     append([]byte(nil), g.Raw[:]...),
		}
	}
	if g.Major < MajorVersion {
		return &ProtocolError{
			Code:    "UNSUPPORTED_VERSION",
			Message: fmt.Sprintf(core.Tr("不支持的 ZMTP 版本 %d.%d（仅支持 ZMTP 3.0 及以上，不支持 1.0/2.0 降级）", "Unsupported ZMTP version %d.%d (requires >= 3.0; 1.0/2.0 downgrade unsupported)"), g.Major, g.Minor),
			Raw:     append([]byte(nil), g.Raw[:]...),
		}
	}
	if g.AsServer != 0 && g.AsServer != 1 {
		return &ProtocolError{
			Code:    "BAD_AS_SERVER",
			Message: fmt.Sprintf(core.Tr("ZMTP as-server 字段非法: 0x%02X (仅允许 0x00 或 0x01)", "Invalid ZMTP as-server byte: 0x%02X (expected 0x00 or 0x01)"), g.AsServer),
			Raw:     append([]byte(nil), g.Raw[:]...),
		}
	}
	mech := strings.ToUpper(strings.TrimSpace(g.Mechanism))
	switch mech {
	case MechNull:
		return nil
	case MechPlain:
		return &ProtocolError{
			Code:    "UNSUPPORTED_MECH_PLAIN",
			Message: core.Tr("不支持 PLAIN 安全机制：当前插件仅支持 ZMTP 3.0 NULL 明文安全机制（RFC 24 PLAIN 不在实现范围内）", "Unsupported security mechanism PLAIN: only ZMTP 3.0 NULL plaintext is supported (RFC 24 PLAIN out of scope)"),
			Raw:     append([]byte(nil), g.Raw[:]...),
		}
	case MechCurve:
		return &ProtocolError{
			Code:    "UNSUPPORTED_MECH_CURVE",
			Message: core.Tr("不支持 CURVE 安全机制：当前插件仅支持 ZMTP 3.0 NULL 明文安全机制（RFC 25/26 CurveZMQ 不在实现范围内）", "Unsupported security mechanism CURVE: only ZMTP 3.0 NULL plaintext is supported (RFC 25/26 CurveZMQ out of scope)"),
			Raw:     append([]byte(nil), g.Raw[:]...),
		}
	default:
		return &ProtocolError{
			Code:    "UNSUPPORTED_MECH",
			Message: fmt.Sprintf(core.Tr("不支持的安全机制 %q：仅支持 ZMTP 3.0 NULL", "Unsupported security mechanism %q: only ZMTP 3.0 NULL is supported"), g.Mechanism),
			Raw:     append([]byte(nil), g.Raw[:]...),
		}
	}
}

// Frame represents a single ZMTP 3.x wire frame.
type Frame struct {
	Flags  byte
	IsLong bool
	Body   []byte
	Raw    []byte
}

// HasMore reports whether the MORE flag (bit 0) is set.
func (f Frame) HasMore() bool { return f.Flags&FlagMore != 0 }

// IsCommand reports whether the COMMAND flag (bit 2) is set.
func (f Frame) IsCommand() bool { return f.Flags&FlagCommand != 0 }

// EncodeFrame encodes a single ZMTP frame using short (1B) length when len(body)<=255,
// or long (8B big-endian) length otherwise (or when forceLong is true).
func EncodeFrame(flags byte, body []byte, forceLong bool) []byte {
	flags &^= FlagLong
	n := len(body)
	useLong := forceLong || n > 255
	var hdrLen int
	if useLong {
		flags |= FlagLong
		hdrLen = 9
	} else {
		hdrLen = 2
	}
	out := make([]byte, hdrLen+n)
	out[0] = flags
	if useLong {
		binary.BigEndian.PutUint64(out[1:9], uint64(n))
	} else {
		out[1] = byte(n)
	}
	copy(out[hdrLen:], body)
	return out
}

// ReadFrame strictly reads a single ZMTP frame via io.ReadFull.
func ReadFrame(r io.Reader, maxBody int) (Frame, error) {
	if maxBody <= 0 {
		maxBody = DefaultMaxFrameBytes
	}
	var hdr2 [2]byte
	if _, err := io.ReadFull(r, hdr2[:]); err != nil {
		return Frame{}, err
	}
	flags := hdr2[0]
	if flags&FlagReservedMask != 0 {
		return Frame{}, &ProtocolError{
			Code:    "BAD_FLAGS",
			Message: fmt.Sprintf(core.Tr("ZMTP 帧保留标志位非零: flags=0x%02X", "ZMTP frame has non-zero reserved flag bits: flags=0x%02X"), flags),
			Raw:     []byte{hdr2[0], hdr2[1]},
		}
	}
	isLong := flags&FlagLong != 0
	var rawHdr []byte
	var size uint64
	if isLong {
		var lenBuf [8]byte
		lenBuf[0] = hdr2[1]
		if _, err := io.ReadFull(r, lenBuf[1:]); err != nil {
			return Frame{}, err
		}
		size = binary.BigEndian.Uint64(lenBuf[:])
		rawHdr = make([]byte, 9)
		rawHdr[0] = flags
		copy(rawHdr[1:9], lenBuf[:])
	} else {
		size = uint64(hdr2[1])
		rawHdr = []byte{hdr2[0], hdr2[1]}
	}

	if size > uint64(maxBody) {
		return Frame{}, &ProtocolError{
			Code:    "FRAME_TOO_LARGE",
			Message: fmt.Sprintf(core.Tr("ZMTP 帧体长度 %dB 超过上限 %dB", "ZMTP frame body size %dB exceeds limit %dB"), size, maxBody),
			Raw:     rawHdr,
		}
	}
	if flags&FlagCommand != 0 && flags&FlagMore != 0 {
		return Frame{}, &ProtocolError{
			Code:    "CMD_WITH_MORE",
			Message: fmt.Sprintf(core.Tr("ZMTP 命令帧不得置位 MORE 标志 (flags=0x%02X)", "ZMTP command frame MUST NOT set MORE flag (flags=0x%02X)"), flags),
			Raw:     rawHdr,
		}
	}

	body := make([]byte, int(size))
	if size > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return Frame{}, err
		}
	}
	raw := make([]byte, len(rawHdr)+len(body))
	copy(raw, rawHdr)
	copy(raw[len(rawHdr):], body)
	return Frame{
		Flags:  flags,
		IsLong: isLong,
		Body:   body,
		Raw:    raw,
	}, nil
}

// Message represents a complete atomic ZMTP message (1..N frames) or a single command frame.
type Message struct {
	IsCommand bool
	Parts     []Frame
}

// Frames returns just the body slices of each frame part.
func (m Message) Frames() [][]byte {
	out := make([][]byte, len(m.Parts))
	for i, p := range m.Parts {
		out[i] = p.Body
	}
	return out
}

// RawBytes concatenates all raw wire bytes of the message parts.
func (m Message) RawBytes() []byte {
	total := 0
	for _, p := range m.Parts {
		total += len(p.Raw)
	}
	out := make([]byte, 0, total)
	for _, p := range m.Parts {
		out = append(out, p.Raw...)
	}
	return out
}

// ReadMessage reads one complete command frame or multi-part message (until MORE==0).
func ReadMessage(r io.Reader, maxBody, maxFrames int) (Message, error) {
	if maxFrames <= 0 {
		maxFrames = DefaultMaxMultipartFrames
	}
	var msg Message
	for {
		fr, err := ReadFrame(r, maxBody)
		if err != nil {
			return Message{}, err
		}
		if len(msg.Parts) == 0 && fr.IsCommand() {
			return Message{IsCommand: true, Parts: []Frame{fr}}, nil
		}
		if len(msg.Parts) > 0 && fr.IsCommand() {
			return Message{}, &ProtocolError{
				Code:    "CMD_MID_MULTIPART",
				Message: core.Tr("多帧消息中途收到非法命令帧", "Unexpected command frame inside multipart message"),
				Raw:     fr.Raw,
			}
		}
		msg.Parts = append(msg.Parts, fr)
		if !fr.HasMore() {
			return msg, nil
		}
		if len(msg.Parts) >= maxFrames {
			return Message{}, &ProtocolError{
				Code:    "TOO_MANY_PARTS",
				Message: fmt.Sprintf(core.Tr("多帧消息分片数超过上限 %d", "Multipart message exceeds max frame count %d"), maxFrames),
				Raw:     fr.Raw,
			}
		}
	}
}

// EncodeMessage encodes 1..N message body frames, setting FlagMore on all except the last.
func EncodeMessage(frames [][]byte) []byte {
	if len(frames) == 0 {
		return EncodeFrame(0x00, nil, false)
	}
	var buf bytes.Buffer
	for i, b := range frames {
		var flags byte
		if i < len(frames)-1 {
			flags |= FlagMore
		}
		buf.Write(EncodeFrame(flags, b, false))
	}
	return buf.Bytes()
}

// Command represents a decoded ZMTP command frame body: nameLen(1B) + name + data.
type Command struct {
	Name string
	Data []byte
}

// Property represents a ZMTP READY metadata key/value entry.
type Property struct {
	Key   string
	Value string
}

// EncodeCommand encodes a ZMTP command frame (COMMAND=1, MORE=0).
func EncodeCommand(name string, data []byte) ([]byte, error) {
	if len(name) == 0 || len(name) > MaxCommandNameLen {
		return nil, fmt.Errorf(core.Tr("ZMTP 命令名长度非法: %d", "Invalid ZMTP command name length: %d"), len(name))
	}
	body := make([]byte, 1+len(name)+len(data))
	body[0] = byte(len(name))
	copy(body[1:], name)
	copy(body[1+len(name):], data)
	return EncodeFrame(FlagCommand, body, false), nil
}

// DecodeCommand parses command body: nameLen(1B) + ASCII name + data.
func DecodeCommand(body []byte) (Command, error) {
	if len(body) == 0 {
		return Command{}, errors.New(core.Tr("ZMTP 命令帧体为空", "Empty ZMTP command body"))
	}
	n := int(body[0])
	if n == 0 || 1+n > len(body) {
		return Command{}, fmt.Errorf(core.Tr("ZMTP 命令名长度字段非法: nameLen=%d, bodyLen=%d", "Invalid ZMTP command name length: nameLen=%d, bodyLen=%d"), n, len(body))
	}
	name := string(body[1 : 1+n])
	data := append([]byte(nil), body[1+n:]...)
	return Command{Name: name, Data: data}, nil
}

// EncodeMetadata encodes READY metadata properties: nameLen(1B) + name + valLen(4B BE) + val.
func EncodeMetadata(props []Property) ([]byte, error) {
	var buf bytes.Buffer
	for _, p := range props {
		if len(p.Key) == 0 || len(p.Key) > 255 {
			return nil, fmt.Errorf(core.Tr("ZMTP 元数据属性名长度非法: %q", "Invalid ZMTP metadata property name length: %q"), p.Key)
		}
		buf.WriteByte(byte(len(p.Key)))
		buf.WriteString(p.Key)
		var len4 [4]byte
		binary.BigEndian.PutUint32(len4[:], uint32(len(p.Value)))
		buf.Write(len4[:])
		buf.WriteString(p.Value)
	}
	return buf.Bytes(), nil
}

// DecodeMetadata parses READY metadata properties into a slice preserving wire order.
func DecodeMetadata(data []byte) ([]Property, error) {
	var out []Property
	i := 0
	for i < len(data) {
		klen := int(data[i])
		i++
		if klen == 0 || i+klen+4 > len(data) {
			return out, fmt.Errorf(core.Tr("ZMTP 元数据属性截断 (offset=%d, klen=%d, total=%d)", "Truncated ZMTP metadata property (offset=%d, klen=%d, total=%d)"), i-1, klen, len(data))
		}
		key := string(data[i : i+klen])
		i += klen
		vlen := binary.BigEndian.Uint32(data[i : i+4])
		i += 4
		if uint64(i)+uint64(vlen) > uint64(len(data)) {
			return out, fmt.Errorf(core.Tr("ZMTP 元数据属性 %q 值长度越界 (vlen=%d)", "ZMTP metadata property %q value overflows frame (vlen=%d)"), key, vlen)
		}
		val := string(data[i : i+int(vlen)])
		i += int(vlen)
		out = append(out, Property{Key: key, Value: val})
	}
	return out, nil
}

// LookupMeta finds a property value case-insensitively.
func LookupMeta(props []Property, key string) (string, bool) {
	for _, p := range props {
		if strings.EqualFold(p.Key, key) {
			return p.Value, true
		}
	}
	return "", false
}

// EncodeReady builds a ZMTP READY command frame containing Socket-Type and optional Identity.
func EncodeReady(socketType, identity string, extras ...Property) ([]byte, error) {
	st := strings.ToUpper(strings.TrimSpace(socketType))
	if !IsValidSocketType(st) {
		return nil, fmt.Errorf(core.Tr("非法的 ZMTP Socket-Type: %q", "Invalid ZMTP Socket-Type: %q"), socketType)
	}
	props := []Property{{Key: "Socket-Type", Value: st}}
	if identity != "" && st != SockROUTER {
		// Per RFC 37, identities starting with 0x00 are reserved.
		if identity[0] == 0 {
			return nil, errors.New(core.Tr("ZMTP Identity 首字节不得为 0x00", "ZMTP Identity MUST NOT begin with 0x00"))
		}
		if len(identity) > 255 {
			identity = identity[:255]
		}
		props = append(props, Property{Key: "Identity", Value: identity})
	}
	props = append(props, extras...)
	meta, err := EncodeMetadata(props)
	if err != nil {
		return nil, err
	}
	return EncodeCommand(CmdReady, meta)
}

// EncodeError builds a ZMTP ERROR command frame: reasonLen(1B) + reason.
func EncodeError(reason string) []byte {
	if len(reason) > MaxErrorReasonLen {
		reason = reason[:MaxErrorReasonLen]
	}
	data := make([]byte, 1+len(reason))
	data[0] = byte(len(reason))
	copy(data[1:], reason)
	raw, _ := EncodeCommand(CmdError, data)
	return raw
}

// DecodeErrorReason extracts the error reason from an ERROR command's data section.
func DecodeErrorReason(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	n := int(data[0])
	if 1+n > len(data) {
		return string(data[1:])
	}
	return string(data[1 : 1+n])
}

// EncodePing builds a ZMTP 3.1 PING command frame: ttl(2B BE) + context(0..16B).
func EncodePing(ttl uint16, ctx []byte) ([]byte, error) {
	if len(ctx) > MaxPingContextLen {
		return nil, fmt.Errorf(core.Tr("PING context 长度 %d 超过上限 %d", "PING context length %d exceeds max %d"), len(ctx), MaxPingContextLen)
	}
	data := make([]byte, 2+len(ctx))
	binary.BigEndian.PutUint16(data[0:2], ttl)
	copy(data[2:], ctx)
	return EncodeCommand(CmdPing, data)
}

// DecodePing parses PING command data into ttl (tenths of a second) and context.
func DecodePing(data []byte) (ttl uint16, ctx []byte, err error) {
	if len(data) == 0 {
		return 0, nil, nil
	}
	if len(data) < 2 {
		return 0, nil, errors.New(core.Tr("PING 命令数据不足 2 字节", "PING command payload shorter than 2 bytes"))
	}
	ttl = binary.BigEndian.Uint16(data[0:2])
	ctx = append([]byte(nil), data[2:]...)
	if len(ctx) > MaxPingContextLen {
		return ttl, ctx, fmt.Errorf(core.Tr("PING context 长度 %d 超过 RFC 37 上限 %d", "PING context length %d exceeds RFC 37 max %d"), len(ctx), MaxPingContextLen)
	}
	return ttl, ctx, nil
}

// EncodePong builds a ZMTP 3.1 PONG command echoing the PING context.
func EncodePong(ctx []byte) ([]byte, error) {
	if len(ctx) > MaxPingContextLen {
		ctx = ctx[:MaxPingContextLen]
	}
	return EncodeCommand(CmdPong, ctx)
}

// EncodeSubControl builds a RFC 23 PUB/SUB control frame body: 0x01+prefix or 0x00+prefix.
func EncodeSubControl(subscribe bool, prefix []byte) []byte {
	out := make([]byte, 1+len(prefix))
	if subscribe {
		out[0] = 0x01
	} else {
		out[0] = 0x00
	}
	copy(out[1:], prefix)
	return out
}

// DecodeSubControl parses a RFC 23 SUB/XSUB control frame (0x01=subscribe, 0x00=unsubscribe).
func DecodeSubControl(body []byte) (subscribe bool, prefix []byte, ok bool) {
	if len(body) == 0 {
		return false, nil, false
	}
	switch body[0] {
	case 0x01:
		return true, append([]byte(nil), body[1:]...), true
	case 0x00:
		return false, append([]byte(nil), body[1:]...), true
	default:
		return false, nil, false
	}
}

// IsValidSocketType reports whether st is one of the 11 RFC 23 socket types.
func IsValidSocketType(st string) bool {
	switch strings.ToUpper(strings.TrimSpace(st)) {
	case SockREQ, SockREP, SockDEALER, SockROUTER,
		SockPUB, SockXPUB, SockSUB, SockXSUB,
		SockPUSH, SockPULL, SockPAIR:
		return true
	default:
		return false
	}
}

// IsCompatibleSocketType checks the exact RFC 23 Socket-Type compatibility matrix.
func IsCompatibleSocketType(local, peer string) bool {
	l := strings.ToUpper(strings.TrimSpace(local))
	p := strings.ToUpper(strings.TrimSpace(peer))
	switch l {
	case SockREQ:
		return p == SockREP || p == SockROUTER
	case SockREP:
		return p == SockREQ || p == SockDEALER
	case SockDEALER:
		return p == SockREP || p == SockDEALER || p == SockROUTER
	case SockROUTER:
		return p == SockREQ || p == SockDEALER || p == SockROUTER
	case SockPUB, SockXPUB:
		return p == SockSUB || p == SockXSUB
	case SockSUB, SockXSUB:
		return p == SockPUB || p == SockXPUB
	case SockPUSH:
		return p == SockPULL
	case SockPULL:
		return p == SockPUSH
	case SockPAIR:
		return p == SockPAIR
	default:
		return false
	}
}

// ExpectedPeerTypes returns a readable list of legal peer types for diagnostics.
func ExpectedPeerTypes(local string) string {
	switch strings.ToUpper(strings.TrimSpace(local)) {
	case SockREQ:
		return "REP, ROUTER"
	case SockREP:
		return "REQ, DEALER"
	case SockDEALER:
		return "REP, DEALER, ROUTER"
	case SockROUTER:
		return "REQ, DEALER, ROUTER"
	case SockPUB, SockXPUB:
		return "SUB, XSUB"
	case SockSUB, SockXSUB:
		return "PUB, XPUB"
	case SockPUSH:
		return "PULL"
	case SockPULL:
		return "PUSH"
	case SockPAIR:
		return "PAIR"
	default:
		return "-"
	}
}

// FormatPayloadForUI returns a JSON-safe textual view and optional hex string (no raw []byte).
func FormatPayloadForUI(b []byte) (text string, isBinary bool, hexStr string) {
	if len(b) == 0 {
		return "", false, ""
	}
	if utf8.Valid(b) && !hasControlBinary(b) {
		return string(b), false, ""
	}
	hexStr = BytesToHex(b, 256)
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c < 127 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String(), true, hexStr
}

func hasControlBinary(b []byte) bool {
	for _, c := range b {
		if c == 0 || (c < 32 && c != '\t' && c != '\n' && c != '\r') {
			return true
		}
	}
	return false
}

// BytesToHex formats up to maxBytes as uppercase space-separated hex.
func BytesToHex(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return ""
	}
	truncated := false
	if maxBytes > 0 && len(b) > maxBytes {
		b = b[:maxBytes]
		truncated = true
	}
	s := core.FormatHexBytes(b)
	if truncated {
		return s + " ..."
	}
	return s
}

// ParseHexOrText parses either hex bytes (when isHex=true) or UTF-8 text.
func ParseHexOrText(input string, isHex bool) ([]byte, error) {
	if !isHex {
		return []byte(input), nil
	}
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "", ":", "", "0x", "", "0X", "").Replace(strings.TrimSpace(input))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("HEX 字符串长度必须为偶数", "HEX string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
