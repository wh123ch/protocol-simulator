package http2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "http2"
	DefaultPort          = 8080
	ServerConfigFileName = "http2-server.json"
	DefaultCertsDirName  = "http2-certs"
	ALPNProtocolH2       = "h2"

	// RFC 9113 §3.4 client connection preface (24 octets).
	ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	FrameHeaderLen           = 9
	DefaultMaxFrameSize      = 16384    // 2^14
	MaxAllowedFrameSize      = 16777215 // 2^24 - 1
	DefaultInitialWindowSize = 65535    // 2^16 - 1
	MaxWindowSize            = 2147483647
	DefaultHeaderTableSize   = 4096
	MaxStreamID              = 0x7FFFFFFF
)

// RFC 9113 §6 frame types.
const (
	FrameData         uint8 = 0x00
	FrameHeaders      uint8 = 0x01
	FramePriority     uint8 = 0x02
	FrameRSTStream    uint8 = 0x03
	FrameSettings     uint8 = 0x04
	FramePushPromise  uint8 = 0x05
	FramePing         uint8 = 0x06
	FrameGoAway       uint8 = 0x07
	FrameWindowUpdate uint8 = 0x08
	FrameContinuation uint8 = 0x09
)

// RFC 9113 §6 frame flags.
const (
	FlagEndStream  uint8 = 0x01 // DATA, HEADERS
	FlagAck        uint8 = 0x01 // SETTINGS, PING
	FlagEndHeaders uint8 = 0x04 // HEADERS, PUSH_PROMISE, CONTINUATION
	FlagPadded     uint8 = 0x08 // DATA, HEADERS, PUSH_PROMISE
	FlagPriority   uint8 = 0x20 // HEADERS
)

// RFC 9113 §6.5.2 defined SETTINGS identifiers.
const (
	SettingHeaderTableSize      uint16 = 0x01
	SettingEnablePush           uint16 = 0x02
	SettingMaxConcurrentStreams uint16 = 0x03
	SettingInitialWindowSize    uint16 = 0x04
	SettingMaxFrameSize         uint16 = 0x05
	SettingMaxHeaderListSize    uint16 = 0x06
)

// RFC 9113 §7 error codes.
const (
	ErrCodeNoError            uint32 = 0x00
	ErrCodeProtocolError      uint32 = 0x01
	ErrCodeInternalError      uint32 = 0x02
	ErrCodeFlowControlError   uint32 = 0x03
	ErrCodeSettingsTimeout    uint32 = 0x04
	ErrCodeStreamClosed       uint32 = 0x05
	ErrCodeFrameSizeError     uint32 = 0x06
	ErrCodeRefusedStream      uint32 = 0x07
	ErrCodeCancel             uint32 = 0x08
	ErrCodeCompressionError   uint32 = 0x09
	ErrCodeConnectError       uint32 = 0x0A
	ErrCodeEnhanceYourCalm    uint32 = 0x0B
	ErrCodeInadequateSecurity uint32 = 0x0C
	ErrCodeHTTP11Required     uint32 = 0x0D
)

// FrameHeader represents the fixed 9-byte HTTP/2 frame header.
type FrameHeader struct {
	Length   uint32 // 24-bit payload length
	Type     uint8
	Flags    uint8
	Reserved bool // R bit
	StreamID uint32
}

// Frame holds a complete HTTP/2 frame (header + payload).
type Frame struct {
	Header  FrameHeader
	Payload []byte
}

// Setting represents one 6-byte SETTINGS parameter.
type Setting struct {
	ID    uint16 `json:"id"`
	Value uint32 `json:"value"`
}

// HeaderField represents an HTTP/2 pseudo-header or regular header field line.
type HeaderField struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Sensitive bool   `json:"sensitive,omitempty"`
}

// PriorityParam represents the deprecated RFC 7540/9113 priority fields.
type PriorityParam struct {
	Exclusive bool
	StreamDep uint32
	Weight    uint8
}

// PeerSettings holds the negotiated/advertised SETTINGS for one endpoint.
type PeerSettings struct {
	HeaderTableSize      uint32 `json:"headerTableSize"`
	EnablePush           uint32 `json:"enablePush"`
	MaxConcurrentStreams uint32 `json:"maxConcurrentStreams"`
	InitialWindowSize    uint32 `json:"initialWindowSize"`
	MaxFrameSize         uint32 `json:"maxFrameSize"`
	MaxHeaderListSize    uint32 `json:"maxHeaderListSize"`
}

func DefaultPeerSettings() PeerSettings {
	return PeerSettings{
		HeaderTableSize:      DefaultHeaderTableSize,
		EnablePush:           1,
		MaxConcurrentStreams: 100,
		InitialWindowSize:    DefaultInitialWindowSize,
		MaxFrameSize:         DefaultMaxFrameSize,
		MaxHeaderListSize:    65536,
	}
}

func (ps *PeerSettings) Apply(s Setting) error {
	switch s.ID {
	case SettingHeaderTableSize:
		ps.HeaderTableSize = s.Value
	case SettingEnablePush:
		if s.Value > 1 {
			return fmt.Errorf(core.Tr("SETTINGS_ENABLE_PUSH 非法值 %d (仅允许 0 或 1)", "SETTINGS_ENABLE_PUSH invalid value %d (must be 0 or 1)"), s.Value)
		}
		ps.EnablePush = s.Value
	case SettingMaxConcurrentStreams:
		ps.MaxConcurrentStreams = s.Value
	case SettingInitialWindowSize:
		if s.Value > MaxWindowSize {
			return fmt.Errorf(core.Tr("SETTINGS_INITIAL_WINDOW_SIZE 越界 %d (> %d)", "SETTINGS_INITIAL_WINDOW_SIZE out of range %d (> %d)"), s.Value, MaxWindowSize)
		}
		ps.InitialWindowSize = s.Value
	case SettingMaxFrameSize:
		if s.Value < DefaultMaxFrameSize || s.Value > MaxAllowedFrameSize {
			return fmt.Errorf(core.Tr("SETTINGS_MAX_FRAME_SIZE 越界 %d (合法范围 %d..%d)", "SETTINGS_MAX_FRAME_SIZE out of range %d (valid %d..%d)"), s.Value, DefaultMaxFrameSize, MaxAllowedFrameSize)
		}
		ps.MaxFrameSize = s.Value
	case SettingMaxHeaderListSize:
		ps.MaxHeaderListSize = s.Value
	}
	return nil
}

func FrameTypeName(t uint8) string {
	switch t {
	case FrameData:
		return "DATA"
	case FrameHeaders:
		return "HEADERS"
	case FramePriority:
		return "PRIORITY"
	case FrameRSTStream:
		return "RST_STREAM"
	case FrameSettings:
		return "SETTINGS"
	case FramePushPromise:
		return "PUSH_PROMISE"
	case FramePing:
		return "PING"
	case FrameGoAway:
		return "GOAWAY"
	case FrameWindowUpdate:
		return "WINDOW_UPDATE"
	case FrameContinuation:
		return "CONTINUATION"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02X)", t)
	}
}

func SettingName(id uint16) string {
	switch id {
	case SettingHeaderTableSize:
		return "SETTINGS_HEADER_TABLE_SIZE"
	case SettingEnablePush:
		return "SETTINGS_ENABLE_PUSH"
	case SettingMaxConcurrentStreams:
		return "SETTINGS_MAX_CONCURRENT_STREAMS"
	case SettingInitialWindowSize:
		return "SETTINGS_INITIAL_WINDOW_SIZE"
	case SettingMaxFrameSize:
		return "SETTINGS_MAX_FRAME_SIZE"
	case SettingMaxHeaderListSize:
		return "SETTINGS_MAX_HEADER_LIST_SIZE"
	default:
		return fmt.Sprintf("UNKNOWN_SETTING(0x%04X)", id)
	}
}

func ErrorCodeName(code uint32) string {
	switch code {
	case ErrCodeNoError:
		return "NO_ERROR"
	case ErrCodeProtocolError:
		return "PROTOCOL_ERROR"
	case ErrCodeInternalError:
		return "INTERNAL_ERROR"
	case ErrCodeFlowControlError:
		return "FLOW_CONTROL_ERROR"
	case ErrCodeSettingsTimeout:
		return "SETTINGS_TIMEOUT"
	case ErrCodeStreamClosed:
		return "STREAM_CLOSED"
	case ErrCodeFrameSizeError:
		return "FRAME_SIZE_ERROR"
	case ErrCodeRefusedStream:
		return "REFUSED_STREAM"
	case ErrCodeCancel:
		return "CANCEL"
	case ErrCodeCompressionError:
		return "COMPRESSION_ERROR"
	case ErrCodeConnectError:
		return "CONNECT_ERROR"
	case ErrCodeEnhanceYourCalm:
		return "ENHANCE_YOUR_CALM"
	case ErrCodeInadequateSecurity:
		return "INADEQUATE_SECURITY"
	case ErrCodeHTTP11Required:
		return "HTTP_1_1_REQUIRED"
	default:
		return fmt.Sprintf("UNKNOWN(0x%X)", code)
	}
}

func ErrorCodeText(code uint32) string {
	switch code {
	case ErrCodeNoError:
		return core.Tr("0x00 NO_ERROR (正常关闭/无错误)", "0x00 NO_ERROR (graceful close/no error)")
	case ErrCodeProtocolError:
		return core.Tr("0x01 PROTOCOL_ERROR (协议错误)", "0x01 PROTOCOL_ERROR (protocol error)")
	case ErrCodeInternalError:
		return core.Tr("0x02 INTERNAL_ERROR (内部错误)", "0x02 INTERNAL_ERROR (internal error)")
	case ErrCodeFlowControlError:
		return core.Tr("0x03 FLOW_CONTROL_ERROR (流量控制错误)", "0x03 FLOW_CONTROL_ERROR (flow control error)")
	case ErrCodeSettingsTimeout:
		return core.Tr("0x04 SETTINGS_TIMEOUT (SETTINGS 确认超时)", "0x04 SETTINGS_TIMEOUT (SETTINGS ACK timeout)")
	case ErrCodeStreamClosed:
		return core.Tr("0x05 STREAM_CLOSED (流已关闭)", "0x05 STREAM_CLOSED (stream closed)")
	case ErrCodeFrameSizeError:
		return core.Tr("0x06 FRAME_SIZE_ERROR (帧长度错误)", "0x06 FRAME_SIZE_ERROR (frame size error)")
	case ErrCodeRefusedStream:
		return core.Tr("0x07 REFUSED_STREAM (流被拒绝)", "0x07 REFUSED_STREAM (stream refused)")
	case ErrCodeCancel:
		return core.Tr("0x08 CANCEL (流已取消)", "0x08 CANCEL (stream cancelled)")
	case ErrCodeCompressionError:
		return core.Tr("0x09 COMPRESSION_ERROR (HPACK 压缩/解压错误)", "0x09 COMPRESSION_ERROR (HPACK compression error)")
	case ErrCodeConnectError:
		return core.Tr("0x0A CONNECT_ERROR (CONNECT 隧道错误)", "0x0A CONNECT_ERROR (CONNECT tunnel error)")
	case ErrCodeEnhanceYourCalm:
		return core.Tr("0x0B ENHANCE_YOUR_CALM (过载/限流)", "0x0B ENHANCE_YOUR_CALM (overload/rate limit)")
	case ErrCodeInadequateSecurity:
		return core.Tr("0x0C INADEQUATE_SECURITY (安全性不足)", "0x0C INADEQUATE_SECURITY (inadequate security)")
	case ErrCodeHTTP11Required:
		return core.Tr("0x0D HTTP_1_1_REQUIRED (需要 HTTP/1.1)", "0x0D HTTP_1_1_REQUIRED (HTTP/1.1 required)")
	default:
		return fmt.Sprintf(core.Tr("0x%02X UNKNOWN_ERROR (未知错误码)", "0x%02X UNKNOWN_ERROR (unknown error code)"), code)
	}
}

func FormatFlags(frameType, flags uint8) string {
	if flags == 0 {
		return "NONE"
	}
	var names []string
	if frameType == FrameSettings || frameType == FramePing {
		if flags&FlagAck != 0 {
			names = append(names, "ACK")
		}
	} else {
		if flags&FlagEndStream != 0 && (frameType == FrameData || frameType == FrameHeaders) {
			names = append(names, "END_STREAM")
		}
		if flags&FlagEndHeaders != 0 && (frameType == FrameHeaders || frameType == FramePushPromise || frameType == FrameContinuation) {
			names = append(names, "END_HEADERS")
		}
		if flags&FlagPadded != 0 && (frameType == FrameData || frameType == FrameHeaders || frameType == FramePushPromise) {
			names = append(names, "PADDED")
		}
		if flags&FlagPriority != 0 && frameType == FrameHeaders {
			names = append(names, "PRIORITY")
		}
	}
	if len(names) == 0 {
		return fmt.Sprintf("UNUSED(0x%02X)", flags)
	}
	return strings.Join(names, "|")
}

// ParseFrameHeader decodes the 9-byte HTTP/2 frame header.
func ParseFrameHeader(b []byte) (FrameHeader, error) {
	if len(b) < FrameHeaderLen {
		return FrameHeader{}, fmt.Errorf(core.Tr("帧头长度不足 %d 字节 (实际 %dB)", "frame header shorter than %d bytes (got %dB)"), FrameHeaderLen, len(b))
	}
	length := uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	rawSID := binary.BigEndian.Uint32(b[5:9])
	return FrameHeader{
		Length:   length,
		Type:     b[3],
		Flags:    b[4],
		Reserved: rawSID&0x80000000 != 0,
		StreamID: rawSID & 0x7FFFFFFF,
	}, nil
}

// EncodeFrame serializes a single HTTP/2 frame header + payload.
func EncodeFrame(frameType, flags uint8, streamID uint32, payload []byte) []byte {
	n := len(payload)
	out := make([]byte, FrameHeaderLen+n)
	out[0] = byte(n >> 16)
	out[1] = byte(n >> 8)
	out[2] = byte(n)
	out[3] = frameType
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], streamID&0x7FFFFFFF)
	copy(out[FrameHeaderLen:], payload)
	return out
}

// ReadFrame reads a complete HTTP/2 frame from r enforcing maxFrameSize.
// It returns raw frame bytes (9B header + payload) alongside the parsed Frame.
func ReadFrame(r io.Reader, maxFrameSize uint32) (Frame, []byte, error) {
	if maxFrameSize == 0 {
		maxFrameSize = DefaultMaxFrameSize
	}
	var hdrBuf [FrameHeaderLen]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return Frame{}, nil, err
	}
	hdr, err := ParseFrameHeader(hdrBuf[:])
	if err != nil {
		return Frame{}, hdrBuf[:], err
	}
	if hdr.Length > maxFrameSize && hdr.Length <= MaxAllowedFrameSize {
		// Return header bytes so caller can log the offending frame header before sending FRAME_SIZE_ERROR.
		return Frame{Header: hdr}, append([]byte(nil), hdrBuf[:]...), fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: 帧长 %d 超过上限 %d", "FRAME_SIZE_ERROR: frame length %d exceeds limit %d"), hdr.Length, maxFrameSize)
	}
	if hdr.Length > MaxAllowedFrameSize {
		return Frame{Header: hdr}, append([]byte(nil), hdrBuf[:]...), fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: 帧长 %d 超过规范上限 %d", "FRAME_SIZE_ERROR: frame length %d exceeds max allowed %d"), hdr.Length, MaxAllowedFrameSize)
	}
	raw := make([]byte, FrameHeaderLen+int(hdr.Length))
	copy(raw[:FrameHeaderLen], hdrBuf[:])
	if hdr.Length > 0 {
		if _, err := io.ReadFull(r, raw[FrameHeaderLen:]); err != nil {
			return Frame{Header: hdr}, raw[:FrameHeaderLen], err
		}
	}
	return Frame{Header: hdr, Payload: raw[FrameHeaderLen:]}, raw, nil
}

// EncodeSettingsPayload serializes SETTINGS pairs (6 bytes each).
func EncodeSettingsPayload(settings []Setting) []byte {
	out := make([]byte, len(settings)*6)
	for i, s := range settings {
		off := i * 6
		binary.BigEndian.PutUint16(out[off:off+2], s.ID)
		binary.BigEndian.PutUint32(out[off+2:off+6], s.Value)
	}
	return out
}

// ParseSettingsPayload parses a SETTINGS frame payload.
func ParseSettingsPayload(flags uint8, payload []byte) ([]Setting, error) {
	if flags&FlagAck != 0 {
		if len(payload) != 0 {
			return nil, fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: SETTINGS ACK 帧载荷必须为空 (实际 %dB)", "FRAME_SIZE_ERROR: SETTINGS ACK payload must be empty (got %dB)"), len(payload))
		}
		return nil, nil
	}
	if len(payload)%6 != 0 {
		return nil, fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: SETTINGS 帧载荷长度必须为 6 的倍数 (实际 %dB)", "FRAME_SIZE_ERROR: SETTINGS payload length must be multiple of 6 (got %dB)"), len(payload))
	}
	out := make([]Setting, 0, len(payload)/6)
	for i := 0; i < len(payload); i += 6 {
		out = append(out, Setting{
			ID:    binary.BigEndian.Uint16(payload[i : i+2]),
			Value: binary.BigEndian.Uint32(payload[i+2 : i+6]),
		})
	}
	return out, nil
}

func EncodePingPayload(opaque [8]byte) []byte {
	out := make([]byte, 8)
	copy(out, opaque[:])
	return out
}

func EncodeRSTStreamPayload(errCode uint32) []byte {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], errCode)
	return out[:]
}

func ParseRSTStreamPayload(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: RST_STREAM 帧载荷必须为 4B (实际 %dB)", "FRAME_SIZE_ERROR: RST_STREAM payload must be 4B (got %dB)"), len(payload))
	}
	return binary.BigEndian.Uint32(payload[:4]), nil
}

func EncodeGoAwayPayload(lastStreamID, errCode uint32, debugData []byte) []byte {
	out := make([]byte, 8+len(debugData))
	binary.BigEndian.PutUint32(out[0:4], lastStreamID&0x7FFFFFFF)
	binary.BigEndian.PutUint32(out[4:8], errCode)
	copy(out[8:], debugData)
	return out
}

func ParseGoAwayPayload(payload []byte) (lastStreamID, errCode uint32, debugData []byte, err error) {
	if len(payload) < 8 {
		return 0, 0, nil, fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: GOAWAY 帧载荷至少 8B (实际 %dB)", "FRAME_SIZE_ERROR: GOAWAY payload must be at least 8B (got %dB)"), len(payload))
	}
	lastStreamID = binary.BigEndian.Uint32(payload[0:4]) & 0x7FFFFFFF
	errCode = binary.BigEndian.Uint32(payload[4:8])
	if len(payload) > 8 {
		debugData = append([]byte(nil), payload[8:]...)
	}
	return lastStreamID, errCode, debugData, nil
}

func EncodeWindowUpdatePayload(increment uint32) []byte {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], increment&0x7FFFFFFF)
	return out[:]
}

func ParseWindowUpdatePayload(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: WINDOW_UPDATE 帧载荷必须为 4B (实际 %dB)", "FRAME_SIZE_ERROR: WINDOW_UPDATE payload must be 4B (got %dB)"), len(payload))
	}
	return binary.BigEndian.Uint32(payload[:4]) & 0x7FFFFFFF, nil
}

func ParsePriorityPayload(payload []byte) (PriorityParam, error) {
	if len(payload) != 5 {
		return PriorityParam{}, fmt.Errorf(core.Tr("FRAME_SIZE_ERROR: PRIORITY 帧载荷必须为 5B (实际 %dB)", "FRAME_SIZE_ERROR: PRIORITY payload must be 5B (got %dB)"), len(payload))
	}
	raw := binary.BigEndian.Uint32(payload[0:4])
	return PriorityParam{
		Exclusive: raw&0x80000000 != 0,
		StreamDep: raw & 0x7FFFFFFF,
		Weight:    payload[4],
	}, nil
}

func EncodePriorityPayload(p PriorityParam) []byte {
	var out [5]byte
	raw := p.StreamDep & 0x7FFFFFFF
	if p.Exclusive {
		raw |= 0x80000000
	}
	binary.BigEndian.PutUint32(out[0:4], raw)
	out[4] = p.Weight
	return out[:]
}

// DecodeDataPayload strips optional padding from a DATA frame payload.
func DecodeDataPayload(flags uint8, payload []byte) ([]byte, uint8, error) {
	if flags&FlagPadded == 0 {
		return payload, 0, nil
	}
	if len(payload) < 1 {
		return nil, 0, errors.New(core.Tr("PROTOCOL_ERROR: PADDED DATA 缺少 Pad Length 字段", "PROTOCOL_ERROR: PADDED DATA missing Pad Length field"))
	}
	padLen := int(payload[0])
	if padLen >= len(payload) {
		return nil, uint8(padLen), fmt.Errorf(core.Tr("PROTOCOL_ERROR: DATA Pad Length %d >= 载荷长 %d", "PROTOCOL_ERROR: DATA Pad Length %d >= payload length %d"), padLen, len(payload))
	}
	return payload[1 : len(payload)-padLen], uint8(padLen), nil
}

// DecodeHeadersPayload strips optional padding and priority fields from HEADERS.
func DecodeHeadersPayload(flags uint8, payload []byte) (fragment []byte, padLen uint8, prio *PriorityParam, err error) {
	data := payload
	if flags&FlagPadded != 0 {
		if len(data) < 1 {
			return nil, 0, nil, errors.New(core.Tr("PROTOCOL_ERROR: PADDED HEADERS 缺少 Pad Length 字段", "PROTOCOL_ERROR: PADDED HEADERS missing Pad Length field"))
		}
		padLen = data[0]
		if int(padLen) >= len(data) {
			return nil, padLen, nil, fmt.Errorf(core.Tr("PROTOCOL_ERROR: HEADERS Pad Length %d >= 载荷长 %d", "PROTOCOL_ERROR: HEADERS Pad Length %d >= payload length %d"), padLen, len(data))
		}
		data = data[1 : len(data)-int(padLen)]
	}
	if flags&FlagPriority != 0 {
		if len(data) < 5 {
			return nil, padLen, nil, errors.New(core.Tr("PROTOCOL_ERROR: PRIORITY HEADERS 缺少 5B 优先级字段", "PROTOCOL_ERROR: PRIORITY HEADERS missing 5B priority field"))
		}
		p, perr := ParsePriorityPayload(data[:5])
		if perr != nil {
			return nil, padLen, nil, perr
		}
		prio = &p
		data = data[5:]
	}
	return data, padLen, prio, nil
}

// DecodePushPromisePayload strips optional padding and extracts promised stream ID.
func DecodePushPromisePayload(flags uint8, payload []byte) (promisedID uint32, fragment []byte, padLen uint8, err error) {
	data := payload
	if flags&FlagPadded != 0 {
		if len(data) < 1 {
			return 0, nil, 0, errors.New(core.Tr("PROTOCOL_ERROR: PADDED PUSH_PROMISE 缺少 Pad Length 字段", "PROTOCOL_ERROR: PADDED PUSH_PROMISE missing Pad Length field"))
		}
		padLen = data[0]
		if int(padLen) >= len(data) {
			return 0, nil, padLen, fmt.Errorf(core.Tr("PROTOCOL_ERROR: PUSH_PROMISE Pad Length %d >= 载荷长 %d", "PROTOCOL_ERROR: PUSH_PROMISE Pad Length %d >= payload length %d"), padLen, len(data))
		}
		data = data[1 : len(data)-int(padLen)]
	}
	if len(data) < 4 {
		return 0, nil, padLen, errors.New(core.Tr("PROTOCOL_ERROR: PUSH_PROMISE 缺少 4B Promised Stream ID", "PROTOCOL_ERROR: PUSH_PROMISE missing 4B Promised Stream ID"))
	}
	promisedID = binary.BigEndian.Uint32(data[:4]) & 0x7FFFFFFF
	return promisedID, data[4:], padLen, nil
}

// ReadClientPreface reads the exact 24-byte HTTP/2 client connection preface.
func ReadClientPreface(r io.Reader) ([]byte, error) {
	buf := make([]byte, len(ClientPreface))
	n, err := io.ReadFull(r, buf)
	if err != nil {
		return buf[:n], err
	}
	if !bytes.Equal(buf, []byte(ClientPreface)) {
		return buf, fmt.Errorf(core.Tr("PROTOCOL_ERROR: 非法客户端连接前言 %q", "PROTOCOL_ERROR: invalid client connection preface %q"), string(buf))
	}
	return buf, nil
}

// ValidateHeaderFields checks RFC 9113 §8.2.1–§8.3 rules for a request or response header block.
func ValidateHeaderFields(headers []HeaderField, isRequest bool) error {
	if len(headers) == 0 {
		return errors.New(core.Tr("PROTOCOL_ERROR: 空首部列表", "PROTOCOL_ERROR: empty header list"))
	}
	seenRegular := false
	seenPseudo := make(map[string]bool)
	for _, h := range headers {
		if h.Name == "" {
			return errors.New(core.Tr("PROTOCOL_ERROR: 首部名称为空", "PROTOCOL_ERROR: empty header name"))
		}
		if strings.HasPrefix(h.Name, ":") {
			if seenRegular {
				return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 伪首部 %s 出现在普通首部之后", "PROTOCOL_ERROR: pseudo-header %s after regular header"), h.Name)
			}
			if seenPseudo[h.Name] {
				return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 伪首部 %s 重复", "PROTOCOL_ERROR: duplicate pseudo-header %s"), h.Name)
			}
			seenPseudo[h.Name] = true
			if isRequest {
				switch h.Name {
				case ":method", ":scheme", ":authority", ":path":
				default:
					return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 非法请求伪首部 %s", "PROTOCOL_ERROR: invalid request pseudo-header %s"), h.Name)
				}
			} else {
				if h.Name != ":status" {
					return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 非法响应伪首部 %s", "PROTOCOL_ERROR: invalid response pseudo-header %s"), h.Name)
				}
			}
		} else {
			seenRegular = true
			for i := 0; i < len(h.Name); i++ {
				ch := h.Name[i]
				if ch <= 0x20 || (ch >= 0x41 && ch <= 0x5A) || ch >= 0x7F || ch == ':' {
					return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 首部名 %q 含非法字符 0x%02X", "PROTOCOL_ERROR: header name %q contains invalid byte 0x%02X"), h.Name, ch)
				}
			}
			switch h.Name {
			case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
				return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 禁止使用连接级首部 %s (RFC 9113 §8.2.2)", "PROTOCOL_ERROR: connection-specific header %s is forbidden (RFC 9113 §8.2.2)"), h.Name)
			case "te":
				if !strings.EqualFold(h.Value, "trailers") {
					return fmt.Errorf(core.Tr("PROTOCOL_ERROR: te 首部仅允许取值 trailers (实际 %q)", "PROTOCOL_ERROR: te header may only be trailers (got %q)"), h.Value)
				}
			}
		}
		for i := 0; i < len(h.Value); i++ {
			ch := h.Value[i]
			if ch == 0x00 || ch == '\r' || ch == '\n' {
				return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 首部 %s 值含非法控制字符", "PROTOCOL_ERROR: header %s value contains invalid control character"), h.Name)
			}
		}
		if len(h.Value) > 0 {
			first, last := h.Value[0], h.Value[len(h.Value)-1]
			if first == ' ' || first == '\t' || last == ' ' || last == '\t' {
				return fmt.Errorf(core.Tr("PROTOCOL_ERROR: 首部 %s 值首尾包含空白符", "PROTOCOL_ERROR: header %s value has leading or trailing whitespace"), h.Name)
			}
		}
	}
	if isRequest {
		method := findHeader(headers, ":method")
		if method == "" {
			return errors.New(core.Tr("PROTOCOL_ERROR: 请求缺少 :method 伪首部", "PROTOCOL_ERROR: request missing :method pseudo-header"))
		}
		if method != "CONNECT" {
			if !seenPseudo[":scheme"] || !seenPseudo[":path"] {
				return errors.New(core.Tr("PROTOCOL_ERROR: 请求缺少 :scheme 或 :path 伪首部", "PROTOCOL_ERROR: request missing :scheme or :path pseudo-header"))
			}
			if findHeader(headers, ":path") == "" {
				return errors.New(core.Tr("PROTOCOL_ERROR: 请求 :path 不能为空", "PROTOCOL_ERROR: request :path cannot be empty"))
			}
		}
	} else {
		if !seenPseudo[":status"] {
			return errors.New(core.Tr("PROTOCOL_ERROR: 响应缺少 :status 伪首部", "PROTOCOL_ERROR: response missing :status pseudo-header"))
		}
	}
	return nil
}

func findHeader(headers []HeaderField, name string) string {
	for _, h := range headers {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

// SplitHeaderBlockFrames fragments an encoded HPACK block into HEADERS + optional CONTINUATION frames.
func SplitHeaderBlockFrames(streamID uint32, block []byte, maxFrameSize uint32, endStream bool) [][]byte {
	if maxFrameSize == 0 {
		maxFrameSize = DefaultMaxFrameSize
	}
	limit := int(maxFrameSize)
	if len(block) <= limit {
		flags := FlagEndHeaders
		if endStream {
			flags |= FlagEndStream
		}
		return [][]byte{EncodeFrame(FrameHeaders, flags, streamID, block)}
	}
	var frames [][]byte
	firstFlags := uint8(0)
	if endStream {
		firstFlags |= FlagEndStream
	}
	frames = append(frames, EncodeFrame(FrameHeaders, firstFlags, streamID, block[:limit]))
	rem := block[limit:]
	for len(rem) > 0 {
		chunk := len(rem)
		flags := uint8(0)
		if chunk > limit {
			chunk = limit
		} else {
			flags = FlagEndHeaders
		}
		frames = append(frames, EncodeFrame(FrameContinuation, flags, streamID, rem[:chunk]))
		rem = rem[chunk:]
	}
	return frames
}

func IsSensitiveHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	default:
		return false
	}
}
