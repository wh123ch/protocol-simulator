// Package crimsonv3 implements the publicly verified fingerprint query subset
// of the Red Lion Crimson V3 protocol (TCP port 789) based strictly on
// cr3-fingerprint.nse and its README.md. Proprietary HMI project sync,
// screen download, and tag read/write commands are undocumented and
// intentionally NOT fabricated.
package crimsonv3

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"protosim/core"
)

// Protocol metadata constants.
const (
	ProtocolID           = "crimson-v3"
	ProtocolName         = "Crimson V3"
	ProtocolVer          = "Crimson V3 Info Sub-Set (TCP 789)"
	DefaultPort          = 789
	ServerConfigFileName = "crimson-v3-server.json"

	// Default identity values quoted verbatim from README.md:26-27.
	DefaultManufacturer = "Red Lion Controls"
	DefaultModel        = "G310C2"

	// Framing constants derived from cr3-fingerprint.nse.
	// Probes are 6 bytes: [len_hi, len_lo, b2, b3, b4, b5].
	// Responses skip 6 header bytes and omit 1 trailing NUL (Lua string.sub(resp, 7, -2)).
	LenPrefixBytes       = 2
	OpaqueHeaderLen      = 4
	HeaderLen            = LenPrefixBytes + OpaqueHeaderLen // 6 bytes
	MinResponseLen       = HeaderLen + 1                    // 6-byte header + trailing 0x00
	DefaultMaxFrameBytes = 4096
)

// Verified probe kinds and governance operation names.
const (
	ProbeKindManufacturer = "manufacturer"
	ProbeKindModel        = "model"
	ProbeKindUnknown      = "unknown"

	OpManufacturer = "FINGERPRINT_MFR"
	OpModel        = "FINGERPRINT_MODEL"
	OpUnknown      = "UNKNOWN"
)

// Exact 6-byte probes copied verbatim from cr3-fingerprint.nse:29 and :48.
var (
	manufacturerProbeLiteral = [...]byte{0x00, 0x04, 0x01, 0x2B, 0x1B, 0x00}
	modelProbeLiteral        = [...]byte{0x00, 0x04, 0x01, 0x2A, 0x1A, 0x00}
)

// ManufacturerProbeBytes returns a fresh copy of the verified manufacturer probe:
// 00 04 01 2B 1B 00 (cr3-fingerprint.nse:29).
func ManufacturerProbeBytes() []byte {
	out := make([]byte, len(manufacturerProbeLiteral))
	copy(out, manufacturerProbeLiteral[:])
	return out
}

// ModelProbeBytes returns a fresh copy of the verified model probe:
// 00 04 01 2A 1A 00 (cr3-fingerprint.nse:48).
func ModelProbeBytes() []byte {
	out := make([]byte, len(modelProbeLiteral))
	copy(out, modelProbeLiteral[:])
	return out
}

// Frame is an internal parsed representation of a Crimson V3 length-prefixed frame.
// It is never marshaled directly to JSON for UI consumption.
type Frame struct {
	Raw             []byte
	DeclaredLen     uint16
	Body            []byte
	Header4         []byte
	Kind            string
	Op              string
	Value           string
	TrailingByte    byte
	HasTrailingNull bool
	LenMatches      bool
	IsValidResponse bool
}

// EncodeProbe returns the exact verified 6-byte probe frame for kind.
func EncodeProbe(kind string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case ProbeKindManufacturer, OpManufacturer, "mfr":
		return ManufacturerProbeBytes(), nil
	case ProbeKindModel, OpModel:
		return ModelProbeBytes(), nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 Crimson V3 探测类型: %s", "Unsupported Crimson V3 probe kind: %s"), kind)
	}
}

// ClassifyProbeBody matches the 4-byte body (after the 2-byte BE length prefix)
// strictly against the two literal probes published in cr3-fingerprint.nse.
func ClassifyProbeBody(body []byte) (kind, op string) {
	if bytes.Equal(body, manufacturerProbeLiteral[2:]) {
		return ProbeKindManufacturer, OpManufacturer
	}
	if bytes.Equal(body, modelProbeLiteral[2:]) {
		return ProbeKindModel, OpModel
	}
	return ProbeKindUnknown, OpUnknown
}

// ShortOpForKind maps a probe kind to its server governance operation code.
func ShortOpForKind(kind string) string {
	switch kind {
	case ProbeKindManufacturer:
		return OpManufacturer
	case ProbeKindModel:
		return OpModel
	default:
		return OpUnknown
	}
}

// OpDisplayName returns a localized human-readable label for a governance op.
func OpDisplayName(op string) string {
	switch op {
	case OpManufacturer:
		return core.Tr("厂商信息探测 (FINGERPRINT_MFR)", "Manufacturer Probe (FINGERPRINT_MFR)")
	case OpModel:
		return core.Tr("型号信息探测 (FINGERPRINT_MODEL)", "Model Probe (FINGERPRINT_MODEL)")
	default:
		return core.Tr("未公开/未知命令 (UNKNOWN)", "Undocumented/Unknown Command (UNKNOWN)")
	}
}

// KindDisplayName returns a localized human-readable label for a probe kind.
func KindDisplayName(kind string) string {
	switch kind {
	case ProbeKindManufacturer:
		return core.Tr("厂商 (Manufacturer)", "Manufacturer")
	case ProbeKindModel:
		return core.Tr("型号 (Model)", "Model")
	default:
		return core.Tr("未知/未公开", "Unknown/Undocumented")
	}
}

// EncodeFingerprintResponse builds a response compatible with cr3-fingerprint.nse's
// slicing rule `string.sub(resp, 7, -2)`.
//
// Compatibility convention (NOT byte-verified in cr3-fingerprint.nse):
//   - bytes [0:2]: big-endian uint16 payload length = 4 + len(cleanValue) + 1
//   - bytes [2:6]: 4-byte response header echoing probeBody
//   - bytes [6:len-1]: ASCII/UTF-8 value with embedded NUL bytes removed
//   - byte  [len-1]: trailing 0x00 terminator
func EncodeFingerprintResponse(probeBody []byte, value string, maxPayload int) ([]byte, error) {
	if len(probeBody) != OpaqueHeaderLen {
		return nil, fmt.Errorf(core.Tr("响应 4 字节头长度无效: %d", "Invalid 4-byte response header length: %d"), len(probeBody))
	}
	if maxPayload <= OpaqueHeaderLen+1 {
		maxPayload = DefaultMaxFrameBytes
	}
	clean := strings.ReplaceAll(value, "\x00", "")
	payloadLen := OpaqueHeaderLen + len(clean) + 1
	if payloadLen > maxPayload || payloadLen > 0xFFFF {
		return nil, fmt.Errorf(core.Tr("应答负载长度 %d 超过上限 %d 字节", "Response payload length %d exceeds limit %d bytes"), payloadLen, maxPayload)
	}
	out := make([]byte, LenPrefixBytes+payloadLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(payloadLen))
	copy(out[2:6], probeBody)
	copy(out[6:6+len(clean)], clean)
	out[len(out)-1] = 0x00
	return out, nil
}

// ReadFrame reads a single 2-byte big-endian length-prefixed frame from r.
func ReadFrame(r io.Reader, maxPayload int) ([]byte, error) {
	if maxPayload <= 0 || maxPayload > 0xFFFF {
		maxPayload = DefaultMaxFrameBytes
	}
	var hdr [LenPrefixBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	plen := int(binary.BigEndian.Uint16(hdr[:]))
	if plen == 0 {
		return nil, errors.New(core.Tr("帧长度前缀为 0（非法帧）", "Frame length prefix is 0 (invalid frame)"))
	}
	if plen > maxPayload {
		return nil, fmt.Errorf(core.Tr("帧长度 %d 超过上限 %d 字节", "Frame length %d exceeds max %d bytes"), plen, maxPayload)
	}
	frame := make([]byte, LenPrefixBytes+plen)
	copy(frame[0:2], hdr[:])
	if _, err := io.ReadFull(r, frame[2:]); err != nil {
		return nil, err
	}
	return frame, nil
}

// DecodeProbeRequest parses an incoming probe frame into a Frame struct.
func DecodeProbeRequest(raw []byte) *Frame {
	f := &Frame{
		Raw:  append([]byte(nil), raw...),
		Kind: ProbeKindUnknown,
		Op:   OpUnknown,
	}
	if len(raw) >= LenPrefixBytes {
		f.DeclaredLen = binary.BigEndian.Uint16(raw[0:2])
		f.Body = append([]byte(nil), raw[2:]...)
		f.LenMatches = int(f.DeclaredLen) == len(f.Body)
	}
	if len(raw) >= HeaderLen {
		f.Header4 = append([]byte(nil), raw[2:6]...)
	}
	if len(f.Body) == OpaqueHeaderLen && f.LenMatches {
		f.Kind, f.Op = ClassifyProbeBody(f.Body)
	}
	return f
}

// DecodeProbeResponse parses a fingerprint response frame using the exact
// slicing rule from cr3-fingerprint.nse: `string.sub(resp, 7, -2)`
// (Go equivalent: `raw[6 : len(raw)-1]`). Any 6-byte header is accepted.
func DecodeProbeResponse(raw []byte, expectedKind string) *Frame {
	f := &Frame{
		Raw:  append([]byte(nil), raw...),
		Kind: ProbeKindUnknown,
		Op:   OpUnknown,
	}
	if len(raw) >= LenPrefixBytes {
		f.DeclaredLen = binary.BigEndian.Uint16(raw[0:2])
		f.Body = append([]byte(nil), raw[2:]...)
		f.LenMatches = int(f.DeclaredLen) == len(f.Body)
	}
	if len(raw) >= HeaderLen {
		f.Header4 = append([]byte(nil), raw[2:6]...)
		f.Kind, f.Op = ClassifyProbeBody(f.Header4)
	}
	if f.Kind == ProbeKindUnknown && (expectedKind == ProbeKindManufacturer || expectedKind == ProbeKindModel) {
		f.Kind = expectedKind
		f.Op = ShortOpForKind(expectedKind)
	}
	if len(raw) >= MinResponseLen {
		f.Value = string(raw[HeaderLen : len(raw)-1])
		f.TrailingByte = raw[len(raw)-1]
		f.HasTrailingNull = f.TrailingByte == 0x00
		f.IsValidResponse = f.HasTrailingNull && f.LenMatches
	}
	return f
}

// SanitizeDisplayString renders non-printable control characters safely as '.'.
func SanitizeDisplayString(s string) string {
	if s == "" {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			sb.WriteByte('.')
		} else {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func limitBytes(b []byte, maxLen int) []byte {
	if maxLen <= 0 || len(b) <= maxLen {
		return b
	}
	return b[:maxLen]
}

func clampInt(v, lo, hi, fallback int) int {
	if v == 0 {
		return fallback
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
