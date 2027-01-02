// Package bfd implements Bidirectional Forwarding Detection (BFD, RFC 5880 / 5881 / 5883)
// over UDP (3784 single-hop, 3785 echo, 4784 multi-hop) in pure Go with zero external dependencies.
package bfd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "bfd"
	DefaultPort          = 3784 // RFC 5881 §4 single-hop control
	DefaultEchoPort      = 3785 // RFC 5881 §4 echo (note §8 typo "3875")
	DefaultMultihopPort  = 4784 // RFC 5883 §5 multi-hop control
	ServerConfigFileName = "bfd-server.json"

	SessionModeSingleHop = "single-hop"
	SessionModeMultiHop  = "multi-hop"

	Version1          uint8 = 1
	HeaderSize              = 24 // Mandatory section (RFC 5880 §4.1)
	MinAuthPacketSize       = 26 // Mandatory + Auth Type + Auth Len

	// Diagnostic codes (RFC 5880 §4.1 & §8, 5 bits).
	DiagNone                      uint8 = 0
	DiagControlDetectionExpired   uint8 = 1
	DiagEchoFailed                uint8 = 2
	DiagNeighborSignaledDown      uint8 = 3
	DiagForwardingPlaneReset      uint8 = 4
	DiagPathDown                  uint8 = 5
	DiagConcatenatedPathDown      uint8 = 6
	DiagAdminDown                 uint8 = 7
	DiagReverseConcatenatedDown   uint8 = 8

	// Session states (RFC 5880 §4.1, 2 bits).
	StateAdminDown uint8 = 0
	StateDown      uint8 = 1
	StateInit      uint8 = 2
	StateUp        uint8 = 3

	// Flag bits in byte 1 (bits 5..0, below Sta in bits 7..6).
	FlagP uint8 = 0x20 // Poll
	FlagF uint8 = 0x10 // Final
	FlagC uint8 = 0x08 // Control Plane Independent
	FlagA uint8 = 0x04 // Authentication Present
	FlagD uint8 = 0x02 // Demand
	FlagM uint8 = 0x01 // Multipoint (MUST be 0)

	// Authentication Types (RFC 5880 §4.1 & §8).
	AuthNone               uint8 = 0
	AuthSimplePassword     uint8 = 1
	AuthKeyedMD5           uint8 = 2
	AuthMeticulousKeyedMD5 uint8 = 3
	AuthKeyedSHA1          uint8 = 4
	AuthMeticulousSHA1     uint8 = 5

	// Echo payload marker (RFC 5880 §5 leaves payload format local to sender).
	EchoPayloadSize = 20
)

var echoMagic = [4]byte{'B', 'F', 'D', 'E'}

// AuthSection represents the optional BFD Authentication Section (RFC 5880 §4.2-4.4).
// Secret fields carry json:"-" so raw credentials never serialize through JSON views.
type AuthSection struct {
	Type     uint8  `json:"type"`
	Length   uint8  `json:"length"`
	KeyID    uint8  `json:"keyId"`
	Sequence uint32 `json:"sequence,omitempty"`
	Password string `json:"-"`
	Digest   []byte `json:"-"`
	RawData  []byte `json:"-"`
}

// ControlPacket represents a BFD Control packet (RFC 5880 §4.1).
type ControlPacket struct {
	Version             uint8
	Diag                uint8
	State               uint8
	Poll                bool
	Final               bool
	ControlPlaneIndep   bool
	AuthPresent         bool
	Demand              bool
	Multipoint          bool
	DetectMult          uint8
	Length              uint8
	MyDiscr             uint32
	YourDiscr           uint32
	DesiredMinTxUs      uint32
	RequiredMinRxUs     uint32
	RequiredMinEchoRxUs uint32
	Auth                *AuthSection
	WireLen             int // Original encapsulating UDP payload size when decoded
}

// FlagsByte encodes P/F/C/A/D/M bits into the lower 6 bits of header byte 1.
func (p ControlPacket) FlagsByte() uint8 {
	var b uint8
	if p.Poll {
		b |= FlagP
	}
	if p.Final {
		b |= FlagF
	}
	if p.ControlPlaneIndep {
		b |= FlagC
	}
	if p.AuthPresent {
		b |= FlagA
	}
	if p.Demand {
		b |= FlagD
	}
	if p.Multipoint {
		b |= FlagM
	}
	return b
}

// Encode serializes a BFD Control packet into network byte order (big-endian).
func (p ControlPacket) Encode() ([]byte, error) {
	if p.Version > 7 {
		return nil, fmt.Errorf(core.Tr("无效 BFD 版本号: %d (范围 0..7)", "invalid BFD version: %d (range 0..7)"), p.Version)
	}
	if p.Diag > 31 {
		return nil, fmt.Errorf(core.Tr("无效 Diag 诊断码: %d (范围 0..31)", "invalid Diag code: %d (range 0..31)"), p.Diag)
	}
	if p.State > 3 {
		return nil, fmt.Errorf(core.Tr("无效 Sta 状态值: %d (范围 0..3)", "invalid Sta value: %d (range 0..3)"), p.State)
	}

	var authBytes []byte
	authPresent := p.AuthPresent
	if p.Auth != nil && p.Auth.Type != AuthNone {
		authPresent = true
		switch p.Auth.Type {
		case AuthSimplePassword:
			pw := []byte(p.Auth.Password)
			if len(pw) == 0 && len(p.Auth.RawData) > 0 {
				pw = p.Auth.RawData
			}
			if len(pw) < 1 || len(pw) > 16 {
				return nil, fmt.Errorf(core.Tr("Simple Password 长度必须为 1..16 字节，当前 %d 字节", "Simple Password length must be 1..16 bytes, got %d"), len(pw))
			}
			authLen := 3 + len(pw)
			authBytes = make([]byte, authLen)
			authBytes[0] = AuthSimplePassword
			authBytes[1] = uint8(authLen)
			authBytes[2] = p.Auth.KeyID
			copy(authBytes[3:], pw)
		case AuthKeyedMD5, AuthMeticulousKeyedMD5:
			if len(p.Auth.Digest) != 16 {
				return nil, fmt.Errorf(core.Tr("MD5 认证摘要必须为 16 字节，当前 %d 字节", "MD5 auth digest must be 16 bytes, got %d"), len(p.Auth.Digest))
			}
			authBytes = make([]byte, 24)
			authBytes[0] = p.Auth.Type
			authBytes[1] = 24
			authBytes[2] = p.Auth.KeyID
			authBytes[3] = 0
			binary.BigEndian.PutUint32(authBytes[4:8], p.Auth.Sequence)
			copy(authBytes[8:24], p.Auth.Digest)
		case AuthKeyedSHA1, AuthMeticulousSHA1:
			if len(p.Auth.Digest) != 20 {
				return nil, fmt.Errorf(core.Tr("SHA1 认证摘要必须为 20 字节，当前 %d 字节", "SHA1 auth digest must be 20 bytes, got %d"), len(p.Auth.Digest))
			}
			authBytes = make([]byte, 28)
			authBytes[0] = p.Auth.Type
			authBytes[1] = 28
			authBytes[2] = p.Auth.KeyID
			authBytes[3] = 0
			binary.BigEndian.PutUint32(authBytes[4:8], p.Auth.Sequence)
			copy(authBytes[8:28], p.Auth.Digest)
		default:
			if len(p.Auth.RawData) == 0 {
				return nil, fmt.Errorf(core.Tr("不支持的 BFD 认证类型: %d", "unsupported BFD auth type: %d"), p.Auth.Type)
			}
			authLen := 2 + len(p.Auth.RawData)
			if authLen > 255 {
				return nil, fmt.Errorf(core.Tr("认证节长度超出 255 字节: %d", "auth section length exceeds 255 bytes: %d"), authLen)
			}
			authBytes = make([]byte, authLen)
			authBytes[0] = p.Auth.Type
			authBytes[1] = uint8(authLen)
			copy(authBytes[2:], p.Auth.RawData)
		}
	}

	totalLen := HeaderSize + len(authBytes)
	if totalLen > 255 {
		return nil, fmt.Errorf(core.Tr("BFD 报文总长度 %d 超过单字节 Length 上限 255", "BFD packet length %d exceeds 1-byte Length max 255"), totalLen)
	}
	pktLen := uint8(totalLen)
	if p.Length != 0 {
		pktLen = p.Length
	}

	p.AuthPresent = authPresent
	buf := make([]byte, totalLen)
	buf[0] = (p.Version << 5) | (p.Diag & 0x1F)
	buf[1] = (p.State << 6) | p.FlagsByte()
	buf[2] = p.DetectMult
	buf[3] = pktLen
	binary.BigEndian.PutUint32(buf[4:8], p.MyDiscr)
	binary.BigEndian.PutUint32(buf[8:12], p.YourDiscr)
	binary.BigEndian.PutUint32(buf[12:16], p.DesiredMinTxUs)
	binary.BigEndian.PutUint32(buf[16:20], p.RequiredMinRxUs)
	binary.BigEndian.PutUint32(buf[20:24], p.RequiredMinEchoRxUs)
	if len(authBytes) > 0 {
		copy(buf[HeaderSize:], authBytes)
	}
	return buf, nil
}

// DecodeControlPacket parses the 24-byte header and optional Authentication Section.
// RFC 5880 §6.8.6 semantic discard checks are performed by ValidateControlPacket so
// callers (including fields.go) can inspect malformed headers without losing field details.
func DecodeControlPacket(raw []byte) (ControlPacket, error) {
	if len(raw) < HeaderSize {
		return ControlPacket{}, fmt.Errorf(core.Tr("BFD 控制报文过短: %d 字节 (标准头部需至少 %d 字节)", "BFD control packet too short: %d bytes (header requires at least %d bytes)"), len(raw), HeaderSize)
	}
	p := ControlPacket{
		Version:             (raw[0] >> 5) & 0x07,
		Diag:                raw[0] & 0x1F,
		State:               (raw[1] >> 6) & 0x03,
		Poll:                (raw[1] & FlagP) != 0,
		Final:               (raw[1] & FlagF) != 0,
		ControlPlaneIndep:   (raw[1] & FlagC) != 0,
		AuthPresent:         (raw[1] & FlagA) != 0,
		Demand:              (raw[1] & FlagD) != 0,
		Multipoint:          (raw[1] & FlagM) != 0,
		DetectMult:          raw[2],
		Length:              raw[3],
		MyDiscr:             binary.BigEndian.Uint32(raw[4:8]),
		YourDiscr:           binary.BigEndian.Uint32(raw[8:12]),
		DesiredMinTxUs:      binary.BigEndian.Uint32(raw[12:16]),
		RequiredMinRxUs:     binary.BigEndian.Uint32(raw[16:20]),
		RequiredMinEchoRxUs: binary.BigEndian.Uint32(raw[20:24]),
		WireLen:             len(raw),
	}

	if p.AuthPresent {
		if len(raw) < MinAuthPacketSize {
			return p, fmt.Errorf(core.Tr("A=1 但报文仅 %d 字节 (最小认证报文需 %d 字节)", "A=1 but packet is only %d bytes (minimum authenticated packet is %d bytes)"), len(raw), MinAuthPacketSize)
		}
		authType := raw[24]
		authLen := int(raw[25])
		end := HeaderSize + authLen
		if authLen < 2 || end > len(raw) {
			return p, fmt.Errorf(core.Tr("认证节长度非法: AuthLen=%d (剩余 %d 字节)", "invalid auth section length: AuthLen=%d (remaining %d bytes)"), authLen, len(raw)-HeaderSize)
		}
		sec := &AuthSection{
			Type:   authType,
			Length: uint8(authLen),
		}
		switch authType {
		case AuthSimplePassword:
			if authLen < 4 || authLen > 19 {
				return p, fmt.Errorf(core.Tr("Simple Password AuthLen=%d 超出 RFC 5880 §6.7.2 范围 (4..19)", "Simple Password AuthLen=%d out of RFC 5880 §6.7.2 range (4..19)"), authLen)
			}
			sec.KeyID = raw[26]
			pw := make([]byte, authLen-3)
			copy(pw, raw[27:end])
			sec.Password = string(pw)
			sec.RawData = pw
		case AuthKeyedMD5, AuthMeticulousKeyedMD5:
			if authLen != 24 {
				return p, fmt.Errorf(core.Tr("MD5 认证 AuthLen=%d 应为 24 (RFC 5880 §4.3)", "MD5 auth AuthLen=%d must be 24 (RFC 5880 §4.3)"), authLen)
			}
			sec.KeyID = raw[26]
			sec.Sequence = binary.BigEndian.Uint32(raw[28:32])
			sec.Digest = append([]byte(nil), raw[32:48]...)
		case AuthKeyedSHA1, AuthMeticulousSHA1:
			if authLen != 28 {
				return p, fmt.Errorf(core.Tr("SHA1 认证 AuthLen=%d 应为 28 (RFC 5880 §4.4)", "SHA1 auth AuthLen=%d must be 28 (RFC 5880 §4.4)"), authLen)
			}
			sec.KeyID = raw[26]
			sec.Sequence = binary.BigEndian.Uint32(raw[28:32])
			sec.Digest = append([]byte(nil), raw[32:52]...)
		default:
			if authLen > 2 {
				sec.KeyID = raw[26]
				sec.RawData = append([]byte(nil), raw[26:end]...)
			}
		}
		p.Auth = sec
	}
	return p, nil
}

// ValidateControlPacket checks the mandatory RFC 5880 §6.8.6 header discard rules.
// Returns (reasonCode, localizedMessage) when the packet must be discarded.
func ValidateControlPacket(p ControlPacket, wireLen int) (string, string) {
	if p.Version != Version1 {
		return "bad_version", fmt.Sprintf(core.Tr("BFD 版本号错误: Vers=%d (RFC 5880 仅定义版本 1)", "invalid BFD version: Vers=%d (RFC 5880 defines version 1)"), p.Version)
	}
	minLen := uint8(HeaderSize)
	if p.AuthPresent {
		minLen = MinAuthPacketSize
	}
	if p.Length < minLen {
		return "short_length", fmt.Sprintf(core.Tr("Length 字段过小: %d < %d (A=%v)", "Length too small: %d < %d (A=%v)"), p.Length, minLen, p.AuthPresent)
	}
	if int(p.Length) > wireLen {
		return "length_overflow", fmt.Sprintf(core.Tr("Length=%d 大于 UDP 载荷长度 %d", "Length=%d exceeds UDP payload length %d"), p.Length, wireLen)
	}
	if p.DetectMult == 0 {
		return "zero_detect_mult", core.Tr("Detect Mult 不能为 0 (RFC 5880 §6.8.6)", "Detect Mult must be nonzero (RFC 5880 §6.8.6)")
	}
	if p.Multipoint {
		return "multipoint_set", core.Tr("Multipoint (M) 位必须为 0 (RFC 5880 §6.8.6)", "Multipoint (M) bit must be 0 (RFC 5880 §6.8.6)")
	}
	if p.MyDiscr == 0 {
		return "zero_my_discr", core.Tr("My Discriminator 不能为 0 (RFC 5880 §6.8.6)", "My Discriminator must be nonzero (RFC 5880 §6.8.6)")
	}
	if p.YourDiscr == 0 && p.State != StateDown && p.State != StateAdminDown {
		return "unexpected_zero_your_discr", fmt.Sprintf(core.Tr("Your Discriminator 为 0 但状态为 %s (RFC 5880 §6.8.6 仅允许 Down/AdminDown)", "Your Discriminator is 0 with state %s (RFC 5880 §6.8.6 allows only Down/AdminDown)"), StateShort(p.State))
	}
	if p.Poll && p.Final {
		return "both_p_and_f", core.Tr("Poll (P) 与 Final (F) 位不能同时置 1 (RFC 5880 §6.5)", "Poll (P) and Final (F) bits must not both be set (RFC 5880 §6.5)")
	}
	return "", ""
}

// EchoPacket represents a structured simulator payload carried over UDP port 3785.
type EchoPacket struct {
	Discr    uint32
	Seq      uint32
	SentNano int64
}

// EncodeEchoPacket builds a 20-byte BFD Echo packet payload.
func EncodeEchoPacket(e EchoPacket) []byte {
	b := make([]byte, EchoPayloadSize)
	copy(b[0:4], echoMagic[:])
	binary.BigEndian.PutUint32(b[4:8], e.Discr)
	binary.BigEndian.PutUint32(b[8:12], e.Seq)
	binary.BigEndian.PutUint64(b[12:20], uint64(e.SentNano))
	return b
}

// DecodeEchoPacket checks whether raw carries the structured "BFDE" echo header.
func DecodeEchoPacket(raw []byte) (EchoPacket, bool) {
	if len(raw) < EchoPayloadSize || !bytes.Equal(raw[0:4], echoMagic[:]) {
		return EchoPacket{}, false
	}
	return EchoPacket{
		Discr:    binary.BigEndian.Uint32(raw[4:8]),
		Seq:      binary.BigEndian.Uint32(raw[8:12]),
		SentNano: int64(binary.BigEndian.Uint64(raw[12:20])),
	}, true
}

// StateShort returns the canonical RFC state token.
func StateShort(sta uint8) string {
	switch sta {
	case StateAdminDown:
		return "AdminDown"
	case StateDown:
		return "Down"
	case StateInit:
		return "Init"
	case StateUp:
		return "Up"
	default:
		return fmt.Sprintf("Unknown(%d)", sta)
	}
}

// StateName returns a localized human-readable label for a BFD session state.
func StateName(sta uint8) string {
	switch sta {
	case StateAdminDown:
		return core.Tr("AdminDown (管理关闭)", "AdminDown (Administratively Down)")
	case StateDown:
		return core.Tr("Down (断开)", "Down")
	case StateInit:
		return core.Tr("Init (初始化)", "Init")
	case StateUp:
		return core.Tr("Up (在线)", "Up")
	default:
		return fmt.Sprintf(core.Tr("未知 (%d)", "Unknown (%d)"), sta)
	}
}

// DiagShort returns a short ASCII diagnostic label.
func DiagShort(diag uint8) string {
	switch diag {
	case DiagNone:
		return "NoDiag"
	case DiagControlDetectionExpired:
		return "DetectExpired"
	case DiagEchoFailed:
		return "EchoFailed"
	case DiagNeighborSignaledDown:
		return "NeighborDown"
	case DiagForwardingPlaneReset:
		return "FwdPlaneReset"
	case DiagPathDown:
		return "PathDown"
	case DiagConcatenatedPathDown:
		return "ConcatPathDown"
	case DiagAdminDown:
		return "AdminDown"
	case DiagReverseConcatenatedDown:
		return "RevConcatPathDown"
	default:
		return fmt.Sprintf("Reserved(%d)", diag)
	}
}

// DiagName returns the localized RFC 5880 §4.1 diagnostic code explanation.
func DiagName(diag uint8) string {
	switch diag {
	case DiagNone:
		return core.Tr("0 - 无诊断 (No Diagnostic)", "0 - No Diagnostic")
	case DiagControlDetectionExpired:
		return core.Tr("1 - 控制检测超时 (Control Detection Time Expired)", "1 - Control Detection Time Expired")
	case DiagEchoFailed:
		return core.Tr("2 - Echo 功能失败 (Echo Function Failed)", "2 - Echo Function Failed")
	case DiagNeighborSignaledDown:
		return core.Tr("3 - 对端通知会话断开 (Neighbor Signaled Session Down)", "3 - Neighbor Signaled Session Down")
	case DiagForwardingPlaneReset:
		return core.Tr("4 - 转发面复位 (Forwarding Plane Reset)", "4 - Forwarding Plane Reset")
	case DiagPathDown:
		return core.Tr("5 - 路径断开 (Path Down)", "5 - Path Down")
	case DiagConcatenatedPathDown:
		return core.Tr("6 - 级联路径断开 (Concatenated Path Down)", "6 - Concatenated Path Down")
	case DiagAdminDown:
		return core.Tr("7 - 管理性关闭 (Administratively Down)", "7 - Administratively Down")
	case DiagReverseConcatenatedDown:
		return core.Tr("8 - 反向级联路径断开 (Reverse Concatenated Path Down)", "8 - Reverse Concatenated Path Down")
	default:
		return fmt.Sprintf(core.Tr("%d - 保留诊断码 (Reserved)", "%d - Reserved"), diag)
	}
}

// AuthTypeName returns the localized RFC 5880 §4.1 authentication type name.
func AuthTypeName(t uint8) string {
	switch t {
	case AuthNone:
		return core.Tr("0 - 无认证 (None)", "0 - None")
	case AuthSimplePassword:
		return core.Tr("1 - 简单密码 (Simple Password)", "1 - Simple Password")
	case AuthKeyedMD5:
		return core.Tr("2 - Keyed MD5", "2 - Keyed MD5")
	case AuthMeticulousKeyedMD5:
		return core.Tr("3 - Meticulous Keyed MD5", "3 - Meticulous Keyed MD5")
	case AuthKeyedSHA1:
		return core.Tr("4 - Keyed SHA1", "4 - Keyed SHA1")
	case AuthMeticulousSHA1:
		return core.Tr("5 - Meticulous Keyed SHA1", "5 - Meticulous Keyed SHA1")
	default:
		return fmt.Sprintf(core.Tr("%d - 保留 (Reserved)", "%d - Reserved"), t)
	}
}

// FlagsSummary renders active P/F/C/A/D/M bits compactly.
func FlagsSummary(p ControlPacket) string {
	var parts []string
	if p.Poll {
		parts = append(parts, "P")
	}
	if p.Final {
		parts = append(parts, "F")
	}
	if p.ControlPlaneIndep {
		parts = append(parts, "C")
	}
	if p.AuthPresent {
		parts = append(parts, "A")
	}
	if p.Demand {
		parts = append(parts, "D")
	}
	if p.Multipoint {
		parts = append(parts, "M")
	}
	if len(parts) == 0 {
		return "-"
	}
	return joinStrings(parts, ",")
}

func joinStrings(parts []string, sep string) string {
	var b bytes.Buffer
	for i, s := range parts {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(s)
	}
	return b.String()
}

// FormatIntervalUs renders a microsecond interval concisely.
func FormatIntervalUs(us uint32) string {
	if us == 0 {
		return core.Tr("0 µs (禁止周期发送)", "0 µs (no periodic TX)")
	}
	d := time.Duration(us) * time.Microsecond
	if us%1_000_000 == 0 {
		return fmt.Sprintf("%d µs (%ds)", us, us/1_000_000)
	}
	if us%1000 == 0 {
		return fmt.Sprintf("%d µs (%dms)", us, us/1000)
	}
	return fmt.Sprintf("%d µs (%s)", us, d.String())
}

// DefaultPortForMode returns 3784 for single-hop and 4784 for multi-hop.
func DefaultPortForMode(mode string) int {
	if mode == SessionModeMultiHop {
		return DefaultMultihopPort
	}
	return DefaultPort
}
