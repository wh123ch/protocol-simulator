// Package ptp implements IEEE 1588-2008 / IEEE 1588-2019 PTPv2 Precision Time Protocol
// over UDP port 319 (Event) and UDP port 320 (General) in pure Go with zero external deps.
//
// NOTE: Timestamps use software time.Now().UTC() (OS scheduling jitter applies; not hardware PHC).
package ptp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "ptp"
	DefaultEventPort     = 319
	DefaultGeneralPort   = 320
	ServerConfigFileName = "ptp-server.json"
	PrimaryMulticastAddr = "224.0.1.129"
	PdelayMulticastAddr  = "224.0.0.107"

	HeaderSize             = 34
	SyncSize               = 44
	DelayReqSize           = 44
	FollowUpSize           = 44
	PdelayReqSize          = 54
	PdelayRespSize         = 54
	DelayRespSize          = 54
	PdelayRespFollowUpSize = 54
	AnnounceSize           = 64
	SignalingMinSize       = 44
	ManagementMinSize      = 48

	MajorVersionPTP2 uint8 = 2
	MinorVersion2008 uint8 = 0
	MinorVersion2019 uint8 = 1

	// PTPv2 messageType values (low 4 bits of header byte 0).
	MsgSync               uint8 = 0x0
	MsgDelayReq           uint8 = 0x1
	MsgPdelayReq          uint8 = 0x2
	MsgPdelayResp         uint8 = 0x3
	MsgFollowUp           uint8 = 0x8
	MsgDelayResp          uint8 = 0x9
	MsgPdelayRespFollowUp uint8 = 0xA
	MsgAnnounce           uint8 = 0xB
	MsgSignaling          uint8 = 0xC
	MsgManagement         uint8 = 0xD

	// Legacy PTPv1 controlField values (header byte 32).
	ControlSync       uint8 = 0x00
	ControlDelayReq   uint8 = 0x01
	ControlFollowUp   uint8 = 0x02
	ControlDelayResp  uint8 = 0x03
	ControlManagement uint8 = 0x04
	ControlOther      uint8 = 0x05

	// flagField bit masks (uint16 big-endian across header bytes 6..7).
	// High byte (flagField[0]):
	FlagAlternateMaster  uint16 = 0x0100
	FlagTwoStep          uint16 = 0x0200
	FlagUnicast          uint16 = 0x0400
	FlagProfileSpecific1 uint16 = 0x2000
	FlagProfileSpecific2 uint16 = 0x4000
	FlagSecurity         uint16 = 0x8000
	// Low byte (flagField[1]):
	FlagLeap61           uint16 = 0x0001
	FlagLeap59           uint16 = 0x0002
	FlagUtcOffsetValid   uint16 = 0x0004
	FlagPtpTimescale     uint16 = 0x0008
	FlagTimeTraceable    uint16 = 0x0010
	FlagFreqTraceable    uint16 = 0x0020
	FlagSyncUncertain    uint16 = 0x0040

	// Common timeSource enumerations (Announce byte 63).
	TimeSourceAtomicClock        uint8 = 0x10
	TimeSourceGPS                uint8 = 0x20
	TimeSourceTerrestrialRadio   uint8 = 0x30
	TimeSourcePTP                uint8 = 0x40
	TimeSourceNTP                uint8 = 0x50
	TimeSourceHandSet            uint8 = 0x60
	TimeSourceOther              uint8 = 0x90
	TimeSourceInternalOscillator uint8 = 0xA0

	// Common clockAccuracy enumerations (IEEE 1588-2008 Table 6 / 1588-2019).
	ClockAccuracyWithin25ns   uint8 = 0x20
	ClockAccuracyWithin100ns  uint8 = 0x21
	ClockAccuracyWithin250ns  uint8 = 0x22
	ClockAccuracyWithin1us    uint8 = 0x23
	ClockAccuracyWithin1ms    uint8 = 0x29
	ClockAccuracyWithin10ms   uint8 = 0x2B
	ClockAccuracyWithin100ms  uint8 = 0x2D
	ClockAccuracyUnknown      uint8 = 0xFE

	// Scaled nanoseconds multiplier (2^16 per 1 ns).
	CorrectionUnitPerNs int64 = 65536
	maxSeconds48              = (uint64(1) << 48) - 1
	nsPerSec            int64 = 1_000_000_000
	defaultLogUnknown   int8  = 0x7F
)

// Timestamp represents the IEEE 1588 10-byte wire Timestamp (48-bit seconds + 32-bit nanoseconds).
type Timestamp struct {
	Seconds     uint64 // lower 48 bits used on the wire
	Nanoseconds uint32 // 0..999_999_999
}

// IsZero reports whether the timestamp is unset (all zeroes).
func (ts Timestamp) IsZero() bool {
	return ts.Seconds == 0 && ts.Nanoseconds == 0
}

// TimeToTimestamp converts a UTC time.Time into an IEEE 1588 10-byte Timestamp.
func TimeToTimestamp(t time.Time) Timestamp {
	if t.IsZero() {
		return Timestamp{}
	}
	u := t.UTC()
	sec := u.Unix()
	if sec < 0 {
		return Timestamp{}
	}
	return Timestamp{
		Seconds:     uint64(sec) & maxSeconds48,
		Nanoseconds: uint32(u.Nanosecond()),
	}
}

// TimestampToTime converts an IEEE 1588 Timestamp back to UTC time.Time.
func TimestampToTime(ts Timestamp) time.Time {
	if ts.IsZero() {
		return time.Time{}
	}
	return time.Unix(int64(ts.Seconds&maxSeconds48), int64(ts.Nanoseconds)).UTC()
}

// FormatTimestamp renders a Timestamp as human-readable UTC RFC3339Nano.
func FormatTimestamp(ts Timestamp) string {
	if ts.IsZero() {
		return core.Tr("0 (未设置)", "0 (unset)")
	}
	return TimestampToTime(ts).Format(time.RFC3339Nano)
}

// FormatTimestampCompact renders "seconds.nanoseconds" without losing precision in JSON/JS.
func FormatTimestampCompact(ts Timestamp) string {
	return fmt.Sprintf("%d.%09d", ts.Seconds&maxSeconds48, ts.Nanoseconds)
}

// EncodeTimestamp writes a 10-byte big-endian Timestamp into dst (len >= 10).
func EncodeTimestamp(dst []byte, ts Timestamp) {
	sec := ts.Seconds & maxSeconds48
	binary.BigEndian.PutUint16(dst[0:2], uint16(sec>>32))
	binary.BigEndian.PutUint32(dst[2:6], uint32(sec))
	binary.BigEndian.PutUint32(dst[6:10], ts.Nanoseconds)
}

// DecodeTimestamp reads a 10-byte big-endian Timestamp from src (len >= 10).
func DecodeTimestamp(src []byte) Timestamp {
	msb := uint64(binary.BigEndian.Uint16(src[0:2]))
	lsb := uint64(binary.BigEndian.Uint32(src[2:6]))
	ns := binary.BigEndian.Uint32(src[6:10])
	return Timestamp{
		Seconds:     (msb << 32) | lsb,
		Nanoseconds: ns,
	}
}

// TimestampDiffNs returns (a - b) in signed int64 nanoseconds without losing precision
// to Unix-epoch magnitude. Returns an error only if the difference overflows int64 (~292 years).
func TimestampDiffNs(a, b Timestamp) int64 {
	dSec := int64(a.Seconds&maxSeconds48) - int64(b.Seconds&maxSeconds48)
	dNs := int64(a.Nanoseconds) - int64(b.Nanoseconds)
	// Clamp on extreme synthetic differences (> ~292 years).
	const maxSec = math.MaxInt64 / nsPerSec
	if dSec >= maxSec {
		return math.MaxInt64
	}
	if dSec <= -maxSec {
		return math.MinInt64
	}
	return dSec*nsPerSec + dNs
}

// CorrScaledToNs converts a PTP correctionField (2^-16 ns units) to integer nanoseconds (truncating toward 0).
func CorrScaledToNs(corr int64) int64 {
	return corr / CorrectionUnitPerNs
}

// NsToCorrScaled converts integer nanoseconds to PTP correctionField (2^-16 ns units).
func NsToCorrScaled(ns int64) int64 {
	return ns * CorrectionUnitPerNs
}

// FormatCorrection renders a correctionField in both nanoseconds and raw hex scaled format.
func FormatCorrection(corr int64) string {
	nsFloat := float64(corr) / float64(CorrectionUnitPerNs)
	return fmt.Sprintf("%.3f ns (raw=%d)", nsFloat, corr)
}

// CalcE2EOffsetDelay implements IEEE 1588-2008 §11.3.2 End-to-End offset & meanPathDelay in int64 ns.
// Sign convention matches IEEE 1588 / linuxptp: offsetFromMaster = slaveTime - masterTime
// (negative means master clock is ahead of slave clock).
func CalcE2EOffsetDelay(t1, t2, t3, t4 Timestamp, corrSync, corrFollowUp, corrDelayResp int64) (offsetNs, meanPathDelayNs int64) {
	corrMS := CorrScaledToNs(corrSync + corrFollowUp)
	corrSM := CorrScaledToNs(corrDelayResp)
	tMS := TimestampDiffNs(t2, t1) - corrMS
	tSM := TimestampDiffNs(t4, t3) - corrSM
	offsetNs = (tMS - tSM) / 2
	meanPathDelayNs = (tMS + tSM) / 2
	return offsetNs, meanPathDelayNs
}

// CalcP2PLinkDelay implements IEEE 1588-2008 §11.4.3 Peer-to-Peer meanLinkDelay in int64 ns.
// t1 = Pdelay_Req egress (requester), t2 = Pdelay_Req ingress (responder),
// t3 = Pdelay_Resp egress (responder), t4 = Pdelay_Resp ingress (requester).
// For 1-step P2P where responder puts (t3 - t2) into corrResp and t3 == t2 (or 0), pass t3 = t2.
func CalcP2PLinkDelay(t1, t2, t3, t4 Timestamp, corrResp, corrRespFollowUp int64) int64 {
	corr := CorrScaledToNs(corrResp + corrRespFollowUp)
	d41 := TimestampDiffNs(t4, t1)
	d32 := TimestampDiffNs(t3, t2)
	return (d41 - d32 - corr) / 2
}

// CalcP2POffset computes offsetFromMaster (slaveTime - masterTime) in P2P mode using Sync/Follow_Up and meanLinkDelay.
func CalcP2POffset(syncOrigin, syncIngress Timestamp, corrSync, corrFollowUp, meanLinkDelayNs int64) int64 {
	corr := CorrScaledToNs(corrSync + corrFollowUp)
	return TimestampDiffNs(syncIngress, syncOrigin) - corr - meanLinkDelayNs
}

// ClockIdentity is an 8-byte IEEE EUI-64 clock identifier.
type ClockIdentity [8]byte

// String formats ClockIdentity as colon-separated uppercase hex (e.g. "00:1B:1B:FF:FE:00:00:01").
func (c ClockIdentity) String() string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X:%02X:%02X",
		c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7])
}

// ParseClockIdentity parses an 8-byte ClockIdentity formatted with optional colons/hyphens/spaces.
func ParseClockIdentity(s string) (ClockIdentity, error) {
	var out ClockIdentity
	clean := strings.NewReplacer(":", "", "-", "", " ", "", ".", "", "0x", "", "0X", "").Replace(strings.TrimSpace(s))
	if len(clean) != 16 {
		return out, fmt.Errorf(core.Tr("ClockIdentity 必须为 8 字节 (16 个十六进制字符)，收到 %q", "ClockIdentity must be 8 bytes (16 hex chars), got %q"), s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf(core.Tr("无效 ClockIdentity HEX %q: %w", "invalid ClockIdentity HEX %q: %w"), s, err)
	}
	copy(out[:], b)
	return out, nil
}

// PortIdentity uniquely identifies a PTP port (8B ClockIdentity + 2B PortNumber).
type PortIdentity struct {
	ClockID    ClockIdentity
	PortNumber uint16
}

// String formats PortIdentity as "<ClockID>-<PortNumber>".
func (p PortIdentity) String() string {
	return fmt.Sprintf("%s-%d", p.ClockID.String(), p.PortNumber)
}

// ClockQuality encodes IEEE 1588 ClockQuality (4 bytes).
type ClockQuality struct {
	ClockClass              uint8
	ClockAccuracy           uint8
	OffsetScaledLogVariance uint16
}

// Header is the 34-byte PTPv2 common message header (big-endian on the wire).
type Header struct {
	TransportSpecific   uint8
	MessageType         uint8
	MinorVersionPTP     uint8
	VersionPTP          uint8
	MessageLength       uint16
	DomainNumber        uint8
	MinorSdoID          uint8
	Flags               uint16
	CorrectionField     int64 // scaled nanoseconds (2^-16 ns)
	MessageTypeSpecific uint32
	SourcePortIdentity  PortIdentity
	SequenceID          uint16
	ControlField        uint8
	LogMessageInterval  int8
}

// Message represents a decoded or outbound PTPv2 UDP payload.
type Message struct {
	Header Header

	// Timestamp field shared by Sync/Delay_Req/Announce (originTimestamp),
	// Follow_Up (preciseOriginTimestamp), Delay_Resp (receiveTimestamp),
	// Pdelay_Req (originTimestamp), Pdelay_Resp (requestReceiptTimestamp),
	// Pdelay_Resp_Follow_Up (responseOriginTimestamp).
	Timestamp Timestamp

	// RequestingPortIdentity used by Delay_Resp, Pdelay_Resp, Pdelay_Resp_Follow_Up.
	RequestingPortID PortIdentity

	// Announce message body (0xB).
	CurrentUtcOffset int16
	GMPriority1      uint8
	GMClockQuality   ClockQuality
	GMPriority2      uint8
	GMIdentity       ClockIdentity
	StepsRemoved     uint16
	TimeSource       uint8

	// Signaling (0xC) / Management (0xD) fields.
	TargetPortID         PortIdentity
	StartingBoundaryHops uint8
	BoundaryHops         uint8
	ActionField          uint8

	// Optional trailing TLV bytes (never exposed directly in JSON snapshots).
	Trailing []byte
}

// IsEventMessage reports whether msgType belongs on UDP Event port (319).
func IsEventMessage(msgType uint8) bool {
	return msgType <= MsgPdelayResp
}

// MsgTypeControlField returns the IEEE 1588 Table 23 controlField for msgType.
func MsgTypeControlField(msgType uint8) uint8 {
	switch msgType {
	case MsgSync:
		return ControlSync
	case MsgDelayReq:
		return ControlDelayReq
	case MsgFollowUp:
		return ControlFollowUp
	case MsgDelayResp:
		return ControlDelayResp
	case MsgManagement:
		return ControlManagement
	default:
		return ControlOther
	}
}

// ExpectedMinLength returns the minimum wire length (bytes) for a PTPv2 messageType.
func ExpectedMinLength(msgType uint8) int {
	switch msgType {
	case MsgSync, MsgDelayReq, MsgFollowUp:
		return SyncSize
	case MsgPdelayReq, MsgPdelayResp, MsgDelayResp, MsgPdelayRespFollowUp:
		return DelayRespSize
	case MsgAnnounce:
		return AnnounceSize
	case MsgSignaling:
		return SignalingMinSize
	case MsgManagement:
		return ManagementMinSize
	default:
		return HeaderSize
	}
}

// Encode serializes the PTPv2 message in big-endian network byte order,
// auto-computing MessageLength (and defaulting VersionPTP=2 and ControlField if unset).
func (m *Message) Encode() ([]byte, error) {
	h := m.Header
	if h.VersionPTP == 0 {
		h.VersionPTP = MajorVersionPTP2
	}
	if h.VersionPTP != MajorVersionPTP2 {
		return nil, fmt.Errorf(core.Tr("不支持的 PTP 版本: %d (仅支持 PTPv2)", "unsupported PTP version: %d (only PTPv2 supported)"), h.VersionPTP)
	}
	bodyLen := 0
	switch h.MessageType {
	case MsgSync, MsgDelayReq, MsgFollowUp:
		bodyLen = 10
	case MsgPdelayReq, MsgPdelayResp, MsgDelayResp, MsgPdelayRespFollowUp:
		bodyLen = 20
	case MsgAnnounce:
		bodyLen = 30
	case MsgSignaling:
		bodyLen = 10
	case MsgManagement:
		bodyLen = 14
	}
	totalLen := HeaderSize + bodyLen + len(m.Trailing)
	if totalLen > math.MaxUint16 {
		return nil, fmt.Errorf(core.Tr("PTP 报文长度 %d 超过 65535", "PTP message length %d exceeds 65535"), totalLen)
	}
	h.MessageLength = uint16(totalLen)
	if h.ControlField == 0 && h.MessageType != MsgSync {
		h.ControlField = MsgTypeControlField(h.MessageType)
	}

	out := make([]byte, totalLen)
	out[0] = ((h.TransportSpecific & 0x0F) << 4) | (h.MessageType & 0x0F)
	out[1] = ((h.MinorVersionPTP & 0x0F) << 4) | (h.VersionPTP & 0x0F)
	binary.BigEndian.PutUint16(out[2:4], h.MessageLength)
	out[4] = h.DomainNumber
	out[5] = h.MinorSdoID
	binary.BigEndian.PutUint16(out[6:8], h.Flags)
	binary.BigEndian.PutUint64(out[8:16], uint64(h.CorrectionField))
	binary.BigEndian.PutUint32(out[16:20], h.MessageTypeSpecific)
	copy(out[20:28], h.SourcePortIdentity.ClockID[:])
	binary.BigEndian.PutUint16(out[28:30], h.SourcePortIdentity.PortNumber)
	binary.BigEndian.PutUint16(out[30:32], h.SequenceID)
	out[32] = h.ControlField
	out[33] = byte(h.LogMessageInterval)

	switch h.MessageType {
	case MsgSync, MsgDelayReq, MsgFollowUp:
		EncodeTimestamp(out[34:44], m.Timestamp)
	case MsgPdelayReq:
		EncodeTimestamp(out[34:44], m.Timestamp)
		// bytes 44..53 are reserved (zero)
	case MsgPdelayResp, MsgDelayResp, MsgPdelayRespFollowUp:
		EncodeTimestamp(out[34:44], m.Timestamp)
		copy(out[44:52], m.RequestingPortID.ClockID[:])
		binary.BigEndian.PutUint16(out[52:54], m.RequestingPortID.PortNumber)
	case MsgAnnounce:
		EncodeTimestamp(out[34:44], m.Timestamp)
		binary.BigEndian.PutUint16(out[44:46], uint16(m.CurrentUtcOffset))
		out[46] = 0 // reserved
		out[47] = m.GMPriority1
		out[48] = m.GMClockQuality.ClockClass
		out[49] = m.GMClockQuality.ClockAccuracy
		binary.BigEndian.PutUint16(out[50:52], m.GMClockQuality.OffsetScaledLogVariance)
		out[52] = m.GMPriority2
		copy(out[53:61], m.GMIdentity[:])
		binary.BigEndian.PutUint16(out[61:63], m.StepsRemoved)
		out[63] = m.TimeSource
	case MsgSignaling:
		copy(out[34:42], m.TargetPortID.ClockID[:])
		binary.BigEndian.PutUint16(out[42:44], m.TargetPortID.PortNumber)
	case MsgManagement:
		copy(out[34:42], m.TargetPortID.ClockID[:])
		binary.BigEndian.PutUint16(out[42:44], m.TargetPortID.PortNumber)
		out[44] = m.StartingBoundaryHops
		out[45] = m.BoundaryHops
		out[46] = m.ActionField & 0x0F
		out[47] = 0
	}

	if len(m.Trailing) > 0 {
		copy(out[HeaderSize+bodyLen:], m.Trailing)
	}
	return out, nil
}

// Decode parses raw UDP bytes into a PTPv2 Message with strict header/length/version validation.
func Decode(raw []byte) (Message, error) {
	if len(raw) < HeaderSize {
		return Message{}, fmt.Errorf(core.Tr("PTP 报文过短: %d 字节 (通用报文头需至少 %d 字节)", "PTP message too short: %d bytes (common header requires at least %d bytes)"), len(raw), HeaderSize)
	}
	h := Header{
		TransportSpecific:   (raw[0] >> 4) & 0x0F,
		MessageType:         raw[0] & 0x0F,
		MinorVersionPTP:     (raw[1] >> 4) & 0x0F,
		VersionPTP:          raw[1] & 0x0F,
		MessageLength:       binary.BigEndian.Uint16(raw[2:4]),
		DomainNumber:        raw[4],
		MinorSdoID:          raw[5],
		Flags:               binary.BigEndian.Uint16(raw[6:8]),
		CorrectionField:     int64(binary.BigEndian.Uint64(raw[8:16])),
		MessageTypeSpecific: binary.BigEndian.Uint32(raw[16:20]),
		SourcePortIdentity: PortIdentity{
			PortNumber: binary.BigEndian.Uint16(raw[28:30]),
		},
		SequenceID:         binary.BigEndian.Uint16(raw[30:32]),
		ControlField:       raw[32],
		LogMessageInterval: int8(raw[33]),
	}
	copy(h.SourcePortIdentity.ClockID[:], raw[20:28])

	if h.VersionPTP != MajorVersionPTP2 {
		return Message{Header: h}, fmt.Errorf(core.Tr("versionPTP 无效: %d (仅支持 PTPv2 = 2)", "invalid versionPTP: %d (only PTPv2 = 2 supported)"), h.VersionPTP)
	}
	if int(h.MessageLength) < HeaderSize {
		return Message{Header: h}, fmt.Errorf(core.Tr("messageLength 非法: %d (< %d)", "invalid messageLength: %d (< %d)"), h.MessageLength, HeaderSize)
	}
	if int(h.MessageLength) > len(raw) {
		return Message{Header: h}, fmt.Errorf(core.Tr("messageLength=%d 超出实际UDP载荷 %d 字节", "messageLength=%d exceeds UDP payload length %d"), h.MessageLength, len(raw))
	}
	minLen := ExpectedMinLength(h.MessageType)
	if int(h.MessageLength) < minLen {
		return Message{Header: h}, fmt.Errorf(core.Tr("%s 报文长度过短: %d < %d", "%s message too short: %d < %d"), MsgTypeShortName(h.MessageType), h.MessageLength, minLen)
	}

	payload := raw[:int(h.MessageLength)]
	m := Message{Header: h}
	bodyEnd := HeaderSize

	switch h.MessageType {
	case MsgSync, MsgDelayReq, MsgFollowUp:
		m.Timestamp = DecodeTimestamp(payload[34:44])
		bodyEnd = 44
	case MsgPdelayReq:
		m.Timestamp = DecodeTimestamp(payload[34:44])
		bodyEnd = 54
	case MsgPdelayResp, MsgDelayResp, MsgPdelayRespFollowUp:
		m.Timestamp = DecodeTimestamp(payload[34:44])
		copy(m.RequestingPortID.ClockID[:], payload[44:52])
		m.RequestingPortID.PortNumber = binary.BigEndian.Uint16(payload[52:54])
		bodyEnd = 54
	case MsgAnnounce:
		m.Timestamp = DecodeTimestamp(payload[34:44])
		m.CurrentUtcOffset = int16(binary.BigEndian.Uint16(payload[44:46]))
		m.GMPriority1 = payload[47]
		m.GMClockQuality = ClockQuality{
			ClockClass:              payload[48],
			ClockAccuracy:           payload[49],
			OffsetScaledLogVariance: binary.BigEndian.Uint16(payload[50:52]),
		}
		m.GMPriority2 = payload[52]
		copy(m.GMIdentity[:], payload[53:61])
		m.StepsRemoved = binary.BigEndian.Uint16(payload[61:63])
		m.TimeSource = payload[63]
		bodyEnd = 64
	case MsgSignaling:
		copy(m.TargetPortID.ClockID[:], payload[34:42])
		m.TargetPortID.PortNumber = binary.BigEndian.Uint16(payload[42:44])
		bodyEnd = 44
	case MsgManagement:
		copy(m.TargetPortID.ClockID[:], payload[34:42])
		m.TargetPortID.PortNumber = binary.BigEndian.Uint16(payload[42:44])
		m.StartingBoundaryHops = payload[44]
		m.BoundaryHops = payload[45]
		m.ActionField = payload[46] & 0x0F
		bodyEnd = 48
	}

	if bodyEnd < len(payload) {
		m.Trailing = append([]byte(nil), payload[bodyEnd:]...)
	}
	if m.Timestamp.Nanoseconds >= uint32(nsPerSec) &&
		(h.MessageType == MsgSync || h.MessageType == MsgDelayReq || h.MessageType == MsgFollowUp ||
			h.MessageType == MsgDelayResp || h.MessageType == MsgPdelayReq ||
			h.MessageType == MsgPdelayResp || h.MessageType == MsgPdelayRespFollowUp || h.MessageType == MsgAnnounce) {
		return m, errors.New(core.Tr("时间戳 nanoseconds 超出 0..999999999 范围", "timestamp nanoseconds exceeds 0..999999999 range"))
	}
	return m, nil
}

// MsgTypeShortName returns a concise FC label for FrameLog.
func MsgTypeShortName(t uint8) string {
	switch t {
	case MsgSync:
		return "SYNC"
	case MsgDelayReq:
		return "DELAY_REQ"
	case MsgPdelayReq:
		return "PDELAY_REQ"
	case MsgPdelayResp:
		return "PDELAY_RESP"
	case MsgFollowUp:
		return "FOLLOW_UP"
	case MsgDelayResp:
		return "DELAY_RESP"
	case MsgPdelayRespFollowUp:
		return "PDELAY_FUP"
	case MsgAnnounce:
		return "ANNOUNCE"
	case MsgSignaling:
		return "SIGNALING"
	case MsgManagement:
		return "MANAGEMENT"
	default:
		return fmt.Sprintf("TYPE_0x%X", t)
	}
}

// MsgTypeName returns a localized human-readable message type name.
func MsgTypeName(t uint8) string {
	switch t {
	case MsgSync:
		return core.Tr("Sync (0x0 同步事件)", "Sync (0x0 Event)")
	case MsgDelayReq:
		return core.Tr("Delay_Req (0x1 端到端延时请求)", "Delay_Req (0x1 E2E Delay Request)")
	case MsgPdelayReq:
		return core.Tr("Pdelay_Req (0x2 对等延时请求)", "Pdelay_Req (0x2 Peer Delay Request)")
	case MsgPdelayResp:
		return core.Tr("Pdelay_Resp (0x3 对等延时应答)", "Pdelay_Resp (0x3 Peer Delay Response)")
	case MsgFollowUp:
		return core.Tr("Follow_Up (0x8 同步跟进)", "Follow_Up (0x8 General)")
	case MsgDelayResp:
		return core.Tr("Delay_Resp (0x9 端到端延时应答)", "Delay_Resp (0x9 E2E Delay Response)")
	case MsgPdelayRespFollowUp:
		return core.Tr("Pdelay_Resp_Follow_Up (0xA 对等延时跟进)", "Pdelay_Resp_Follow_Up (0xA Peer Delay Follow-Up)")
	case MsgAnnounce:
		return core.Tr("Announce (0xB 主时钟通告)", "Announce (0xB GM Announce)")
	case MsgSignaling:
		return core.Tr("Signaling (0xC 信令)", "Signaling (0xC)")
	case MsgManagement:
		return core.Tr("Management (0xD 管理)", "Management (0xD)")
	default:
		return fmt.Sprintf(core.Tr("未知/保留 (0x%X)", "Unknown/Reserved (0x%X)"), t)
	}
}

// ControlFieldName returns the localized name of header.controlField.
func ControlFieldName(c uint8) string {
	switch c {
	case ControlSync:
		return "Sync (0x00)"
	case ControlDelayReq:
		return "Delay_Req (0x01)"
	case ControlFollowUp:
		return "Follow_Up (0x02)"
	case ControlDelayResp:
		return "Delay_Resp (0x03)"
	case ControlManagement:
		return "Management (0x04)"
	case ControlOther:
		return core.Tr("其他 Other (0x05)", "Other (0x05)")
	default:
		return fmt.Sprintf(core.Tr("保留 (0x%02X)", "Reserved (0x%02X)"), c)
	}
}

// FormatFlags formats active PTPv2 flagField bits.
func FormatFlags(flags uint16) string {
	var parts []string
	if flags&FlagAlternateMaster != 0 {
		parts = append(parts, "ALT_MASTER")
	}
	if flags&FlagTwoStep != 0 {
		parts = append(parts, "TWO_STEP")
	}
	if flags&FlagUnicast != 0 {
		parts = append(parts, "UNICAST")
	}
	if flags&FlagProfileSpecific1 != 0 {
		parts = append(parts, "SPEC1")
	}
	if flags&FlagProfileSpecific2 != 0 {
		parts = append(parts, "SPEC2")
	}
	if flags&FlagSecurity != 0 {
		parts = append(parts, "SECURITY")
	}
	if flags&FlagLeap61 != 0 {
		parts = append(parts, "LI61")
	}
	if flags&FlagLeap59 != 0 {
		parts = append(parts, "LI59")
	}
	if flags&FlagUtcOffsetValid != 0 {
		parts = append(parts, "UTC_VALID")
	}
	if flags&FlagPtpTimescale != 0 {
		parts = append(parts, "PTP_SCALE")
	}
	if flags&FlagTimeTraceable != 0 {
		parts = append(parts, "TIME_TRC")
	}
	if flags&FlagFreqTraceable != 0 {
		parts = append(parts, "FREQ_TRC")
	}
	if flags&FlagSyncUncertain != 0 {
		parts = append(parts, "SYNC_UNCERT")
	}
	if len(parts) == 0 {
		return core.Tr("无", "none")
	}
	return strings.Join(parts, "|")
}

// ClockAccuracyName returns a localized description of IEEE 1588 clockAccuracy.
func ClockAccuracyName(a uint8) string {
	switch a {
	case 0x17:
		return "≤1 ps"
	case 0x18:
		return "≤2.5 ps"
	case 0x19:
		return "≤10 ps"
	case 0x1A:
		return "≤25 ps"
	case 0x1B:
		return "≤100 ps"
	case 0x1C:
		return "≤250 ps"
	case 0x1D:
		return "≤1 ns"
	case 0x1E:
		return "≤2.5 ns"
	case 0x1F:
		return "≤10 ns"
	case 0x20:
		return "≤25 ns"
	case 0x21:
		return "≤100 ns"
	case 0x22:
		return "≤250 ns"
	case 0x23:
		return "≤1 µs"
	case 0x24:
		return "≤2.5 µs"
	case 0x25:
		return "≤10 µs"
	case 0x26:
		return "≤25 µs"
	case 0x27:
		return "≤100 µs"
	case 0x28:
		return "≤250 µs"
	case 0x29:
		return "≤1 ms"
	case 0x2A:
		return "≤2.5 ms"
	case 0x2B:
		return "≤10 ms"
	case 0x2C:
		return "≤25 ms"
	case 0x2D:
		return "≤100 ms"
	case 0x2E:
		return "≤250 ms"
	case 0x2F:
		return "≤1 s"
	case 0x30:
		return "≤10 s"
	case 0x31:
		return ">10 s"
	case 0xFE:
		return core.Tr("未知 (0xFE)", "Unknown (0xFE)")
	default:
		return fmt.Sprintf("0x%02X", a)
	}
}

// TimeSourceName returns a localized description of IEEE 1588 timeSource.
func TimeSourceName(ts uint8) string {
	switch ts {
	case TimeSourceAtomicClock:
		return core.Tr("原子钟 ATOMIC_CLOCK", "ATOMIC_CLOCK")
	case TimeSourceGPS:
		return core.Tr("GPS 卫星 GPS", "GPS")
	case TimeSourceTerrestrialRadio:
		return core.Tr("地面无线电 TERRESTRIAL_RADIO", "TERRESTRIAL_RADIO")
	case 0x39:
		return core.Tr("串口时间码 SERIAL_TIME_CODE", "SERIAL_TIME_CODE")
	case TimeSourcePTP:
		return "PTP"
	case TimeSourceNTP:
		return "NTP"
	case TimeSourceHandSet:
		return core.Tr("人工设定 HAND_SET", "HAND_SET")
	case TimeSourceOther:
		return core.Tr("其他 OTHER", "OTHER")
	case TimeSourceInternalOscillator:
		return core.Tr("内部晶振 INTERNAL_OSCILLATOR", "INTERNAL_OSCILLATOR")
	default:
		return fmt.Sprintf("0x%02X", ts)
	}
}

// FormatLogInterval renders logMessageInterval (int8) to readable duration.
func FormatLogInterval(v int8) string {
	if v == defaultLogUnknown {
		return core.Tr("0x7F (默认/不适用)", "0x7F (default/n/a)")
	}
	sec := math.Exp2(float64(v))
	if sec >= 1 {
		return fmt.Sprintf("2^%d = %.3g s", v, sec)
	}
	return fmt.Sprintf("2^%d = %.3f ms", v, sec*1000.0)
}

// IntervalMsToLog2 converts milliseconds to the nearest int8 log2(seconds) exponent.
func IntervalMsToLog2(ms int) int8 {
	if ms <= 0 {
		return defaultLogUnknown
	}
	exp := math.Round(math.Log2(float64(ms) / 1000.0))
	if exp < -128 {
		exp = -128
	}
	if exp > 127 {
		exp = 127
	}
	return int8(exp)
}
