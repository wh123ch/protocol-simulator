// Package diameter implements the Diameter Base Protocol (RFC 6733),
// core NASREQ AAR/AAA subset (RFC 7155), and Credit-Control CCR/CCA
// (RFC 8506 / RFC 4006) over plaintext TCP (default port 3868).
package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "diameter"
	DefaultPort          = 3868
	ServerConfigFileName = "diameter-server.json"

	HeaderSize             = 20
	ProtocolVersion  uint8 = 1
	DefaultMaxMsgLen       = 1024 * 1024 // 1 MiB safety cap

	// Command Flags (RFC 6733 §3)
	FlagRequest    uint8 = 0x80 // R bit
	FlagProxiable  uint8 = 0x40 // P bit
	FlagError      uint8 = 0x20 // E bit
	FlagRetransmit uint8 = 0x10 // T bit
	FlagReserved   uint8 = 0x0F // r bits

	// AVP Flags (RFC 6733 §4.1)
	AVPFlagVendor    uint8 = 0x80 // V bit
	AVPFlagMandatory uint8 = 0x40 // M bit
	AVPFlagProtected uint8 = 0x20 // P bit

	// Application-IDs
	AppIDCommon        uint32 = 0
	AppIDNASREQ        uint32 = 1
	AppIDAccounting    uint32 = 3
	AppIDCreditControl uint32 = 4
	AppIDRelay         uint32 = 0xFFFFFFFF

	// Core Command Codes (RFC 6733 §3.1, RFC 7155, RFC 8506 §3)
	CmdCER uint32 = 257 // Capabilities-Exchange
	CmdRAR uint32 = 258 // Re-Auth
	CmdAAR uint32 = 265 // AA (NASREQ)
	CmdACR uint32 = 271 // Accounting
	CmdCCR uint32 = 272 // Credit-Control
	CmdASR uint32 = 274 // Abort-Session
	CmdSTR uint32 = 275 // Session-Termination
	CmdDWR uint32 = 280 // Device-Watchdog
	CmdDPR uint32 = 282 // Disconnect-Peer

	// Standard AVP Codes (RFC 6733 §4.5, RFC 2865, RFC 8506 §8)
	AVPUserName               uint32 = 1
	AVPUserPassword           uint32 = 2 // Sensitive: always redacted in logs/RawHex
	AVPClass                  uint32 = 25
	AVPSessionTimeout         uint32 = 27
	AVPAcctSessionId          uint32 = 44
	AVPEventTimestamp         uint32 = 55
	AVPHostIPAddress          uint32 = 257
	AVPAuthApplicationId      uint32 = 258
	AVPAcctApplicationId      uint32 = 259
	AVPVendorSpecificAppId    uint32 = 260
	AVPSessionId              uint32 = 263
	AVPOriginHost             uint32 = 264
	AVPSupportedVendorId      uint32 = 265
	AVPVendorId               uint32 = 266
	AVPFirmwareRevision       uint32 = 267
	AVPResultCode             uint32 = 268
	AVPProductName            uint32 = 269
	AVPDisconnectCause        uint32 = 273
	AVPAuthRequestType        uint32 = 274
	AVPAuthSessionState       uint32 = 277
	AVPOriginStateId          uint32 = 278
	AVPFailedAVP              uint32 = 279
	AVPErrorMessage           uint32 = 281
	AVPRouteRecord            uint32 = 282
	AVPDestinationRealm       uint32 = 283
	AVPProxyInfo              uint32 = 284
	AVPRedirectHost           uint32 = 292
	AVPDestinationHost        uint32 = 293
	AVPErrorReportingHost     uint32 = 294
	AVPTerminationCause       uint32 = 295
	AVPOriginRealm            uint32 = 296
	AVPExperimentalResult     uint32 = 297
	AVPExperimentalResultCode uint32 = 298
	AVPInbandSecurityId       uint32 = 299

	// Credit-Control AVP Codes (RFC 8506 §8)
	AVPCCInputOctets           uint32 = 412
	AVPCCMoney                 uint32 = 413
	AVPCCOutputOctets          uint32 = 414
	AVPCCRequestNumber         uint32 = 415
	AVPCCRequestType           uint32 = 416
	AVPCCServiceSpecificUnits  uint32 = 417
	AVPCCSessionFailover       uint32 = 418
	AVPCCTime                  uint32 = 420
	AVPCCTotalOctets           uint32 = 421
	AVPFinalUnitIndication     uint32 = 430
	AVPGrantedServiceUnit      uint32 = 431
	AVPRatingGroup             uint32 = 432
	AVPRequestedAction         uint32 = 436
	AVPRequestedServiceUnit    uint32 = 437
	AVPServiceIdentifier       uint32 = 439
	AVPSubscriptionId          uint32 = 443
	AVPSubscriptionIdData      uint32 = 444
	AVPUsedServiceUnit         uint32 = 446
	AVPValidityTime            uint32 = 448
	AVPFinalUnitAction         uint32 = 449
	AVPSubscriptionIdType      uint32 = 450
	AVPMultipleServicesInd     uint32 = 455
	AVPMultipleServicesCC      uint32 = 456
	AVPServiceContextId        uint32 = 461

	// Result-Code values (RFC 6733 §7.1, RFC 8506 §9)
	ResultMultiRoundAuth            uint32 = 1001
	ResultSuccess                   uint32 = 2001
	ResultLimitedSuccess            uint32 = 2002
	ResultCommandUnsupported        uint32 = 3001
	ResultUnableToDeliver           uint32 = 3002
	ResultRealmNotServed            uint32 = 3003
	ResultTooBusy                   uint32 = 3004
	ResultLoopDetected              uint32 = 3005
	ResultRedirectIndication        uint32 = 3006
	ResultApplicationUnsupported    uint32 = 3007
	ResultInvalidHdrBits            uint32 = 3008
	ResultInvalidAVPBits            uint32 = 3009
	ResultUnknownPeer               uint32 = 3010
	ResultAuthenticationRejected    uint32 = 4001
	ResultOutOfSpace                uint32 = 4002
	ResultElectionLost              uint32 = 4003
	ResultEndUserServiceDenied      uint32 = 4010
	ResultCCNotApplicable           uint32 = 4011
	ResultCreditLimitReached        uint32 = 4012
	ResultAVPUnsupported            uint32 = 5001
	ResultUnknownSessionId          uint32 = 5002
	ResultAuthorizationRejected     uint32 = 5003
	ResultInvalidAVPValue           uint32 = 5004
	ResultMissingAVP                uint32 = 5005
	ResultResourcesExceeded         uint32 = 5006
	ResultContradictingAVPs         uint32 = 5007
	ResultAVPNotAllowed             uint32 = 5008
	ResultAVPOccursTooManyTimes     uint32 = 5009
	ResultNoCommonApplication       uint32 = 5010
	ResultUnsupportedVersion        uint32 = 5011
	ResultUnableToComply            uint32 = 5012
	ResultInvalidBitInHeader        uint32 = 5013
	ResultInvalidAVPLength          uint32 = 5014
	ResultInvalidMessageLength      uint32 = 5015
	ResultInvalidAVPBitCombo        uint32 = 5016
	ResultNoCommonSecurity          uint32 = 5017
	ResultUserUnknown               uint32 = 5030
	ResultRatingFailed              uint32 = 5031

	// Disconnect-Cause values (RFC 6733 §5.4.3)
	DisconnectRebooting        uint32 = 0
	DisconnectBusy             uint32 = 1
	DisconnectDoNotWantToTalk  uint32 = 2

	// Termination-Cause values (RFC 6733 §8.15 / IANA)
	TermLogout             uint32 = 1
	TermServiceNotProvided uint32 = 2
	TermBadAnswer          uint32 = 3
	TermAdministrative     uint32 = 4
	TermLinkBroken         uint32 = 5
	TermAuthExpired        uint32 = 6
	TermUserMoved          uint32 = 7
	TermSessionTimeout     uint32 = 8

	// CC-Request-Type values (RFC 8506 §8.3)
	CCReqInitial     uint32 = 1
	CCReqUpdate      uint32 = 2
	CCReqTermination uint32 = 3
	CCReqEvent       uint32 = 4

	// Subscription-Id-Type values (RFC 8506 §8.47)
	SubTypeE164    uint32 = 0
	SubTypeIMSI    uint32 = 1
	SubTypeSIPURI  uint32 = 2
	SubTypeNAI     uint32 = 3
	SubTypePrivate uint32 = 4

	// Final-Unit-Action values (RFC 8506 §8.35)
	FinalUnitTerminate      uint32 = 0
	FinalUnitRedirect       uint32 = 1
	FinalUnitRestrictAccess uint32 = 2

	// IANA Address Family Numbers used in Address AVP (RFC 6733 §4.3.1)
	AddrFamilyIPv4 uint16 = 1
	AddrFamilyIPv6 uint16 = 2

	// Seconds between 1900-01-01 (NTP epoch) and 1970-01-01 (Unix epoch).
	ntpEpochOffset int64 = 2208988800
)

// FrameError reports a wire-level framing or header validation error with captured raw bytes.
type FrameError struct {
	Raw     []byte
	Message string
}

func (e *FrameError) Error() string { return e.Message }

// AVP represents a single decoded or outgoing Diameter Attribute-Value Pair.
// Note: Do not expose AVP directly in JSON/Wails view structs; use AVPView instead.
type AVP struct {
	Code     uint32
	Flags    uint8
	VendorID uint32 // Present on wire when Flags&AVPFlagVendor != 0
	Data     []byte
}

// Header represents the fixed 20-byte Diameter header.
type Header struct {
	Version       uint8
	MessageLength uint32 // Populated automatically on Encode; 24-bit BE on wire
	Flags         uint8
	CommandCode   uint32 // 24-bit BE on wire
	ApplicationID uint32
	HopByHopID    uint32
	EndToEndID    uint32
}

// Message represents a complete Diameter frame (20-byte header + AVPs).
type Message struct {
	Header Header
	AVPs   []AVP
}

// AVPView is a JSON-safe decoded AVP representation for Wails/UI (zero raw []byte).
type AVPView struct {
	Code      uint32    `json:"code"`
	Name      string    `json:"name"`
	Flags     uint8     `json:"flags"`
	FlagText  string    `json:"flagText"`
	VendorID  uint32    `json:"vendorId,omitempty"`
	Length    uint32    `json:"length"`
	DataType  string    `json:"dataType"`
	Value     string    `json:"value"`
	ValueHex  string    `json:"valueHex,omitempty"`
	Redacted  bool      `json:"redacted,omitempty"`
	Children  []AVPView `json:"children,omitempty"`
}

// AVPInput is a JSON-safe AVP specification accepted from the UI client builder.
type AVPInput struct {
	Code      uint32 `json:"code"`
	VendorID  uint32 `json:"vendorId"`
	Mandatory bool   `json:"mandatory"`
	DataType  string `json:"dataType"` // utf8 | uint32 | int32 | uint64 | address | hex | octets
	Value     string `json:"value"`
}

func pad4(n int) int {
	return (4 - (n % 4)) % 4
}

func getUint24BE(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}

func putUint24BE(b []byte, v uint32) {
	b[0] = byte(v >> 16)
	b[1] = byte(v >> 8)
	b[2] = byte(v)
}

// NewAVP constructs an AVP with optional Mandatory and Vendor-ID flags.
func NewAVP(code uint32, flags uint8, vendorID uint32, data []byte) AVP {
	if vendorID != 0 {
		flags |= AVPFlagVendor
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return AVP{Code: code, Flags: flags, VendorID: vendorID, Data: cp}
}

func NewStringAVP(code uint32, mandatory bool, s string) AVP {
	var flags uint8
	if mandatory {
		flags |= AVPFlagMandatory
	}
	return NewAVP(code, flags, 0, []byte(s))
}

func NewUint32AVP(code uint32, mandatory bool, v uint32) AVP {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	var flags uint8
	if mandatory {
		flags |= AVPFlagMandatory
	}
	return NewAVP(code, flags, 0, b[:])
}

func NewInt32AVP(code uint32, mandatory bool, v int32) AVP {
	return NewUint32AVP(code, mandatory, uint32(v))
}

func NewUint64AVP(code uint32, mandatory bool, v uint64) AVP {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	var flags uint8
	if mandatory {
		flags |= AVPFlagMandatory
	}
	return NewAVP(code, flags, 0, b[:])
}

func NewTimeAVP(code uint32, mandatory bool, t time.Time) AVP {
	secs := uint32(t.UTC().Unix() + ntpEpochOffset)
	return NewUint32AVP(code, mandatory, secs)
}

// EncodeAddress encodes an IPv4 or IPv6 string as a Diameter Address AVP value (RFC 6733 §4.3.1).
func EncodeAddress(ipStr string) ([]byte, error) {
	s := strings.TrimSpace(ipStr)
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf(core.Tr("无效 IP 地址: %q", "invalid IP address: %q"), ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		out := make([]byte, 6)
		binary.BigEndian.PutUint16(out[0:2], AddrFamilyIPv4)
		copy(out[2:6], v4)
		return out, nil
	}
	v6 := ip.To16()
	out := make([]byte, 18)
	binary.BigEndian.PutUint16(out[0:2], AddrFamilyIPv6)
	copy(out[2:18], v6)
	return out, nil
}

// DecodeAddress decodes a Diameter Address AVP value into a string.
func DecodeAddress(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New(core.Tr("Address AVP 长度不足 2 字节", "Address AVP shorter than 2 bytes"))
	}
	fam := binary.BigEndian.Uint16(data[0:2])
	switch fam {
	case AddrFamilyIPv4:
		if len(data) != 6 {
			return "", fmt.Errorf(core.Tr("IPv4 Address AVP 长度应为 6 字节，实际 %d", "IPv4 Address AVP expected 6 bytes, got %d"), len(data))
		}
		return net.IP(data[2:6]).String(), nil
	case AddrFamilyIPv6:
		if len(data) != 18 {
			return "", fmt.Errorf(core.Tr("IPv6 Address AVP 长度应为 18 字节，实际 %d", "IPv6 Address AVP expected 18 bytes, got %d"), len(data))
		}
		return net.IP(data[2:18]).String(), nil
	default:
		return "", fmt.Errorf(core.Tr("未知 Address 地址族: %d", "unknown Address family: %d"), fam)
	}
}

func NewAddressAVP(code uint32, mandatory bool, ipStr string) (AVP, error) {
	b, err := EncodeAddress(ipStr)
	if err != nil {
		return AVP{}, err
	}
	var flags uint8
	if mandatory {
		flags |= AVPFlagMandatory
	}
	return NewAVP(code, flags, 0, b), nil
}

// EncodeAVPs serializes AVPs sequentially with 32-bit zero padding.
func EncodeAVPs(avps []AVP) ([]byte, error) {
	var out []byte
	for _, a := range avps {
		encoded, err := a.Encode()
		if err != nil {
			return nil, err
		}
		out = append(out, encoded...)
	}
	return out, nil
}

// Encode serializes a single AVP including optional Vendor-ID and 0..3 padding bytes.
func (a AVP) Encode() ([]byte, error) {
	hdrLen := 8
	flags := a.Flags
	if flags&AVPFlagVendor != 0 || a.VendorID != 0 {
		flags |= AVPFlagVendor
		hdrLen = 12
	}
	avpLen := hdrLen + len(a.Data)
	if avpLen > 0x00FFFFFF {
		return nil, fmt.Errorf(core.Tr("AVP %d 长度 %d 超出 24 位上限", "AVP %d length %d exceeds 24-bit limit"), a.Code, avpLen)
	}
	total := avpLen + pad4(avpLen)
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[0:4], a.Code)
	buf[4] = flags
	putUint24BE(buf[5:8], uint32(avpLen))
	if hdrLen == 12 {
		binary.BigEndian.PutUint32(buf[8:12], a.VendorID)
	}
	copy(buf[hdrLen:], a.Data)
	return buf, nil
}

// NewGroupedAVP constructs a Grouped AVP from child AVPs.
func NewGroupedAVP(code uint32, mandatory bool, children ...AVP) (AVP, error) {
	raw, err := EncodeAVPs(children)
	if err != nil {
		return AVP{}, err
	}
	var flags uint8
	if mandatory {
		flags |= AVPFlagMandatory
	}
	return NewAVP(code, flags, 0, raw), nil
}

// DecodeAVPs parses padded AVPs from a byte slice.
func DecodeAVPs(data []byte) ([]AVP, error) {
	var out []AVP
	off := 0
	for off < len(data) {
		if len(data)-off < 8 {
			return nil, fmt.Errorf(core.Tr("AVP 报头截断 (偏移 %d, 剩余 %dB)", "AVP header truncated (offset %d, remaining %dB)"), off, len(data)-off)
		}
		code := binary.BigEndian.Uint32(data[off : off+4])
		flags := data[off+4]
		avpLen := int(getUint24BE(data[off+5 : off+8]))
		hdrLen := 8
		if flags&AVPFlagVendor != 0 {
			hdrLen = 12
		}
		if avpLen < hdrLen {
			return nil, fmt.Errorf(core.Tr("AVP %d 长度 %d 小于报头长度 %d", "AVP %d length %d smaller than header length %d"), code, avpLen, hdrLen)
		}
		paddedLen := avpLen + pad4(avpLen)
		if off+avpLen > len(data) {
			return nil, fmt.Errorf(core.Tr("AVP %d 数据越界 (声明 %dB, 剩余 %dB)", "AVP %d overflows buffer (declared %dB, remaining %dB)"), code, avpLen, len(data)-off)
		}
		if off+paddedLen > len(data) {
			return nil, fmt.Errorf(core.Tr("AVP %d 缺少 4 字节对齐填充 (需 %dB, 剩余 %dB)", "AVP %d missing 4-byte alignment padding (need %dB, remaining %dB)"), code, paddedLen, len(data)-off)
		}
		var vendorID uint32
		if hdrLen == 12 {
			vendorID = binary.BigEndian.Uint32(data[off+8 : off+12])
		}
		val := make([]byte, avpLen-hdrLen)
		copy(val, data[off+hdrLen:off+avpLen])
		out = append(out, AVP{
			Code:     code,
			Flags:    flags,
			VendorID: vendorID,
			Data:     val,
		})
		off += paddedLen
	}
	return out, nil
}

// Encode serializes the full Diameter message (20-byte header + padded AVPs).
func (m Message) Encode() ([]byte, error) {
	if m.Header.CommandCode > 0x00FFFFFF {
		return nil, fmt.Errorf(core.Tr("Command Code %d 超出 24 位上限", "Command Code %d exceeds 24-bit limit"), m.Header.CommandCode)
	}
	ver := m.Header.Version
	if ver == 0 {
		ver = ProtocolVersion
	}
	body, err := EncodeAVPs(m.AVPs)
	if err != nil {
		return nil, err
	}
	total := HeaderSize + len(body)
	if total > 0x00FFFFFF {
		return nil, fmt.Errorf(core.Tr("Diameter 报文总长 %d 超出 24 位上限", "Diameter message length %d exceeds 24-bit limit"), total)
	}
	buf := make([]byte, total)
	buf[0] = ver
	putUint24BE(buf[1:4], uint32(total))
	buf[4] = m.Header.Flags
	putUint24BE(buf[5:8], m.Header.CommandCode)
	binary.BigEndian.PutUint32(buf[8:12], m.Header.ApplicationID)
	binary.BigEndian.PutUint32(buf[12:16], m.Header.HopByHopID)
	binary.BigEndian.PutUint32(buf[16:20], m.Header.EndToEndID)
	copy(buf[HeaderSize:], body)
	return buf, nil
}

// DecodeHeader parses the fixed 20-byte Diameter header without validating body contents.
func DecodeHeader(raw []byte) (Header, error) {
	if len(raw) < HeaderSize {
		return Header{}, &FrameError{
			Raw:     append([]byte(nil), raw...),
			Message: fmt.Sprintf(core.Tr("Diameter 报头过短 (%dB < 20B)", "Diameter header too short (%dB < 20B)"), len(raw)),
		}
	}
	return Header{
		Version:       raw[0],
		MessageLength: getUint24BE(raw[1:4]),
		Flags:         raw[4],
		CommandCode:   getUint24BE(raw[5:8]),
		ApplicationID: binary.BigEndian.Uint32(raw[8:12]),
		HopByHopID:    binary.BigEndian.Uint32(raw[12:16]),
		EndToEndID:    binary.BigEndian.Uint32(raw[16:20]),
	}, nil
}

// DecodeMessage parses a full Diameter wire message.
func DecodeMessage(raw []byte) (Message, error) {
	hdr, err := DecodeHeader(raw)
	if err != nil {
		return Message{}, err
	}
	if hdr.Version != ProtocolVersion {
		return Message{Header: hdr}, &FrameError{
			Raw:     append([]byte(nil), raw...),
			Message: fmt.Sprintf(core.Tr("不支持的 Diameter 版本: %d (期望 1)", "Unsupported Diameter version: %d (expected 1)"), hdr.Version),
		}
	}
	if hdr.MessageLength < HeaderSize {
		return Message{Header: hdr}, &FrameError{
			Raw:     append([]byte(nil), raw...),
			Message: fmt.Sprintf(core.Tr("Diameter Message Length 非法: %d (< 20)", "Invalid Diameter Message Length: %d (< 20)"), hdr.MessageLength),
		}
	}
	if hdr.MessageLength%4 != 0 {
		return Message{Header: hdr}, &FrameError{
			Raw:     append([]byte(nil), raw...),
			Message: fmt.Sprintf(core.Tr("Diameter Message Length=%d 未按 4 字节对齐", "Diameter Message Length=%d is not 4-byte aligned"), hdr.MessageLength),
		}
	}
	if int(hdr.MessageLength) > len(raw) {
		return Message{Header: hdr}, &FrameError{
			Raw:     append([]byte(nil), raw...),
			Message: fmt.Sprintf(core.Tr("Diameter 报文截断 (声明 %dB > 实收 %dB)", "Diameter message truncated (declared %dB > got %dB)"), hdr.MessageLength, len(raw)),
		}
	}
	avps, err := DecodeAVPs(raw[HeaderSize:hdr.MessageLength])
	if err != nil {
		return Message{Header: hdr}, &FrameError{
			Raw:     append([]byte(nil), raw[:hdr.MessageLength]...),
			Message: err.Error(),
		}
	}
	return Message{Header: hdr, AVPs: avps}, nil
}

// ReadMessage reads exactly one Diameter message from a TCP stream using io.ReadFull.
// Handles coalesced frames and arbitrary byte-by-byte fragmentation cleanly.
func ReadMessage(r io.Reader, maxLen int) (Message, []byte, error) {
	if maxLen <= HeaderSize {
		maxLen = DefaultMaxMsgLen
	}
	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return Message{}, nil, err
	}
	hdr, _ := DecodeHeader(hdrBuf[:])
	if hdr.Version != ProtocolVersion {
		return Message{Header: hdr}, hdrBuf[:], &FrameError{
			Raw:     append([]byte(nil), hdrBuf[:]...),
			Message: fmt.Sprintf(core.Tr("不支持的 Diameter 版本: %d (期望 1)", "Unsupported Diameter version: %d (expected 1)"), hdr.Version),
		}
	}
	if hdr.MessageLength < HeaderSize {
		return Message{Header: hdr}, hdrBuf[:], &FrameError{
			Raw:     append([]byte(nil), hdrBuf[:]...),
			Message: fmt.Sprintf(core.Tr("Diameter Message Length=%d 非法 (< 20)", "Invalid Diameter Message Length=%d (< 20)"), hdr.MessageLength),
		}
	}
	if hdr.MessageLength%4 != 0 {
		return Message{Header: hdr}, hdrBuf[:], &FrameError{
			Raw:     append([]byte(nil), hdrBuf[:]...),
			Message: fmt.Sprintf(core.Tr("Diameter Message Length=%d 未按 4 字节对齐", "Diameter Message Length=%d is not 4-byte aligned"), hdr.MessageLength),
		}
	}
	if int(hdr.MessageLength) > maxLen {
		return Message{Header: hdr}, hdrBuf[:], &FrameError{
			Raw:     append([]byte(nil), hdrBuf[:]...),
			Message: fmt.Sprintf(core.Tr("Diameter 报文长度 %d 超出上限 %dB", "Diameter message length %d exceeds limit %dB"), hdr.MessageLength, maxLen),
		}
	}
	raw := make([]byte, hdr.MessageLength)
	copy(raw[:HeaderSize], hdrBuf[:])
	if hdr.MessageLength > HeaderSize {
		if _, err := io.ReadFull(r, raw[HeaderSize:]); err != nil {
			return Message{Header: hdr}, raw, err
		}
	}
	avps, err := DecodeAVPs(raw[HeaderSize:])
	if err != nil {
		return Message{Header: hdr}, raw, &FrameError{Raw: raw, Message: err.Error()}
	}
	return Message{Header: hdr, AVPs: avps}, raw, nil
}

// --- Message AVP helpers ---

func (m Message) IsRequest() bool { return m.Header.Flags&FlagRequest != 0 }
func (m Message) IsError() bool   { return m.Header.Flags&FlagError != 0 }

func (m Message) GetAVP(code uint32) (AVP, bool) {
	for _, a := range m.AVPs {
		if a.VendorID == 0 && a.Code == code {
			return a, true
		}
	}
	return AVP{}, false
}

func (m Message) GetAVPs(code uint32) []AVP {
	var out []AVP
	for _, a := range m.AVPs {
		if a.VendorID == 0 && a.Code == code {
			out = append(out, a)
		}
	}
	return out
}

func (m Message) GetString(code uint32) (string, bool) {
	a, ok := m.GetAVP(code)
	if !ok {
		return "", false
	}
	return string(a.Data), true
}

func (m Message) GetUint32(code uint32) (uint32, bool) {
	a, ok := m.GetAVP(code)
	if !ok || len(a.Data) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(a.Data), true
}

func (m Message) GetUint64(code uint32) (uint64, bool) {
	a, ok := m.GetAVP(code)
	if !ok || len(a.Data) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(a.Data), true
}

func (m Message) GetUint32All(code uint32) []uint32 {
	var out []uint32
	for _, a := range m.GetAVPs(code) {
		if len(a.Data) == 4 {
			out = append(out, binary.BigEndian.Uint32(a.Data))
		}
	}
	return out
}

func (m Message) GetGrouped(code uint32) ([]AVP, bool) {
	a, ok := m.GetAVP(code)
	if !ok {
		return nil, false
	}
	kids, err := DecodeAVPs(a.Data)
	if err != nil {
		return nil, false
	}
	return kids, true
}

// GetSubscriptionID returns the first Subscription-Id's (type, data) pair.
func (m Message) GetSubscriptionID() (uint32, string, bool) {
	kids, ok := m.GetGrouped(AVPSubscriptionId)
	if !ok {
		return 0, "", false
	}
	var subType uint32
	var subData string
	var hasData bool
	for _, k := range kids {
		if k.VendorID == 0 && k.Code == AVPSubscriptionIdType && len(k.Data) == 4 {
			subType = binary.BigEndian.Uint32(k.Data)
		}
		if k.VendorID == 0 && k.Code == AVPSubscriptionIdData {
			subData = string(k.Data)
			hasData = true
		}
	}
	if !hasData {
		return 0, "", false
	}
	return subType, subData, true
}

// GetServiceUnits reads CC-Total-Octets and CC-Time from a grouped Service-Unit AVP.
func (m Message) GetServiceUnits(groupedCode uint32) (octets uint64, secs uint32, present bool) {
	kids, ok := m.GetGrouped(groupedCode)
	if !ok {
		return 0, 0, false
	}
	present = true
	var inOct, outOct uint64
	var hasTotal bool
	for _, k := range kids {
		if k.VendorID != 0 {
			continue
		}
		switch k.Code {
		case AVPCCTotalOctets:
			if len(k.Data) == 8 {
				octets = binary.BigEndian.Uint64(k.Data)
				hasTotal = true
			}
		case AVPCCInputOctets:
			if len(k.Data) == 8 {
				inOct = binary.BigEndian.Uint64(k.Data)
			}
		case AVPCCOutputOctets:
			if len(k.Data) == 8 {
				outOct = binary.BigEndian.Uint64(k.Data)
			}
		case AVPCCTime:
			if len(k.Data) == 4 {
				secs = binary.BigEndian.Uint32(k.Data)
			}
		}
	}
	if !hasTotal && (inOct > 0 || outOct > 0) {
		octets = inOct + outOct
	}
	return octets, secs, present
}

// BuildAVPFromInput converts a UI AVPInput specification into a wire AVP.
func BuildAVPFromInput(in AVPInput) (AVP, error) {
	if in.Code == 0 {
		return AVP{}, errors.New(core.Tr("AVP Code 不能为 0", "AVP Code cannot be 0"))
	}
	var flags uint8
	if in.Mandatory {
		flags |= AVPFlagMandatory
	}
	if in.VendorID != 0 {
		flags |= AVPFlagVendor
	}
	dt := strings.ToLower(strings.TrimSpace(in.DataType))
	switch dt {
	case "", "utf8", "string", "diamident":
		return NewAVP(in.Code, flags, in.VendorID, []byte(in.Value)), nil
	case "uint32", "enum", "enumerated":
		var v uint32
		if _, err := fmt.Sscanf(strings.TrimSpace(in.Value), "%d", &v); err != nil {
			return AVP{}, fmt.Errorf(core.Tr("AVP %d 无效 uint32 值: %q", "AVP %d invalid uint32 value: %q"), in.Code, in.Value)
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return NewAVP(in.Code, flags, in.VendorID, b[:]), nil
	case "int32":
		var v int32
		if _, err := fmt.Sscanf(strings.TrimSpace(in.Value), "%d", &v); err != nil {
			return AVP{}, fmt.Errorf(core.Tr("AVP %d 无效 int32 值: %q", "AVP %d invalid int32 value: %q"), in.Code, in.Value)
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return NewAVP(in.Code, flags, in.VendorID, b[:]), nil
	case "uint64":
		var v uint64
		if _, err := fmt.Sscanf(strings.TrimSpace(in.Value), "%d", &v); err != nil {
			return AVP{}, fmt.Errorf(core.Tr("AVP %d 无效 uint64 值: %q", "AVP %d invalid uint64 value: %q"), in.Code, in.Value)
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		return NewAVP(in.Code, flags, in.VendorID, b[:]), nil
	case "address", "ip":
		b, err := EncodeAddress(in.Value)
		if err != nil {
			return AVP{}, err
		}
		return NewAVP(in.Code, flags, in.VendorID, b), nil
	case "hex", "octets":
		b, err := core.ParseHexString(in.Value)
		if err != nil {
			return AVP{}, fmt.Errorf(core.Tr("AVP %d HEX 解析失败: %w", "AVP %d hex parse failed: %w"), in.Code, err)
		}
		return NewAVP(in.Code, flags, in.VendorID, b), nil
	default:
		return AVP{}, fmt.Errorf(core.Tr("不支持的 AVP 数据类型: %s", "unsupported AVP data type: %s"), in.DataType)
	}
}

// --- Name / dictionary helpers ---

func CommandAbbrev(code uint32, isReq bool) string {
	switch code {
	case CmdCER:
		if isReq {
			return "CER"
		}
		return "CEA"
	case CmdRAR:
		if isReq {
			return "RAR"
		}
		return "RAA"
	case CmdAAR:
		if isReq {
			return "AAR"
		}
		return "AAA"
	case CmdACR:
		if isReq {
			return "ACR"
		}
		return "ACA"
	case CmdCCR:
		if isReq {
			return "CCR"
		}
		return "CCA"
	case CmdASR:
		if isReq {
			return "ASR"
		}
		return "ASA"
	case CmdSTR:
		if isReq {
			return "STR"
		}
		return "STA"
	case CmdDWR:
		if isReq {
			return "DWR"
		}
		return "DWA"
	case CmdDPR:
		if isReq {
			return "DPR"
		}
		return "DPA"
	default:
		if isReq {
			return fmt.Sprintf("CMD-%d-R", code)
		}
		return fmt.Sprintf("CMD-%d-A", code)
	}
}

func CommandName(code uint32, isReq bool) string {
	switch code {
	case CmdCER:
		if isReq {
			return "Capabilities-Exchange-Request (CER)"
		}
		return "Capabilities-Exchange-Answer (CEA)"
	case CmdRAR:
		if isReq {
			return "Re-Auth-Request (RAR)"
		}
		return "Re-Auth-Answer (RAA)"
	case CmdAAR:
		if isReq {
			return "AA-Request (AAR)"
		}
		return "AA-Answer (AAA)"
	case CmdACR:
		if isReq {
			return "Accounting-Request (ACR)"
		}
		return "Accounting-Answer (ACA)"
	case CmdCCR:
		if isReq {
			return "Credit-Control-Request (CCR)"
		}
		return "Credit-Control-Answer (CCA)"
	case CmdASR:
		if isReq {
			return "Abort-Session-Request (ASR)"
		}
		return "Abort-Session-Answer (ASA)"
	case CmdSTR:
		if isReq {
			return "Session-Termination-Request (STR)"
		}
		return "Session-Termination-Answer (STA)"
	case CmdDWR:
		if isReq {
			return "Device-Watchdog-Request (DWR)"
		}
		return "Device-Watchdog-Answer (DWA)"
	case CmdDPR:
		if isReq {
			return "Disconnect-Peer-Request (DPR)"
		}
		return "Disconnect-Peer-Answer (DPA)"
	default:
		return fmt.Sprintf(core.Tr("未知命令 (%d)", "Unknown Command (%d)"), code)
	}
}

func AppName(id uint32) string {
	switch id {
	case AppIDCommon:
		return "Common / Base (0)"
	case AppIDNASREQ:
		return "NASREQ (1)"
	case AppIDAccounting:
		return "Base Accounting (3)"
	case AppIDCreditControl:
		return "Credit-Control (4)"
	case AppIDRelay:
		return "Relay (0xFFFFFFFF)"
	default:
		return fmt.Sprintf("App-%d", id)
	}
}

var avpNameTable = map[uint32]string{
	AVPUserName:               "User-Name",
	AVPUserPassword:           "User-Password",
	AVPClass:                  "Class",
	AVPSessionTimeout:         "Session-Timeout",
	AVPAcctSessionId:          "Acct-Session-Id",
	AVPEventTimestamp:         "Event-Timestamp",
	AVPHostIPAddress:          "Host-IP-Address",
	AVPAuthApplicationId:      "Auth-Application-Id",
	AVPAcctApplicationId:      "Acct-Application-Id",
	AVPVendorSpecificAppId:    "Vendor-Specific-Application-Id",
	AVPSessionId:              "Session-Id",
	AVPOriginHost:             "Origin-Host",
	AVPSupportedVendorId:      "Supported-Vendor-Id",
	AVPVendorId:               "Vendor-Id",
	AVPFirmwareRevision:       "Firmware-Revision",
	AVPResultCode:             "Result-Code",
	AVPProductName:            "Product-Name",
	AVPDisconnectCause:        "Disconnect-Cause",
	AVPAuthRequestType:        "Auth-Request-Type",
	AVPAuthSessionState:       "Auth-Session-State",
	AVPOriginStateId:          "Origin-State-Id",
	AVPFailedAVP:              "Failed-AVP",
	AVPErrorMessage:           "Error-Message",
	AVPRouteRecord:            "Route-Record",
	AVPDestinationRealm:       "Destination-Realm",
	AVPProxyInfo:              "Proxy-Info",
	AVPRedirectHost:           "Redirect-Host",
	AVPDestinationHost:        "Destination-Host",
	AVPErrorReportingHost:     "Error-Reporting-Host",
	AVPTerminationCause:       "Termination-Cause",
	AVPOriginRealm:            "Origin-Realm",
	AVPExperimentalResult:     "Experimental-Result",
	AVPExperimentalResultCode: "Experimental-Result-Code",
	AVPInbandSecurityId:       "Inband-Security-Id",
	AVPCCInputOctets:          "CC-Input-Octets",
	AVPCCMoney:                "CC-Money",
	AVPCCOutputOctets:         "CC-Output-Octets",
	AVPCCRequestNumber:        "CC-Request-Number",
	AVPCCRequestType:          "CC-Request-Type",
	AVPCCServiceSpecificUnits: "CC-Service-Specific-Units",
	AVPCCSessionFailover:      "CC-Session-Failover",
	AVPCCTime:                 "CC-Time",
	AVPCCTotalOctets:          "CC-Total-Octets",
	AVPFinalUnitIndication:    "Final-Unit-Indication",
	AVPGrantedServiceUnit:     "Granted-Service-Unit",
	AVPRatingGroup:            "Rating-Group",
	AVPRequestedAction:        "Requested-Action",
	AVPRequestedServiceUnit:   "Requested-Service-Unit",
	AVPServiceIdentifier:      "Service-Identifier",
	AVPSubscriptionId:         "Subscription-Id",
	AVPSubscriptionIdData:     "Subscription-Id-Data",
	AVPUsedServiceUnit:        "Used-Service-Unit",
	AVPValidityTime:           "Validity-Time",
	AVPFinalUnitAction:        "Final-Unit-Action",
	AVPSubscriptionIdType:     "Subscription-Id-Type",
	AVPMultipleServicesInd:    "Multiple-Services-Indicator",
	AVPMultipleServicesCC:     "Multiple-Services-Credit-Control",
	AVPServiceContextId:       "Service-Context-Id",
}

func AVPName(code, vendorID uint32) string {
	if vendorID != 0 {
		return fmt.Sprintf("Vendor(%d)-AVP-%d", vendorID, code)
	}
	if n, ok := avpNameTable[code]; ok {
		return n
	}
	return fmt.Sprintf("AVP-%d", code)
}

var resultCodeTable = map[uint32]string{
	ResultMultiRoundAuth:         "DIAMETER_MULTI_ROUND_AUTH",
	ResultSuccess:                "DIAMETER_SUCCESS",
	ResultLimitedSuccess:         "DIAMETER_LIMITED_SUCCESS",
	ResultCommandUnsupported:     "DIAMETER_COMMAND_UNSUPPORTED",
	ResultUnableToDeliver:        "DIAMETER_UNABLE_TO_DELIVER",
	ResultRealmNotServed:         "DIAMETER_REALM_NOT_SERVED",
	ResultTooBusy:                "DIAMETER_TOO_BUSY",
	ResultLoopDetected:           "DIAMETER_LOOP_DETECTED",
	ResultRedirectIndication:     "DIAMETER_REDIRECT_INDICATION",
	ResultApplicationUnsupported: "DIAMETER_APPLICATION_UNSUPPORTED",
	ResultInvalidHdrBits:         "DIAMETER_INVALID_HDR_BITS",
	ResultInvalidAVPBits:         "DIAMETER_INVALID_AVP_BITS",
	ResultUnknownPeer:            "DIAMETER_UNKNOWN_PEER",
	ResultAuthenticationRejected: "DIAMETER_AUTHENTICATION_REJECTED",
	ResultOutOfSpace:             "DIAMETER_OUT_OF_SPACE",
	ResultElectionLost:           "ELECTION_LOST",
	ResultEndUserServiceDenied:   "DIAMETER_END_USER_SERVICE_DENIED",
	ResultCCNotApplicable:        "DIAMETER_CREDIT_CONTROL_NOT_APPLICABLE",
	ResultCreditLimitReached:     "DIAMETER_CREDIT_LIMIT_REACHED",
	ResultAVPUnsupported:         "DIAMETER_AVP_UNSUPPORTED",
	ResultUnknownSessionId:       "DIAMETER_UNKNOWN_SESSION_ID",
	ResultAuthorizationRejected:  "DIAMETER_AUTHORIZATION_REJECTED",
	ResultInvalidAVPValue:        "DIAMETER_INVALID_AVP_VALUE",
	ResultMissingAVP:             "DIAMETER_MISSING_AVP",
	ResultResourcesExceeded:      "DIAMETER_RESOURCES_EXCEEDED",
	ResultContradictingAVPs:      "DIAMETER_CONTRADICTING_AVPS",
	ResultAVPNotAllowed:          "DIAMETER_AVP_NOT_ALLOWED",
	ResultAVPOccursTooManyTimes:  "DIAMETER_AVP_OCCURS_TOO_MANY_TIMES",
	ResultNoCommonApplication:    "DIAMETER_NO_COMMON_APPLICATION",
	ResultUnsupportedVersion:     "DIAMETER_UNSUPPORTED_VERSION",
	ResultUnableToComply:         "DIAMETER_UNABLE_TO_COMPLY",
	ResultInvalidBitInHeader:     "DIAMETER_INVALID_BIT_IN_HEADER",
	ResultInvalidAVPLength:       "DIAMETER_INVALID_AVP_LENGTH",
	ResultInvalidMessageLength:   "DIAMETER_INVALID_MESSAGE_LENGTH",
	ResultInvalidAVPBitCombo:     "DIAMETER_INVALID_AVP_BIT_COMBO",
	ResultNoCommonSecurity:       "DIAMETER_NO_COMMON_SECURITY",
	ResultUserUnknown:            "DIAMETER_USER_UNKNOWN",
	ResultRatingFailed:           "DIAMETER_RATING_FAILED",
}

func ResultCodeName(code uint32) string {
	if n, ok := resultCodeTable[code]; ok {
		return n
	}
	return fmt.Sprintf("UNKNOWN_RESULT_%d", code)
}

func IsProtocolErrorCode(code uint32) bool {
	return code >= 3000 && code < 4000
}

func CCRequestTypeName(v uint32) string {
	switch v {
	case CCReqInitial:
		return "INITIAL_REQUEST (1)"
	case CCReqUpdate:
		return "UPDATE_REQUEST (2)"
	case CCReqTermination:
		return "TERMINATION_REQUEST (3)"
	case CCReqEvent:
		return "EVENT_REQUEST (4)"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", v)
	}
}

func DisconnectCauseName(v uint32) string {
	switch v {
	case DisconnectRebooting:
		return "REBOOTING (0)"
	case DisconnectBusy:
		return "BUSY (1)"
	case DisconnectDoNotWantToTalk:
		return "DO_NOT_WANT_TO_TALK_TO_YOU (2)"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", v)
	}
}

func TerminationCauseName(v uint32) string {
	switch v {
	case TermLogout:
		return "DIAMETER_LOGOUT (1)"
	case TermServiceNotProvided:
		return "DIAMETER_SERVICE_NOT_PROVIDED (2)"
	case TermBadAnswer:
		return "DIAMETER_BAD_ANSWER (3)"
	case TermAdministrative:
		return "DIAMETER_ADMINISTRATIVE (4)"
	case TermLinkBroken:
		return "DIAMETER_LINK_BROKEN (5)"
	case TermAuthExpired:
		return "DIAMETER_AUTH_EXPIRED (6)"
	case TermUserMoved:
		return "DIAMETER_USER_MOVED (7)"
	case TermSessionTimeout:
		return "DIAMETER_SESSION_TIMEOUT (8)"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", v)
	}
}

func SubscriptionIdTypeName(v uint32) string {
	switch v {
	case SubTypeE164:
		return "END_USER_E164 (0)"
	case SubTypeIMSI:
		return "END_USER_IMSI (1)"
	case SubTypeSIPURI:
		return "END_USER_SIP_URI (2)"
	case SubTypeNAI:
		return "END_USER_NAI (3)"
	case SubTypePrivate:
		return "END_USER_PRIVATE (4)"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", v)
	}
}

func FinalUnitActionName(v uint32) string {
	switch v {
	case FinalUnitTerminate:
		return "TERMINATE (0)"
	case FinalUnitRedirect:
		return "REDIRECT (1)"
	case FinalUnitRestrictAccess:
		return "RESTRICT_ACCESS (2)"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", v)
	}
}

func isGroupedAVP(code, vendorID uint32) bool {
	if vendorID != 0 {
		return false
	}
	switch code {
	case AVPVendorSpecificAppId, AVPFailedAVP, AVPProxyInfo, AVPExperimentalResult,
		AVPCCMoney, AVPFinalUnitIndication, AVPGrantedServiceUnit,
		AVPRequestedServiceUnit, AVPSubscriptionId, AVPUsedServiceUnit,
		AVPMultipleServicesCC:
		return true
	default:
		return false
	}
}

func isSensitiveAVP(code, vendorID uint32) bool {
	return vendorID == 0 && code == AVPUserPassword
}

func formatAVPFlags(flags uint8) string {
	var b strings.Builder
	if flags&AVPFlagVendor != 0 {
		b.WriteByte('V')
	} else {
		b.WriteByte('-')
	}
	if flags&AVPFlagMandatory != 0 {
		b.WriteByte('M')
	} else {
		b.WriteByte('-')
	}
	if flags&AVPFlagProtected != 0 {
		b.WriteByte('P')
	} else {
		b.WriteByte('-')
	}
	return b.String()
}

func formatCmdFlags(flags uint8) string {
	var b strings.Builder
	for _, bit := range []struct {
		mask uint8
		ch   byte
	}{
		{FlagRequest, 'R'},
		{FlagProxiable, 'P'},
		{FlagError, 'E'},
		{FlagRetransmit, 'T'},
	} {
		if flags&bit.mask != 0 {
			b.WriteByte(bit.ch)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}
