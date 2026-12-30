// Package radius implements RADIUS authentication, accounting, extensions, and
// dynamic authorization (RFC 2865, RFC 2866, RFC 2869, RFC 5176) over UDP.
package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "radius"
	DefaultPort          = 1812
	DefaultAcctPort      = 1813
	DefaultCoAPort       = 3799
	ServerConfigFileName = "radius-server.json"

	MinPacketLength     = 20
	MaxPacketLength     = 4096 // RFC 2865 §3, RFC 5176 §2.3
	MaxAcctPacketLength = 4095 // RFC 2866 §3

	// RADIUS packet codes
	CodeAccessRequest      uint8 = 1
	CodeAccessAccept       uint8 = 2
	CodeAccessReject       uint8 = 3
	CodeAccountingRequest  uint8 = 4
	CodeAccountingResponse uint8 = 5
	CodeAccessChallenge    uint8 = 11
	CodeStatusServer       uint8 = 12
	CodeStatusClient       uint8 = 13
	CodeDisconnectRequest  uint8 = 40
	CodeDisconnectACK      uint8 = 41
	CodeDisconnectNAK      uint8 = 42
	CodeCoARequest         uint8 = 43
	CodeCoAACK             uint8 = 44
	CodeCoANAK             uint8 = 45

	// Standard attribute types (RFC 2865 / 2866 / 2869 / 5176)
	AttrUserName            uint8 = 1
	AttrUserPassword        uint8 = 2
	AttrCHAPPassword        uint8 = 3
	AttrNASIPAddress        uint8 = 4
	AttrNASPort             uint8 = 5
	AttrServiceType         uint8 = 6
	AttrFramedProtocol      uint8 = 7
	AttrFramedIPAddress     uint8 = 8
	AttrFramedIPNetmask     uint8 = 9
	AttrFramedRouting       uint8 = 10
	AttrFilterID            uint8 = 11
	AttrFramedMTU           uint8 = 12
	AttrFramedCompression   uint8 = 13
	AttrLoginIPHost         uint8 = 14
	AttrLoginService        uint8 = 15
	AttrLoginTCPPort        uint8 = 16
	AttrReplyMessage        uint8 = 18
	AttrCallbackNumber      uint8 = 19
	AttrCallbackID          uint8 = 20
	AttrFramedRoute         uint8 = 22
	AttrState               uint8 = 24
	AttrClass               uint8 = 25
	AttrVendorSpecific      uint8 = 26
	AttrSessionTimeout      uint8 = 27
	AttrIdleTimeout         uint8 = 28
	AttrTerminationAction   uint8 = 29
	AttrCalledStationID     uint8 = 30
	AttrCallingStationID    uint8 = 31
	AttrNASIdentifier       uint8 = 32
	AttrProxyState          uint8 = 33
	AttrAcctStatusType      uint8 = 40
	AttrAcctDelayTime       uint8 = 41
	AttrAcctInputOctets     uint8 = 42
	AttrAcctOutputOctets    uint8 = 43
	AttrAcctSessionID       uint8 = 44
	AttrAcctAuthentic       uint8 = 45
	AttrAcctSessionTime     uint8 = 46
	AttrAcctInputPackets    uint8 = 47
	AttrAcctOutputPackets   uint8 = 48
	AttrAcctTerminateCause  uint8 = 49
	AttrAcctMultiSessionID  uint8 = 50
	AttrAcctLinkCount       uint8 = 51
	AttrAcctInputGigawords  uint8 = 52
	AttrAcctOutputGigawords uint8 = 53
	AttrEventTimestamp      uint8 = 55
	AttrCHAPChallenge       uint8 = 60
	AttrNASPortType         uint8 = 61
	AttrPortLimit           uint8 = 62
	AttrEAPMessage          uint8 = 79
	AttrMessageAuth         uint8 = 80
	AttrAcctInterimInterval uint8 = 85
	AttrNASPortID           uint8 = 87
	AttrFramedPool          uint8 = 88
	AttrNASIPv6Address      uint8 = 95
	AttrErrorCause          uint8 = 101

	// Acct-Status-Type values (RFC 2866 §5.1)
	AcctStatusStart         uint32 = 1
	AcctStatusStop          uint32 = 2
	AcctStatusInterimUpdate uint32 = 3
	AcctStatusAccountingOn  uint32 = 7
	AcctStatusAccountingOff uint32 = 8

	// Acct-Authentic values (RFC 2866 §5.6)
	AcctAuthRADIUS uint32 = 1
	AcctAuthLocal  uint32 = 2
	AcctAuthRemote uint32 = 3

	// Acct-Terminate-Cause values (RFC 2866 §5.10)
	AcctTermUserRequest        uint32 = 1
	AcctTermLostCarrier        uint32 = 2
	AcctTermLostService        uint32 = 3
	AcctTermIdleTimeout        uint32 = 4
	AcctTermSessionTimeout     uint32 = 5
	AcctTermAdminReset         uint32 = 6
	AcctTermAdminReboot        uint32 = 7
	AcctTermPortError          uint32 = 8
	AcctTermNASError           uint32 = 9
	AcctTermNASRequest         uint32 = 10
	AcctTermNASReboot          uint32 = 11
	AcctTermServiceUnavailable uint32 = 15
	AcctTermUserError          uint32 = 17
	AcctTermHostRequest        uint32 = 18

	// Service-Type values (RFC 2865 §5.6)
	ServiceTypeLogin  uint32 = 1
	ServiceTypeFramed uint32 = 2

	// Framed-Protocol values (RFC 2865 §5.7)
	FramedProtoPPP uint32 = 1

	// Error-Cause values (RFC 5176 §3.5)
	ErrorCauseResidualRemoved      uint32 = 201
	ErrorCauseInvalidEAPPacket     uint32 = 202
	ErrorCauseUnsupportedAttribute uint32 = 401
	ErrorCauseMissingAttribute     uint32 = 402
	ErrorCauseNASIDMismatch        uint32 = 403
	ErrorCauseInvalidRequest       uint32 = 404
	ErrorCauseUnsupportedService   uint32 = 405
	ErrorCauseUnsupportedExtension uint32 = 406
	ErrorCauseInvalidAttrValue     uint32 = 407
	ErrorCauseAdminProhibited      uint32 = 501
	ErrorCauseNotRoutable          uint32 = 502
	ErrorCauseSessionNotFound      uint32 = 503
	ErrorCauseSessionNotRemovable  uint32 = 504
	ErrorCauseOtherProxyError      uint32 = 505
	ErrorCauseResourcesUnavailable uint32 = 506
	ErrorCauseRequestInitiated     uint32 = 507
	ErrorCauseMultiSessionUnsupp   uint32 = 508
)

// Attribute is a single RADIUS TLV attribute.
type Attribute struct {
	Type  uint8
	Value []byte
}

// VSAAttr represents a sub-attribute inside Vendor-Specific (Attr 26).
type VSAAttr struct {
	Type  uint8
	Value []byte
}

// Packet represents a RADIUS UDP datagram.
type Packet struct {
	Code          uint8
	Identifier    uint8
	Authenticator [16]byte
	Attrs         []Attribute
}

func maxLenForCode(code uint8) int {
	if code == CodeAccountingRequest || code == CodeAccountingResponse {
		return MaxAcctPacketLength
	}
	return MaxPacketLength
}

func isZeroAuthRequest(code uint8) bool {
	return code == CodeAccountingRequest || code == CodeDisconnectRequest || code == CodeCoARequest
}

func isResponseCode(code uint8) bool {
	switch code {
	case CodeAccessAccept, CodeAccessReject, CodeAccessChallenge,
		CodeAccountingResponse,
		CodeDisconnectACK, CodeDisconnectNAK,
		CodeCoAACK, CodeCoANAK:
		return true
	default:
		return false
	}
}

func (p *Packet) AddAttr(t uint8, val []byte) {
	cp := make([]byte, len(val))
	copy(cp, val)
	p.Attrs = append(p.Attrs, Attribute{Type: t, Value: cp})
}

func (p *Packet) AddText(t uint8, s string) {
	if s == "" {
		return
	}
	b := []byte(s)
	if len(b) > 253 {
		b = b[:253]
	}
	p.AddAttr(t, b)
}

func (p *Packet) AddUint32(t uint8, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	p.AddAttr(t, b[:])
}

func (p *Packet) AddIPv4(t uint8, ipStr string) error {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return fmt.Errorf(core.Tr("无效 IPv4 地址: %q", "invalid IPv4 address: %q"), ipStr)
	}
	p.AddAttr(t, ip)
	return nil
}

func (p *Packet) SetAttr(t uint8, val []byte) {
	for i := range p.Attrs {
		if p.Attrs[i].Type == t {
			cp := make([]byte, len(val))
			copy(cp, val)
			p.Attrs[i].Value = cp
			return
		}
	}
	p.AddAttr(t, val)
}

func (p *Packet) GetAttr(t uint8) ([]byte, bool) {
	for _, a := range p.Attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

func (p *Packet) GetAttrs(t uint8) [][]byte {
	var out [][]byte
	for _, a := range p.Attrs {
		if a.Type == t {
			out = append(out, a.Value)
		}
	}
	return out
}

func (p *Packet) GetString(t uint8) (string, bool) {
	v, ok := p.GetAttr(t)
	if !ok {
		return "", false
	}
	return string(v), true
}

func (p *Packet) GetUint32(t uint8) (uint32, bool) {
	v, ok := p.GetAttr(t)
	if !ok || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

func (p *Packet) GetIPv4(t uint8) (string, bool) {
	v, ok := p.GetAttr(t)
	if !ok || len(v) != 4 {
		return "", false
	}
	return net.IPv4(v[0], v[1], v[2], v[3]).String(), true
}

func (p *Packet) EncodeAttrs() ([]byte, error) {
	var out []byte
	for _, a := range p.Attrs {
		if len(a.Value) > 253 {
			return nil, fmt.Errorf(core.Tr("属性 %d 长度 %d 超过上限 253 字节", "attribute %d length %d exceeds 253-byte limit"), a.Type, len(a.Value))
		}
		out = append(out, a.Type, uint8(len(a.Value)+2))
		out = append(out, a.Value...)
	}
	return out, nil
}

// Encode serializes the RADIUS packet into wire format without modifying Authenticator or Attr 80.
func (p *Packet) Encode() ([]byte, error) {
	attrsBytes, err := p.EncodeAttrs()
	if err != nil {
		return nil, err
	}
	total := MinPacketLength + len(attrsBytes)
	maxLen := maxLenForCode(p.Code)
	if total > maxLen {
		return nil, fmt.Errorf(core.Tr("RADIUS 报文长度 %d 超过上限 %d 字节", "RADIUS packet length %d exceeds limit %d bytes"), total, maxLen)
	}
	out := make([]byte, total)
	out[0] = p.Code
	out[1] = p.Identifier
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:20], p.Authenticator[:])
	copy(out[20:], attrsBytes)
	return out, nil
}

// DecodePacket parses a wire-format RADIUS packet, ignoring trailing padding past Length (RFC 2865 §3).
func DecodePacket(raw []byte) (Packet, error) {
	var p Packet
	if len(raw) < MinPacketLength {
		return p, fmt.Errorf(core.Tr("RADIUS 报文过短 (%dB < 20B)", "RADIUS packet too short (%dB < 20B)"), len(raw))
	}
	p.Code = raw[0]
	p.Identifier = raw[1]
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	maxLen := maxLenForCode(p.Code)
	if length < MinPacketLength || length > maxLen {
		return p, fmt.Errorf(core.Tr("RADIUS Length=%d 非法 (允许 %d..%d)", "RADIUS invalid Length=%d (allowed %d..%d)"), length, MinPacketLength, maxLen)
	}
	if len(raw) < length {
		return p, fmt.Errorf(core.Tr("RADIUS 报文截断 (收到 %dB < 声明 Length %dB)", "RADIUS packet truncated (got %dB < declared Length %dB)"), len(raw), length)
	}
	copy(p.Authenticator[:], raw[4:20])

	off := MinPacketLength
	for off < length {
		if length-off < 2 {
			return p, fmt.Errorf(core.Tr("属性头截断 (偏移 %d)", "attribute header truncated (offset %d)"), off)
		}
		t := raw[off]
		l := int(raw[off+1])
		if l < 2 || off+l > length {
			return p, fmt.Errorf(core.Tr("属性 Type=%d 长度 %d 非法 (偏移 %d, 剩余 %d)", "attribute Type=%d invalid length %d (offset %d, remaining %d)"), t, l, off, length-off)
		}
		val := make([]byte, l-2)
		copy(val, raw[off+2:off+l])
		p.Attrs = append(p.Attrs, Attribute{Type: t, Value: val})
		off += l
	}
	return p, nil
}

// EncodeVSA encodes RFC 2865 §5.26 Vendor-Specific (Attr 26) value bytes.
func EncodeVSA(vendorID uint32, sub []VSAAttr) ([]byte, error) {
	if vendorID > 0x00FFFFFF {
		return nil, fmt.Errorf(core.Tr("Vendor-ID 0x%X 超过 24 位 SMI 企业号上限", "Vendor-ID 0x%X exceeds 24-bit SMI enterprise number limit"), vendorID)
	}
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out[0:4], vendorID&0x00FFFFFF)
	for _, s := range sub {
		if len(s.Value) > 247 {
			return nil, fmt.Errorf(core.Tr("VSA 子属性 %d 长度 %d 过长", "VSA sub-attribute %d length %d too long"), s.Type, len(s.Value))
		}
		out = append(out, s.Type, uint8(len(s.Value)+2))
		out = append(out, s.Value...)
	}
	if len(out) > 253 {
		return nil, fmt.Errorf(core.Tr("VSA 总值长度 %d 超过 253 字节", "VSA total value length %d exceeds 253 bytes"), len(out))
	}
	return out, nil
}

// DecodeVSA decodes RFC 2865 §5.26 Vendor-Specific attribute value.
// If sub-TLV framing does not consume the whole payload, rawPayload is returned instead.
func DecodeVSA(val []byte) (vendorID uint32, sub []VSAAttr, rawPayload []byte, err error) {
	if len(val) < 5 {
		return 0, nil, nil, fmt.Errorf(core.Tr("VSA 值过短 (%dB < 5B)", "VSA value too short (%dB < 5B)"), len(val))
	}
	vendorID = binary.BigEndian.Uint32(val[0:4])
	payload := val[4:]
	off := 0
	var parsed []VSAAttr
	okSub := true
	for off < len(payload) {
		if len(payload)-off < 2 {
			okSub = false
			break
		}
		vt := payload[off]
		vl := int(payload[off+1])
		if vl < 2 || off+vl > len(payload) {
			okSub = false
			break
		}
		v := make([]byte, vl-2)
		copy(v, payload[off+2:off+vl])
		parsed = append(parsed, VSAAttr{Type: vt, Value: v})
		off += vl
	}
	if okSub && off == len(payload) && len(parsed) > 0 {
		return vendorID, parsed, nil, nil
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	return vendorID, nil, cp, nil
}

// RandomAuthenticator generates a 16-byte cryptographically random Request Authenticator.
func RandomAuthenticator() ([16]byte, error) {
	var auth [16]byte
	_, err := rand.Read(auth[:])
	return auth, err
}

// EncryptUserPassword hides a PAP User-Password per RFC 2865 §5.2 (up to 128 octets).
func EncryptUserPassword(password, secret string, reqAuth [16]byte) ([]byte, error) {
	if secret == "" {
		return nil, errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	pw := []byte(password)
	if len(pw) > 128 {
		return nil, fmt.Errorf(core.Tr("PAP 密码长度 %d 超过 RFC 2865 上限 128 字节", "PAP password length %d exceeds RFC 2865 128-byte limit"), len(pw))
	}
	paddedLen := len(pw)
	if paddedLen == 0 {
		paddedLen = 16
	} else if rem := paddedLen % 16; rem != 0 {
		paddedLen += 16 - rem
	}
	padded := make([]byte, paddedLen)
	copy(padded, pw)

	out := make([]byte, paddedLen)
	prev := reqAuth[:]
	for i := 0; i < paddedLen; i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = padded[i+j] ^ b[j]
		}
		prev = out[i : i+16]
	}
	return out, nil
}

// DecryptUserPassword reverses RFC 2865 §5.2 User-Password obfuscation.
func DecryptUserPassword(cipherText []byte, secret string, reqAuth [16]byte) (string, error) {
	if secret == "" {
		return "", errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	if len(cipherText) < 16 || len(cipherText) > 128 || len(cipherText)%16 != 0 {
		return "", fmt.Errorf(core.Tr("User-Password 密文长度 %d 非法 (需为 16..128 且为 16 的倍数)", "invalid User-Password ciphertext length %d (must be 16..128 and multiple of 16)"), len(cipherText))
	}
	plain := make([]byte, len(cipherText))
	prev := reqAuth[:]
	for i := 0; i < len(cipherText); i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			plain[i+j] = cipherText[i+j] ^ b[j]
		}
		prev = cipherText[i : i+16]
	}
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	return string(plain[:end]), nil
}

// ComputeCHAPPassword builds RFC 2865 §5.3 CHAP-Password value (1B Ident + 16B MD5).
func ComputeCHAPPassword(chapID byte, userPassword string, challenge []byte) []byte {
	h := md5.New()
	h.Write([]byte{chapID})
	h.Write([]byte(userPassword))
	h.Write(challenge)
	sum := h.Sum(nil)
	out := make([]byte, 17)
	out[0] = chapID
	copy(out[1:], sum)
	return out
}

// VerifyCHAPPassword checks RFC 2865 §5.3 CHAP-Password against user's plaintext password.
func VerifyCHAPPassword(chapAttr []byte, userPassword string, challenge []byte) bool {
	if len(chapAttr) != 17 || len(challenge) == 0 {
		return false
	}
	expected := ComputeCHAPPassword(chapAttr[0], userPassword, challenge)
	return hmac.Equal(chapAttr[1:], expected[1:])
}

// ComputeAccountingRequestAuth computes MD5(Code+ID+Length+16zero+Attrs+Secret).
// Applies to Accounting-Request (4), Disconnect-Request (40), and CoA-Request (43).
func ComputeAccountingRequestAuth(code, id uint8, attrsBytes []byte, secret string) [16]byte {
	var hdr [20]byte
	hdr[0] = code
	hdr[1] = id
	binary.BigEndian.PutUint16(hdr[2:4], uint16(MinPacketLength+len(attrsBytes)))
	h := md5.New()
	h.Write(hdr[:])
	h.Write(attrsBytes)
	h.Write([]byte(secret))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifyAccountingRequestAuth verifies Authenticator for codes 4, 40, and 43.
func VerifyAccountingRequestAuth(p Packet, secret string) bool {
	attrsBytes, err := p.EncodeAttrs()
	if err != nil {
		return false
	}
	want := ComputeAccountingRequestAuth(p.Code, p.Identifier, attrsBytes, secret)
	return hmac.Equal(p.Authenticator[:], want[:])
}

// ComputeResponseAuth computes MD5(Code+ID+Length+ReqAuth+ResponseAttrs+Secret).
func ComputeResponseAuth(code, id uint8, reqAuth [16]byte, attrsBytes []byte, secret string) [16]byte {
	var hdr [20]byte
	hdr[0] = code
	hdr[1] = id
	binary.BigEndian.PutUint16(hdr[2:4], uint16(MinPacketLength+len(attrsBytes)))
	copy(hdr[4:20], reqAuth[:])
	h := md5.New()
	h.Write(hdr[:])
	h.Write(attrsBytes)
	h.Write([]byte(secret))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifyResponseAuth validates Response Authenticator against the matching request's Authenticator.
func VerifyResponseAuth(p Packet, reqAuth [16]byte, secret string) bool {
	attrsBytes, err := p.EncodeAttrs()
	if err != nil {
		return false
	}
	want := ComputeResponseAuth(p.Code, p.Identifier, reqAuth, attrsBytes, secret)
	return hmac.Equal(p.Authenticator[:], want[:])
}

// SignMessageAuthenticator inserts or updates Attr 80 (HMAC-MD5) on pkt.
// Per RFC 2869 §5.14 & RFC 5176 §3.4:
//   - For Access-Request (1): uses pkt.Authenticator.
//   - For CoA/Disconnect-Request (40/43): uses 16 zero bytes during HMAC calculation.
//   - For responses: uses reqAuth during HMAC calculation.
func SignMessageAuthenticator(p *Packet, reqAuth [16]byte, secret string) error {
	if secret == "" {
		return errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	var zeros [16]byte
	found := false
	for i := range p.Attrs {
		if p.Attrs[i].Type == AttrMessageAuth {
			if found {
				return errors.New(core.Tr("报文中存在重复的 Message-Authenticator (80)", "duplicate Message-Authenticator (80) in packet"))
			}
			p.Attrs[i].Value = append([]byte(nil), zeros[:]...)
			found = true
		}
	}
	if !found {
		p.AddAttr(AttrMessageAuth, zeros[:])
	}

	origAuth := p.Authenticator
	switch {
	case isZeroAuthRequest(p.Code):
		p.Authenticator = zeros
	case isResponseCode(p.Code):
		p.Authenticator = reqAuth
	}
	wire, err := p.Encode()
	p.Authenticator = origAuth
	if err != nil {
		return err
	}

	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(wire)
	digest := mac.Sum(nil)

	for i := range p.Attrs {
		if p.Attrs[i].Type == AttrMessageAuth {
			copy(p.Attrs[i].Value, digest)
			break
		}
	}
	return nil
}

// VerifyMessageAuthenticator checks Attr 80 (HMAC-MD5) over raw wire bytes.
// Returns (present, valid, err). Rejects malformed length (!=16) or duplicate Attr 80.
func VerifyMessageAuthenticator(raw []byte, reqAuth [16]byte, secret string) (present bool, valid bool, err error) {
	if len(raw) < MinPacketLength {
		return false, false, errors.New(core.Tr("报文过短", "packet too short"))
	}
	code := raw[0]
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < MinPacketLength || len(raw) < length {
		return false, false, errors.New(core.Tr("报文长度非法", "invalid packet length"))
	}
	off := MinPacketLength
	msgAuthValOff := -1
	for off < length {
		if length-off < 2 {
			return false, false, errors.New(core.Tr("属性头截断", "attribute header truncated"))
		}
		t := raw[off]
		l := int(raw[off+1])
		if l < 2 || off+l > length {
			return false, false, errors.New(core.Tr("属性长度非法", "invalid attribute length"))
		}
		if t == AttrMessageAuth {
			if present {
				return true, false, errors.New(core.Tr("存在重复的 Message-Authenticator (80)", "duplicate Message-Authenticator (80)"))
			}
			if l != 18 {
				return true, false, fmt.Errorf(core.Tr("Message-Authenticator 长度 %d 非法 (应为 18)", "invalid Message-Authenticator length %d (expected 18)"), l)
			}
			present = true
			msgAuthValOff = off + 2
		}
		off += l
	}
	if !present {
		return false, true, nil
	}

	buf := make([]byte, length)
	copy(buf, raw[:length])
	got := make([]byte, 16)
	copy(got, buf[msgAuthValOff:msgAuthValOff+16])
	for i := 0; i < 16; i++ {
		buf[msgAuthValOff+i] = 0
	}
	if isZeroAuthRequest(code) {
		for i := 4; i < 20; i++ {
			buf[i] = 0
		}
	} else if isResponseCode(code) {
		copy(buf[4:20], reqAuth[:])
	}

	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(buf)
	want := mac.Sum(nil)
	return true, hmac.Equal(got, want), nil
}

// FinalizeRequestPacket signs optional Message-Authenticator and calculates Request Authenticator
// in the RFC-required order (Attr 80 BEFORE Request Authenticator for codes 4/40/43).
func FinalizeRequestPacket(p *Packet, secret string, addMsgAuth bool) ([]byte, error) {
	if addMsgAuth {
		if err := SignMessageAuthenticator(p, p.Authenticator, secret); err != nil {
			return nil, err
		}
	}
	if isZeroAuthRequest(p.Code) {
		attrsBytes, err := p.EncodeAttrs()
		if err != nil {
			return nil, err
		}
		p.Authenticator = ComputeAccountingRequestAuth(p.Code, p.Identifier, attrsBytes, secret)
	}
	return p.Encode()
}

// FinalizeResponsePacket signs optional Message-Authenticator (before Response Authenticator)
// and computes Response Authenticator per RFC 2865/2866/2869/5176.
func FinalizeResponsePacket(p *Packet, reqAuth [16]byte, secret string, addMsgAuth bool) ([]byte, error) {
	if addMsgAuth {
		if err := SignMessageAuthenticator(p, reqAuth, secret); err != nil {
			return nil, err
		}
	}
	attrsBytes, err := p.EncodeAttrs()
	if err != nil {
		return nil, err
	}
	p.Authenticator = ComputeResponseAuth(p.Code, p.Identifier, reqAuth, attrsBytes, secret)
	return p.Encode()
}

// CodeShortName returns a concise RFC code identifier.
func CodeShortName(code uint8) string {
	switch code {
	case CodeAccessRequest:
		return "Access-Request"
	case CodeAccessAccept:
		return "Access-Accept"
	case CodeAccessReject:
		return "Access-Reject"
	case CodeAccountingRequest:
		return "Accounting-Request"
	case CodeAccountingResponse:
		return "Accounting-Response"
	case CodeAccessChallenge:
		return "Access-Challenge"
	case CodeStatusServer:
		return "Status-Server"
	case CodeStatusClient:
		return "Status-Client"
	case CodeDisconnectRequest:
		return "Disconnect-Request"
	case CodeDisconnectACK:
		return "Disconnect-ACK"
	case CodeDisconnectNAK:
		return "Disconnect-NAK"
	case CodeCoARequest:
		return "CoA-Request"
	case CodeCoAACK:
		return "CoA-ACK"
	case CodeCoANAK:
		return "CoA-NAK"
	default:
		return fmt.Sprintf("Code-%d", code)
	}
}

// CodeName returns a descriptive name including localized meaning.
func CodeName(code uint8) string {
	switch code {
	case CodeAccessRequest:
		return core.Tr("Access-Request (认证请求)", "Access-Request")
	case CodeAccessAccept:
		return core.Tr("Access-Accept (认证通过)", "Access-Accept")
	case CodeAccessReject:
		return core.Tr("Access-Reject (认证拒绝)", "Access-Reject")
	case CodeAccountingRequest:
		return core.Tr("Accounting-Request (计费请求)", "Accounting-Request")
	case CodeAccountingResponse:
		return core.Tr("Accounting-Response (计费确认)", "Accounting-Response")
	case CodeAccessChallenge:
		return core.Tr("Access-Challenge (质询)", "Access-Challenge")
	case CodeStatusServer:
		return core.Tr("Status-Server (实验保留)", "Status-Server (experimental)")
	case CodeStatusClient:
		return core.Tr("Status-Client (实验保留)", "Status-Client (experimental)")
	case CodeDisconnectRequest:
		return core.Tr("Disconnect-Request (下线请求)", "Disconnect-Request")
	case CodeDisconnectACK:
		return core.Tr("Disconnect-ACK (下线确认)", "Disconnect-ACK")
	case CodeDisconnectNAK:
		return core.Tr("Disconnect-NAK (下线拒绝)", "Disconnect-NAK")
	case CodeCoARequest:
		return core.Tr("CoA-Request (授权变更请求)", "CoA-Request")
	case CodeCoAACK:
		return core.Tr("CoA-ACK (授权变更确认)", "CoA-ACK")
	case CodeCoANAK:
		return core.Tr("CoA-NAK (授权变更拒绝)", "CoA-NAK")
	default:
		return fmt.Sprintf(core.Tr("未知报文码 (%d)", "Unknown code (%d)"), code)
	}
}

// AttrName returns the standard RFC attribute name.
func AttrName(t uint8) string {
	names := map[uint8]string{
		AttrUserName:            "User-Name",
		AttrUserPassword:        "User-Password",
		AttrCHAPPassword:        "CHAP-Password",
		AttrNASIPAddress:        "NAS-IP-Address",
		AttrNASPort:             "NAS-Port",
		AttrServiceType:         "Service-Type",
		AttrFramedProtocol:      "Framed-Protocol",
		AttrFramedIPAddress:     "Framed-IP-Address",
		AttrFramedIPNetmask:     "Framed-IP-Netmask",
		AttrFramedRouting:       "Framed-Routing",
		AttrFilterID:            "Filter-Id",
		AttrFramedMTU:           "Framed-MTU",
		AttrFramedCompression:   "Framed-Compression",
		AttrLoginIPHost:         "Login-IP-Host",
		AttrLoginService:        "Login-Service",
		AttrLoginTCPPort:        "Login-TCP-Port",
		AttrReplyMessage:        "Reply-Message",
		AttrCallbackNumber:      "Callback-Number",
		AttrCallbackID:          "Callback-Id",
		AttrFramedRoute:         "Framed-Route",
		AttrState:               "State",
		AttrClass:               "Class",
		AttrVendorSpecific:      "Vendor-Specific",
		AttrSessionTimeout:      "Session-Timeout",
		AttrIdleTimeout:         "Idle-Timeout",
		AttrTerminationAction:   "Termination-Action",
		AttrCalledStationID:     "Called-Station-Id",
		AttrCallingStationID:    "Calling-Station-Id",
		AttrNASIdentifier:       "NAS-Identifier",
		AttrProxyState:          "Proxy-State",
		AttrAcctStatusType:      "Acct-Status-Type",
		AttrAcctDelayTime:       "Acct-Delay-Time",
		AttrAcctInputOctets:     "Acct-Input-Octets",
		AttrAcctOutputOctets:    "Acct-Output-Octets",
		AttrAcctSessionID:       "Acct-Session-Id",
		AttrAcctAuthentic:       "Acct-Authentic",
		AttrAcctSessionTime:     "Acct-Session-Time",
		AttrAcctInputPackets:    "Acct-Input-Packets",
		AttrAcctOutputPackets:   "Acct-Output-Packets",
		AttrAcctTerminateCause:  "Acct-Terminate-Cause",
		AttrAcctMultiSessionID:  "Acct-Multi-Session-Id",
		AttrAcctLinkCount:       "Acct-Link-Count",
		AttrAcctInputGigawords:  "Acct-Input-Gigawords",
		AttrAcctOutputGigawords: "Acct-Output-Gigawords",
		AttrEventTimestamp:      "Event-Timestamp",
		AttrCHAPChallenge:       "CHAP-Challenge",
		AttrNASPortType:         "NAS-Port-Type",
		AttrPortLimit:           "Port-Limit",
		AttrEAPMessage:          "EAP-Message",
		AttrMessageAuth:         "Message-Authenticator",
		AttrAcctInterimInterval: "Acct-Interim-Interval",
		AttrNASPortID:           "NAS-Port-Id",
		AttrFramedPool:          "Framed-Pool",
		AttrNASIPv6Address:      "NAS-IPv6-Address",
		AttrErrorCause:          "Error-Cause",
	}
	if n, ok := names[t]; ok {
		return n
	}
	return fmt.Sprintf("Attr-%d", t)
}

func AcctStatusName(v uint32) string {
	switch v {
	case AcctStatusStart:
		return "Start (1)"
	case AcctStatusStop:
		return "Stop (2)"
	case AcctStatusInterimUpdate:
		return "Interim-Update (3)"
	case AcctStatusAccountingOn:
		return "Accounting-On (7)"
	case AcctStatusAccountingOff:
		return "Accounting-Off (8)"
	default:
		return fmt.Sprintf("Unknown (%d)", v)
	}
}

func AcctTermCauseName(v uint32) string {
	switch v {
	case AcctTermUserRequest:
		return "User Request (1)"
	case AcctTermLostCarrier:
		return "Lost Carrier (2)"
	case AcctTermLostService:
		return "Lost Service (3)"
	case AcctTermIdleTimeout:
		return "Idle Timeout (4)"
	case AcctTermSessionTimeout:
		return "Session Timeout (5)"
	case AcctTermAdminReset:
		return "Admin Reset (6)"
	case AcctTermAdminReboot:
		return "Admin Reboot (7)"
	case AcctTermPortError:
		return "Port Error (8)"
	case AcctTermNASError:
		return "NAS Error (9)"
	case AcctTermNASRequest:
		return "NAS Request (10)"
	case AcctTermNASReboot:
		return "NAS Reboot (11)"
	case AcctTermServiceUnavailable:
		return "Service Unavailable (15)"
	case AcctTermUserError:
		return "User Error (17)"
	case AcctTermHostRequest:
		return "Host Request (18)"
	default:
		return fmt.Sprintf("Cause (%d)", v)
	}
}

func ErrorCauseName(v uint32) string {
	switch v {
	case ErrorCauseResidualRemoved:
		return core.Tr("201 残留会话上下文已清理 (Residual Session Context Removed)", "201 Residual Session Context Removed")
	case ErrorCauseInvalidEAPPacket:
		return core.Tr("202 无效 EAP 报文已忽略 (Invalid EAP Packet)", "202 Invalid EAP Packet")
	case ErrorCauseUnsupportedAttribute:
		return core.Tr("401 不支持的属性 (Unsupported Attribute)", "401 Unsupported Attribute")
	case ErrorCauseMissingAttribute:
		return core.Tr("402 缺少必要属性 (Missing Attribute)", "402 Missing Attribute")
	case ErrorCauseNASIDMismatch:
		return core.Tr("403 NAS 标识不匹配 (NAS Identification Mismatch)", "403 NAS Identification Mismatch")
	case ErrorCauseInvalidRequest:
		return core.Tr("404 非法请求 (Invalid Request)", "404 Invalid Request")
	case ErrorCauseUnsupportedService:
		return core.Tr("405 不支持的服务类型 (Unsupported Service)", "405 Unsupported Service")
	case ErrorCauseUnsupportedExtension:
		return core.Tr("406 不支持的扩展 (Unsupported Extension)", "406 Unsupported Extension")
	case ErrorCauseInvalidAttrValue:
		return core.Tr("407 属性值非法 (Invalid Attribute Value)", "407 Invalid Attribute Value")
	case ErrorCauseAdminProhibited:
		return core.Tr("501 管理策略禁止 (Administratively Prohibited)", "501 Administratively Prohibited")
	case ErrorCauseNotRoutable:
		return core.Tr("502 请求不可路由 (Request Not Routable)", "502 Request Not Routable")
	case ErrorCauseSessionNotFound:
		return core.Tr("503 未找到会话上下文 (Session Context Not Found)", "503 Session Context Not Found")
	case ErrorCauseSessionNotRemovable:
		return core.Tr("504 会话上下文不可移除 (Session Context Not Removable)", "504 Session Context Not Removable")
	case ErrorCauseOtherProxyError:
		return core.Tr("505 其他代理处理错误 (Other Proxy Processing Error)", "505 Other Proxy Processing Error")
	case ErrorCauseResourcesUnavailable:
		return core.Tr("506 资源不可用 (Resources Unavailable)", "506 Resources Unavailable")
	case ErrorCauseRequestInitiated:
		return core.Tr("507 已发起重认证请求 (Request Initiated)", "507 Request Initiated")
	case ErrorCauseMultiSessionUnsupp:
		return core.Tr("508 不支持多会话选择 (Multiple Session Selection Unsupported)", "508 Multiple Session Selection Unsupported")
	default:
		return fmt.Sprintf("Error-Cause (%d)", v)
	}
}

func ServiceTypeName(v uint32) string {
	switch v {
	case 1:
		return "Login (1)"
	case 2:
		return "Framed (2)"
	case 3:
		return "Callback Login (3)"
	case 4:
		return "Callback Framed (4)"
	case 5:
		return "Outbound (5)"
	case 6:
		return "Administrative (6)"
	case 7:
		return "NAS Prompt (7)"
	case 8:
		return "Authenticate Only (8)"
	case 17:
		return "Authorize Only (17)"
	default:
		return fmt.Sprintf("Service (%d)", v)
	}
}

func NasPortTypeName(v uint32) string {
	switch v {
	case 0:
		return "Async (0)"
	case 1:
		return "Sync (1)"
	case 5:
		return "Virtual (5)"
	case 15:
		return "Ethernet (15)"
	case 19:
		return "Wireless-IEEE 802.11 (19)"
	default:
		return fmt.Sprintf("PortType (%d)", v)
	}
}
