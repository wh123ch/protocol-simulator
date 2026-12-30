package radius

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"protosim/core"
)

func fmtHexPrefix(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > maxBytes {
		return strings.ToUpper(hex.EncodeToString(b[:maxBytes])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// RedactPacketForHex returns a defensive copy of raw with sensitive authentication
// attribute bodies zeroed (Attr 2 User-Password ciphertext and Attr 3 CHAP response bytes)
// so frame-log RawHex never exposes credential material.
func RedactPacketForHex(raw []byte) []byte {
	out := make([]byte, len(raw))
	copy(out, raw)
	if len(out) < MinPacketLength {
		return out
	}
	length := int(binary.BigEndian.Uint16(out[2:4]))
	if length < MinPacketLength || length > len(out) {
		return out
	}
	off := MinPacketLength
	for off+2 <= length {
		t := out[off]
		l := int(out[off+1])
		if l < 2 || off+l > length {
			break
		}
		if t == AttrUserPassword && l > 2 {
			for i := off + 2; i < off+l; i++ {
				out[i] = 0
			}
		} else if t == AttrCHAPPassword && l == 19 {
			// Keep CHAP Ident byte at off+2, redact 16B MD5 response
			for i := off + 3; i < off+l; i++ {
				out[i] = 0
			}
		}
		off += l
	}
	return out
}

// DescribeRADIUSPacket parses any raw RADIUS UDP datagram (including empty, short,
// truncated, or malformed packets) into human-readable summary, FC, and non-empty Fields.
// Sensitive values (User-Password, CHAP-Password response) are always masked.
func DescribeRADIUSPacket(raw []byte, kind string) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	prefix := ""
	if kind != "" {
		prefix = strings.ToUpper(strings.TrimSpace(kind)) + " "
	}
	if len(raw) < MinPacketLength {
		return fmt.Sprintf(core.Tr("%sRADIUS 异常短包 (%dB < 20B)", "%sRADIUS short packet (%dB < 20B)"), prefix, len(raw)), "ERR", []core.FieldDetail{
			{Name: "RADIUS.Raw", Raw: fmtHexPrefix(raw, 32), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "RADIUS.Error", Raw: "SHORT", Value: core.Tr("报文长度不足 20 字节固定包头", "Packet shorter than 20-byte fixed header")},
		}, true
	}

	code := raw[0]
	id := raw[1]
	declLen := int(binary.BigEndian.Uint16(raw[2:4]))
	authHex := strings.ToUpper(hex.EncodeToString(raw[4:20]))
	fc = CodeShortName(code)

	baseFields := []core.FieldDetail{
		{Name: "RADIUS.Code", Raw: fmt.Sprintf("%d (0x%02X)", code, code), Value: CodeName(code)},
		{Name: "RADIUS.Identifier", Raw: fmt.Sprintf("%d (0x%02X)", id, id), Value: fmt.Sprintf(core.Tr("请求/应答配对 ID=%d", "Request/reply pairing ID=%d"), id)},
		{Name: "RADIUS.Length", Raw: fmt.Sprintf("%d", declLen), Value: fmt.Sprintf(core.Tr("声明 %dB / 实收 %dB", "Declared %dB / Received %dB"), declLen, len(raw))},
		{Name: "RADIUS.Authenticator", Raw: authHex, Value: authRoleLabel(code)},
	}

	p, err := DecodePacket(raw)
	if err != nil {
		baseFields = append(baseFields, core.FieldDetail{
			Name:  "RADIUS.Error",
			Raw:   "INVALID",
			Value: err.Error(),
		})
		return fmt.Sprintf(core.Tr("%s%s 解析失败: %s", "%s%s parse failed: %s"), prefix, fc, err.Error()), "ERR", baseFields, true
	}

	isErr = code == CodeAccessReject || code == CodeDisconnectNAK || code == CodeCoANAK
	var user, replyMsg, sessID string
	var statusName string
	var errCause string
	var hasMsgAuth bool
	var attrCount int

	fields = baseFields
	for _, a := range p.Attrs {
		attrCount++
		name := fmt.Sprintf("Attr.%s (%d)", AttrName(a.Type), a.Type)
		rawStr, valStr := describeAttrValue(a.Type, a.Value)
		fields = append(fields, core.FieldDetail{
			Name:  name,
			Raw:   rawStr,
			Value: valStr,
		})
		switch a.Type {
		case AttrUserName:
			user = string(a.Value)
		case AttrReplyMessage:
			if replyMsg == "" {
				replyMsg = string(a.Value)
			}
		case AttrAcctSessionID:
			sessID = string(a.Value)
		case AttrAcctStatusType:
			if len(a.Value) == 4 {
				statusName = AcctStatusName(binary.BigEndian.Uint32(a.Value))
			}
		case AttrErrorCause:
			if len(a.Value) == 4 {
				errCause = ErrorCauseName(binary.BigEndian.Uint32(a.Value))
			}
		case AttrMessageAuth:
			hasMsgAuth = true
		}
	}

	if len(raw) > declLen {
		fields = append(fields, core.FieldDetail{
			Name:  "RADIUS.Padding",
			Raw:   fmt.Sprintf("%dB", len(raw)-declLen),
			Value: core.Tr("超出 Length 的填充字节（按 RFC 2865 §3 忽略）", "Padding bytes past Length (ignored per RFC 2865 §3)"),
		})
	}

	parts := []string{fmt.Sprintf("%s%s id=%d", prefix, fc, id)}
	if user != "" {
		parts = append(parts, "user="+user)
	}
	if statusName != "" {
		parts = append(parts, "status="+statusName)
	}
	if sessID != "" {
		parts = append(parts, "sid="+sessID)
	}
	if hasMsgAuth {
		parts = append(parts, "MsgAuth=Yes")
	}
	if errCause != "" {
		parts = append(parts, "err="+errCause)
	}
	if replyMsg != "" {
		parts = append(parts, fmt.Sprintf("msg=%q", replyMsg))
	}
	if attrCount > 0 {
		parts = append(parts, fmt.Sprintf("attrs=%d", attrCount))
	}
	return strings.Join(parts, " "), fc, fields, isErr
}

func authRoleLabel(code uint8) string {
	switch {
	case code == CodeAccessRequest:
		return core.Tr("16B 随机 Request Authenticator (RFC 2865 §3)", "16B random Request Authenticator (RFC 2865 §3)")
	case isZeroAuthRequest(code):
		return core.Tr("16B MD5 请求校验 (16×0x00 占位计算)", "16B MD5 request auth (computed over 16×0x00)")
	case isResponseCode(code):
		return "16B MD5 Response Authenticator"
	default:
		return "16B Authenticator"
	}
}

func describeAttrValue(t uint8, val []byte) (rawStr, valStr string) {
	switch t {
	case AttrUserPassword:
		blocks := len(val) / 16
		return core.Tr("*** (已脱敏)", "*** (redacted)"), fmt.Sprintf(core.Tr("*** (%dB / %d块, PAP 密文已脱敏)", "*** (%dB / %d blocks, PAP ciphertext redacted)"), len(val), blocks)
	case AttrCHAPPassword:
		if len(val) == 17 {
			return fmt.Sprintf("ID=0x%02X, MD5=***", val[0]), fmt.Sprintf(core.Tr("CHAP Ident=%d (0x%02X), Response=*** (16B 已脱敏)", "CHAP Ident=%d (0x%02X), Response=*** (16B redacted)"), val[0], val[0])
		}
		return core.Tr("*** (异常长度)", "*** (invalid length)"), fmt.Sprintf(core.Tr("*** (长度 %dB, 应为 17B)", "*** (length %dB, expected 17B)"), len(val))
	case AttrMessageAuth:
		if len(val) == 16 {
			h := strings.ToUpper(hex.EncodeToString(val))
			return h, fmt.Sprintf("HMAC-MD5 (16B): %s", h)
		}
		return fmtHexPrefix(val, 24), fmt.Sprintf(core.Tr("长度异常 %dB (应为 16B)", "Invalid length %dB (expected 16B)"), len(val))
	case AttrVendorSpecific:
		vid, subs, rawPayload, err := DecodeVSA(val)
		if err != nil {
			return fmtHexPrefix(val, 32), core.Tr("VSA 解析失败: ", "VSA decode failed: ") + err.Error()
		}
		if len(subs) > 0 {
			var parts []string
			for _, s := range subs {
				if utf8.Valid(s.Value) && isPrintableASCIIOrUTF8(s.Value) {
					parts = append(parts, fmt.Sprintf("T=%d:%q", s.Type, string(s.Value)))
				} else {
					parts = append(parts, fmt.Sprintf("T=%d:0x%s", s.Type, fmtHexPrefix(s.Value, 16)))
				}
			}
			return fmt.Sprintf("Vendor=%d (%s)", vid, strings.Join(parts, ", ")),
				fmt.Sprintf(core.Tr("Vendor-ID=%d, 子属性 %s", "Vendor-ID=%d, sub-attrs %s"), vid, strings.Join(parts, "; "))
		}
		return fmt.Sprintf("Vendor=%d 0x%s", vid, fmtHexPrefix(rawPayload, 24)),
			fmt.Sprintf(core.Tr("Vendor-ID=%d, 原始载荷 %dB", "Vendor-ID=%d, raw payload %dB"), vid, len(rawPayload))
	case AttrNASIPAddress, AttrFramedIPAddress, AttrFramedIPNetmask, AttrLoginIPHost:
		if len(val) == 4 {
			ip := net.IPv4(val[0], val[1], val[2], val[3]).String()
			return fmtHexPrefix(val, 4), ip
		}
	case AttrAcctStatusType:
		if len(val) == 4 {
			v := binary.BigEndian.Uint32(val)
			return fmt.Sprintf("%d", v), AcctStatusName(v)
		}
	case AttrAcctTerminateCause:
		if len(val) == 4 {
			v := binary.BigEndian.Uint32(val)
			return fmt.Sprintf("%d", v), AcctTermCauseName(v)
		}
	case AttrServiceType:
		if len(val) == 4 {
			v := binary.BigEndian.Uint32(val)
			return fmt.Sprintf("%d", v), ServiceTypeName(v)
		}
	case AttrNASPortType:
		if len(val) == 4 {
			v := binary.BigEndian.Uint32(val)
			return fmt.Sprintf("%d", v), NasPortTypeName(v)
		}
	case AttrErrorCause:
		if len(val) == 4 {
			v := binary.BigEndian.Uint32(val)
			return fmt.Sprintf("%d", v), ErrorCauseName(v)
		}
	case AttrNASPort, AttrFramedProtocol, AttrFramedRouting, AttrFramedMTU,
		AttrFramedCompression, AttrLoginService, AttrLoginTCPPort,
		AttrSessionTimeout, AttrIdleTimeout, AttrTerminationAction,
		AttrAcctDelayTime, AttrAcctInputOctets, AttrAcctOutputOctets,
		AttrAcctAuthentic, AttrAcctSessionTime, AttrAcctInputPackets,
		AttrAcctOutputPackets, AttrAcctLinkCount, AttrAcctInputGigawords,
		AttrAcctOutputGigawords, AttrEventTimestamp, AttrPortLimit,
		AttrAcctInterimInterval:
		if len(val) == 4 {
			v := binary.BigEndian.Uint32(val)
			return fmt.Sprintf("0x%08X", v), fmt.Sprintf("%d", v)
		}
	case AttrUserName, AttrFilterID, AttrReplyMessage, AttrCalledStationID,
		AttrCallingStationID, AttrNASIdentifier, AttrAcctSessionID,
		AttrAcctMultiSessionID, AttrNASPortID, AttrFramedPool:
		s := string(val)
		return s, s
	}
	if len(val) > 0 && utf8.Valid(val) && isPrintableASCIIOrUTF8(val) {
		return fmtHexPrefix(val, 24), string(val)
	}
	return fmtHexPrefix(val, 32), fmt.Sprintf(core.Tr("%d 字节二进制", "%d bytes binary"), len(val))
}

func isPrintableASCIIOrUTF8(b []byte) bool {
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}
