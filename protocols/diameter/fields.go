package diameter

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"protosim/core"
)

func fmtHexShort(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > maxBytes {
		return strings.ToUpper(hex.EncodeToString(b[:maxBytes])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func redactAVPBytesInPlace(buf []byte) {
	off := 0
	for off+8 <= len(buf) {
		code := binary.BigEndian.Uint32(buf[off : off+4])
		flags := buf[off+4]
		avpLen := int(getUint24BE(buf[off+5 : off+8]))
		hdrLen := 8
		var vendorID uint32
		if flags&AVPFlagVendor != 0 {
			if off+12 > len(buf) {
				return
			}
			hdrLen = 12
			vendorID = binary.BigEndian.Uint32(buf[off+8 : off+12])
		}
		if avpLen < hdrLen || off+avpLen > len(buf) {
			return
		}
		dataStart := off + hdrLen
		dataEnd := off + avpLen
		if isSensitiveAVP(code, vendorID) {
			for i := dataStart; i < dataEnd; i++ {
				buf[i] = 0
			}
		} else if isGroupedAVP(code, vendorID) {
			redactAVPBytesInPlace(buf[dataStart:dataEnd])
		}
		next := off + avpLen + pad4(avpLen)
		if next <= off || next > len(buf) {
			return
		}
		off = next
	}
}

// RedactRawMessage returns a copy of raw wire bytes with sensitive AVP payloads
// (such as User-Password code 2, including inside Grouped AVPs) zeroed out so
// logs and UI RawHex never expose credentials.
func RedactRawMessage(raw []byte) []byte {
	out := make([]byte, len(raw))
	copy(out, raw)
	if len(out) <= HeaderSize {
		return out
	}
	redactAVPBytesInPlace(out[HeaderSize:])
	return out
}

// BuildAVPViews converts AVPs into a recursive JSON-safe tree (zero raw []byte),
// redacting sensitive AVPs such as User-Password (2).
func BuildAVPViews(avps []AVP) []AVPView {
	out := make([]AVPView, 0, len(avps))
	for _, a := range avps {
		hdrLen := uint32(8)
		if a.Flags&AVPFlagVendor != 0 || a.VendorID != 0 {
			hdrLen = 12
		}
		avpLen := hdrLen + uint32(len(a.Data))
		v := AVPView{
			Code:     a.Code,
			Name:     AVPName(a.Code, a.VendorID),
			Flags:    a.Flags,
			FlagText: formatAVPFlags(a.Flags),
			VendorID: a.VendorID,
			Length:   avpLen,
		}
		if isSensitiveAVP(a.Code, a.VendorID) {
			v.DataType = "OctetString"
			v.Redacted = true
			v.Value = fmt.Sprintf(core.Tr("*** (已脱敏, %dB)", "*** (redacted, %dB)"), len(a.Data))
			v.ValueHex = "***"
			out = append(out, v)
			continue
		}
		if isGroupedAVP(a.Code, a.VendorID) {
			if kids, err := DecodeAVPs(a.Data); err == nil {
				v.DataType = "Grouped"
				v.Children = BuildAVPViews(kids)
				v.Value = fmt.Sprintf(core.Tr("%d 个子 AVP", "%d child AVPs"), len(v.Children))
				out = append(out, v)
				continue
			}
		}
		dt, valStr := formatAVPValue(a.Code, a.VendorID, a.Data)
		v.DataType = dt
		v.Value = valStr
		v.ValueHex = fmtHexShort(a.Data, 32)
		out = append(out, v)
	}
	return out
}

func formatAVPValue(code, vendorID uint32, data []byte) (dataType, value string) {
	if vendorID != 0 {
		if len(data) > 0 && utf8.Valid(data) && isPrintable(data) {
			return "UTF8String", string(data)
		}
		return "OctetString", fmt.Sprintf("0x%s", fmtHexShort(data, 32))
	}
	switch code {
	case AVPResultCode, AVPExperimentalResultCode:
		if len(data) == 4 {
			c := binary.BigEndian.Uint32(data)
			return "Unsigned32", fmt.Sprintf("%d (%s)", c, ResultCodeName(c))
		}
	case AVPCCRequestType:
		if len(data) == 4 {
			return "Enumerated", CCRequestTypeName(binary.BigEndian.Uint32(data))
		}
	case AVPDisconnectCause:
		if len(data) == 4 {
			return "Enumerated", DisconnectCauseName(binary.BigEndian.Uint32(data))
		}
	case AVPTerminationCause:
		if len(data) == 4 {
			return "Enumerated", TerminationCauseName(binary.BigEndian.Uint32(data))
		}
	case AVPSubscriptionIdType:
		if len(data) == 4 {
			return "Enumerated", SubscriptionIdTypeName(binary.BigEndian.Uint32(data))
		}
	case AVPFinalUnitAction:
		if len(data) == 4 {
			return "Enumerated", FinalUnitActionName(binary.BigEndian.Uint32(data))
		}
	case AVPHostIPAddress:
		if ip, err := DecodeAddress(data); err == nil {
			return "Address", ip
		}
		return "Address", fmt.Sprintf("0x%s", fmtHexShort(data, 24))
	case AVPEventTimestamp:
		if len(data) == 4 {
			sec := int64(binary.BigEndian.Uint32(data))
			t := time.Unix(sec-ntpEpochOffset, 0).UTC()
			return "Time", fmt.Sprintf("%d (%s)", sec, t.Format(time.RFC3339))
		}
	case AVPAuthApplicationId, AVPAcctApplicationId, AVPVendorId, AVPSupportedVendorId,
		AVPFirmwareRevision, AVPOriginStateId, AVPInbandSecurityId, AVPSessionTimeout,
		AVPAuthRequestType, AVPAuthSessionState, AVPCCRequestNumber, AVPCCTime,
		AVPRatingGroup, AVPRequestedAction, AVPServiceIdentifier, AVPValidityTime,
		AVPCCSessionFailover, AVPMultipleServicesInd:
		if len(data) == 4 {
			v := binary.BigEndian.Uint32(data)
			if code == AVPAuthApplicationId || code == AVPAcctApplicationId {
				return "Unsigned32", AppName(v)
			}
			if code == AVPInbandSecurityId && v == 0 {
				return "Unsigned32", "0 (NO_INBAND_SECURITY)"
			}
			return "Unsigned32", fmt.Sprintf("%d", v)
		}
	case AVPCCTotalOctets, AVPCCInputOctets, AVPCCOutputOctets, AVPCCServiceSpecificUnits:
		if len(data) == 8 {
			return "Unsigned64", fmt.Sprintf("%d", binary.BigEndian.Uint64(data))
		}
	case AVPUserName, AVPSessionId, AVPOriginHost, AVPOriginRealm, AVPDestinationHost,
		AVPDestinationRealm, AVPProductName, AVPErrorMessage, AVPErrorReportingHost,
		AVPRouteRecord, AVPRedirectHost, AVPSubscriptionIdData, AVPServiceContextId:
		return "UTF8String", string(data)
	}
	if len(data) > 0 && utf8.Valid(data) && isPrintable(data) {
		return "UTF8String", string(data)
	}
	return "OctetString", fmt.Sprintf("0x%s (%dB)", fmtHexShort(data, 32), len(data))
}

func isPrintable(b []byte) bool {
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func appendAVPFields(dst *[]core.FieldDetail, prefix string, avps []AVP) {
	for i, a := range avps {
		label := fmt.Sprintf("%sAVP[%d].%s (%d)", prefix, i, AVPName(a.Code, a.VendorID), a.Code)
		hdrLen := 8
		if a.Flags&AVPFlagVendor != 0 || a.VendorID != 0 {
			hdrLen = 12
		}
		meta := fmt.Sprintf("%s len=%d", formatAVPFlags(a.Flags), hdrLen+len(a.Data))
		if a.VendorID != 0 {
			meta += fmt.Sprintf(" vendor=%d", a.VendorID)
		}
		if isSensitiveAVP(a.Code, a.VendorID) {
			*dst = append(*dst, core.FieldDetail{
				Name:  label,
				Raw:   meta + " ***",
				Value: fmt.Sprintf(core.Tr("*** (已脱敏, %dB)", "*** (redacted, %dB)"), len(a.Data)),
			})
			continue
		}
		if isGroupedAVP(a.Code, a.VendorID) {
			if kids, err := DecodeAVPs(a.Data); err == nil {
				*dst = append(*dst, core.FieldDetail{
					Name:  label,
					Raw:   meta,
					Value: fmt.Sprintf(core.Tr("Grouped (%d 个子 AVP)", "Grouped (%d child AVPs)"), len(kids)),
				})
				appendAVPFields(dst, fmt.Sprintf("%sAVP[%d].", prefix, i), kids)
				continue
			}
		}
		_, valStr := formatAVPValue(a.Code, a.VendorID, a.Data)
		*dst = append(*dst, core.FieldDetail{
			Name:  label,
			Raw:   meta,
			Value: valStr,
		})
	}
}

// DescribeMessage builds summary, FC, redacted RawHex, recursive FieldDetail slice, and isErr.
func DescribeMessage(msg Message, raw []byte) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	redacted := RedactRawMessage(raw)
	rawHex = core.FormatHexBytes(redacted)
	isReq := msg.IsRequest()
	fc = CommandAbbrev(msg.Header.CommandCode, isReq)
	fields = []core.FieldDetail{
		{Name: "Diameter.Version", Raw: fmt.Sprintf("%d", msg.Header.Version), Value: fmt.Sprintf("%d (RFC 6733)", msg.Header.Version)},
		{Name: "Diameter.MessageLength", Raw: fmt.Sprintf("%d", msg.Header.MessageLength), Value: fmt.Sprintf(core.Tr("%d 字节 (4B 对齐=%v)", "%d bytes (4B aligned=%v)"), msg.Header.MessageLength, msg.Header.MessageLength%4 == 0)},
		{Name: "Diameter.CommandFlags", Raw: fmt.Sprintf("0x%02X (%s)", msg.Header.Flags, formatCmdFlags(msg.Header.Flags)), Value: fmt.Sprintf("R=%d P=%d E=%d T=%d", bit(msg.Header.Flags, FlagRequest), bit(msg.Header.Flags, FlagProxiable), bit(msg.Header.Flags, FlagError), bit(msg.Header.Flags, FlagRetransmit))},
		{Name: "Diameter.CommandCode", Raw: fmt.Sprintf("%d", msg.Header.CommandCode), Value: CommandName(msg.Header.CommandCode, isReq)},
		{Name: "Diameter.ApplicationID", Raw: fmt.Sprintf("%d", msg.Header.ApplicationID), Value: AppName(msg.Header.ApplicationID)},
		{Name: "Diameter.HopByHopID", Raw: fmt.Sprintf("0x%08X", msg.Header.HopByHopID), Value: fmt.Sprintf("%d", msg.Header.HopByHopID)},
		{Name: "Diameter.EndToEndID", Raw: fmt.Sprintf("0x%08X", msg.Header.EndToEndID), Value: fmt.Sprintf("%d", msg.Header.EndToEndID)},
	}
	appendAVPFields(&fields, "", msg.AVPs)

	parts := []string{fmt.Sprintf("%s app=%d hbh=0x%08X", fc, msg.Header.ApplicationID, msg.Header.HopByHopID)}
	if msg.IsError() {
		parts = append(parts, "E=1")
		isErr = true
	}
	if rc, ok := msg.GetUint32(AVPResultCode); ok {
		parts = append(parts, fmt.Sprintf("rc=%d(%s)", rc, ResultCodeName(rc)))
		if rc >= 3000 {
			isErr = true
		}
	}
	if ccrt, ok := msg.GetUint32(AVPCCRequestType); ok {
		parts = append(parts, "ccType="+CCRequestTypeName(ccrt))
	}
	if sid, ok := msg.GetString(AVPSessionId); ok && sid != "" {
		parts = append(parts, "sid="+sid)
	}
	if user, ok := msg.GetString(AVPUserName); ok && user != "" {
		parts = append(parts, "user="+user)
	}
	if oh, ok := msg.GetString(AVPOriginHost); ok && oh != "" {
		parts = append(parts, "orig="+oh)
	}
	if len(msg.AVPs) > 0 {
		parts = append(parts, fmt.Sprintf("avps=%d", len(msg.AVPs)))
	}
	return strings.Join(parts, " "), fc, rawHex, fields, isErr
}

// DescribeRawError builds a non-empty FieldDetail list for malformed/truncated/invalid frames.
func DescribeRawError(fc, summary string, raw []byte, reason string) (string, string, string, []core.FieldDetail, bool) {
	redacted := RedactRawMessage(raw)
	fields := []core.FieldDetail{
		{Name: "Diameter.Raw", Raw: fmtHexShort(redacted, 32), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
	}
	if len(raw) >= HeaderSize {
		hdr, _ := DecodeHeader(raw)
		fields = append(fields,
			core.FieldDetail{Name: "Diameter.Version", Raw: fmt.Sprintf("%d", hdr.Version), Value: fmt.Sprintf("%d", hdr.Version)},
			core.FieldDetail{Name: "Diameter.MessageLength", Raw: fmt.Sprintf("%d", hdr.MessageLength), Value: fmt.Sprintf("%d", hdr.MessageLength)},
			core.FieldDetail{Name: "Diameter.CommandCode", Raw: fmt.Sprintf("%d", hdr.CommandCode), Value: CommandName(hdr.CommandCode, hdr.Flags&FlagRequest != 0)},
		)
	}
	fields = append(fields, core.FieldDetail{Name: "Diameter.Error", Raw: fc, Value: reason})
	return summary, fc, core.FormatHexBytes(redacted), fields, true
}

func bit(flags, mask uint8) int {
	if flags&mask != 0 {
		return 1
	}
	return 0
}
