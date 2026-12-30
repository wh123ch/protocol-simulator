package secsgem

import (
	"fmt"

	"protosim/core"
)

// DescribeFields decodes an HSMS message into structured FieldDetail rows.
func DescribeFields(m HSMSMessage) []core.FieldDetail {
	fields := []core.FieldDetail{
		{Name: "HSMS.Length", Raw: fmt.Sprintf("%d", 10+len(m.Body)), Value: fmt.Sprintf(core.Tr("%d 字节 (10B 头 + %dB 体)", "%d bytes (10B header + %dB body)"), 10+len(m.Body), len(m.Body))},
		{Name: "HSMS.SessionID", Raw: fmt.Sprintf("0x%04X", m.SessionID), Value: fmt.Sprintf("%d", m.SessionID)},
		{Name: "HSMS.Byte2", Raw: fmt.Sprintf("0x%02X", m.HeaderByte2), Value: fmt.Sprintf("W=%v Stream=%d", m.WBit(), m.Stream())},
		{Name: "HSMS.Byte3", Raw: fmt.Sprintf("0x%02X", m.HeaderByte3), Value: fmt.Sprintf("Function/Status=%d", m.HeaderByte3)},
		{Name: "HSMS.PType", Raw: fmt.Sprintf("0x%02X", m.PType), Value: "SECS-II"},
		{Name: "HSMS.SType", Raw: fmt.Sprintf("0x%02X", m.SType), Value: secsSTypeName(m.SType)},
		{Name: "HSMS.SystemBytes", Raw: fmt.Sprintf("0x%08X", m.SystemBytes), Value: fmt.Sprintf("%d", m.SystemBytes)},
	}
	if m.SType == STypeData && len(m.Body) > 0 {
		if it, _, err := DecodeItem(m.Body); err == nil {
			fields = append(fields, core.FieldDetail{Name: "SECS-II.SML", Raw: fmt.Sprintf("%d B", len(m.Body)), Value: FormatSML(it, 0)})
		}
	}
	return fields
}

func secsSTypeName(s byte) string {
	switch s {
	case STypeData:
		return "Data"
	case STypeSelectReq:
		return "Select.req"
	case STypeSelectRsp:
		return "Select.rsp"
	case STypeDeselectReq:
		return "Deselect.req"
	case STypeDeselectRsp:
		return "Deselect.rsp"
	case STypeLinktestReq:
		return "Linktest.req"
	case STypeLinktestRsp:
		return "Linktest.rsp"
	case STypeRejectReq:
		return "Reject.req"
	case STypeSeparateReq:
		return "Separate.req"
	default:
		return fmt.Sprintf("0x%02X", s)
	}
}
