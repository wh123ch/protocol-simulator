package fins

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes a raw FINS frame into structured FieldDetail rows.
func DescribeFields(rawHex string) []core.FieldDetail {
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) < 12 {
		return nil
	}
	fields := []core.FieldDetail{
		{Name: "FINS.ICF", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "信息控制域"},
		{Name: "FINS.GCT", Raw: fmt.Sprintf("0x%02X", raw[2]), Value: fmt.Sprintf("网关跳数 %d", raw[2])},
		{Name: "FINS.Dest", Raw: fmt.Sprintf("%02X.%02X.%02X", raw[3], raw[4], raw[5]), Value: fmt.Sprintf("Net=%d Node=%d Unit=%d", raw[3], raw[4], raw[5])},
		{Name: "FINS.Src", Raw: fmt.Sprintf("%02X.%02X.%02X", raw[6], raw[7], raw[8]), Value: fmt.Sprintf("Net=%d Node=%d Unit=%d", raw[6], raw[7], raw[8])},
		{Name: "FINS.SID", Raw: fmt.Sprintf("0x%02X", raw[9]), Value: fmt.Sprintf("%d", raw[9])},
		{Name: "FINS.MRC/SRC", Raw: fmt.Sprintf("%02X%02X", raw[10], raw[11]), Value: fmt.Sprintf("命令 %02X%02X", raw[10], raw[11])},
	}
	if len(raw) >= 18 && raw[10] == 0x01 && (raw[11] == 0x01 || raw[11] == 0x02) {
		fields = append(fields,
			core.FieldDetail{Name: "FINS.Area", Raw: fmt.Sprintf("0x%02X", raw[12]), Value: areaName(raw[12])},
			core.FieldDetail{Name: "FINS.Start", Raw: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(raw[13:15])), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(raw[13:15]))},
			core.FieldDetail{Name: "FINS.Count", Raw: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(raw[16:18])), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(raw[16:18]))},
		)
	}
	return fields
}
