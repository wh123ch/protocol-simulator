package dlmscosem

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes a DLMS/COSEM APDU into structured FieldDetail rows.
func DescribeFields(apdu []byte) []core.FieldDetail {
	if len(apdu) == 0 {
		return nil
	}
	fc, sum := DescribeAPDU(apdu)
	fields := []core.FieldDetail{
		{Name: "APDU.Tag", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: fc},
		{Name: "APDU.Summary", Raw: fmt.Sprintf("%d B", len(apdu)), Value: sum},
	}
	if (apdu[0] == TagGetRequest || apdu[0] == TagSetRequest || apdu[0] == TagActionRequest) && len(apdu) >= 12 {
		var ob [6]byte
		copy(ob[:], apdu[5:11])
		fields = append(fields,
			core.FieldDetail{Name: "xDLMS.SubChoice", Raw: fmt.Sprintf("0x%02X", apdu[1]), Value: "Normal"},
			core.FieldDetail{Name: "xDLMS.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[2]), Value: fmt.Sprintf("%d", apdu[2])},
			core.FieldDetail{Name: "COSEM.ClassID", Raw: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(apdu[3:5])), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(apdu[3:5]))},
			core.FieldDetail{Name: "COSEM.OBIS", Raw: fmt.Sprintf("% X", ob[:]), Value: FormatOBIS(ob)},
			core.FieldDetail{Name: "COSEM.Attr/Method", Raw: fmt.Sprintf("0x%02X", apdu[11]), Value: fmt.Sprintf("%d", apdu[11])},
		)
	}
	if apdu[0] == TagGetResponse && len(apdu) >= 4 {
		fields = append(fields,
			core.FieldDetail{Name: "xDLMS.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[2]), Value: fmt.Sprintf("%d", apdu[2])},
			core.FieldDetail{Name: "xDLMS.ResultTag", Raw: fmt.Sprintf("0x%02X", apdu[3]), Value: map[byte]string{0: "data", 1: "data-access-result"}[apdu[3]]},
		)
	}
	if (apdu[0] == TagSetResponse || apdu[0] == TagActionResponse) && len(apdu) >= 4 {
		fields = append(fields,
			core.FieldDetail{Name: "xDLMS.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[2]), Value: fmt.Sprintf("%d", apdu[2])},
			core.FieldDetail{Name: "xDLMS.Result", Raw: fmt.Sprintf("0x%02X", apdu[3]), Value: fmt.Sprintf("%d", apdu[3])},
		)
	}
	return fields
}
