package hartip

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes a HART-IP frame (and nested HART PDU) into structured FieldDetail rows.
func DescribeFields(raw []byte) []core.FieldDetail {
	f, err := DecodeFrameBytes(raw)
	if err != nil {
		return nil
	}
	mtypeName := map[byte]string{0: "Request", 1: "Response", 2: "Publish", 3: "Error", 15: "NAK"}[f.MsgType]
	fields := []core.FieldDetail{
		{Name: "HARTIP.Version", Raw: fmt.Sprintf("0x%02X", f.Version), Value: fmt.Sprintf("%d", f.Version)},
		{Name: "HARTIP.MsgType", Raw: fmt.Sprintf("0x%02X", f.MsgType), Value: mtypeName},
		{Name: "HARTIP.MsgID", Raw: fmt.Sprintf("0x%02X", f.MsgID), Value: MsgIDName(f.MsgID)},
		{Name: "HARTIP.Status", Raw: fmt.Sprintf("0x%02X", f.Status), Value: fmt.Sprintf("%d", f.Status)},
		{Name: "HARTIP.SeqNum", Raw: fmt.Sprintf("0x%04X", f.SeqNum), Value: fmt.Sprintf("%d", f.SeqNum)},
		{Name: "HARTIP.ByteCount", Raw: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(raw[6:8])), Value: fmt.Sprintf(core.Tr("%d 字节 (含头)", "%d bytes (incl. header)"), binary.BigEndian.Uint16(raw[6:8]))},
	}
	if (f.MsgID == MsgIDPassThrough || f.MsgID == MsgIDDirectPDU) && len(f.Payload) > 0 {
		if hp, herr := DecodeHARTPDU(f.Payload); herr == nil {
			fields = append(fields,
				core.FieldDetail{Name: "HART.Delimiter", Raw: fmt.Sprintf("0x%02X", hp.Delimiter), Value: fmt.Sprintf("addrLen=%d", len(hp.Addr))},
				core.FieldDetail{Name: "HART.Addr", Raw: fmt.Sprintf("% X", hp.Addr), Value: fmt.Sprintf("% X", hp.Addr)},
				core.FieldDetail{Name: "HART.Command", Raw: fmt.Sprintf("0x%02X", hp.Command), Value: fmt.Sprintf("CMD %d", hp.Command)},
				core.FieldDetail{Name: "HART.ByteCount", Raw: fmt.Sprintf("0x%02X", len(hp.Data)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(hp.Data))},
			)
		}
	}
	return fields
}
