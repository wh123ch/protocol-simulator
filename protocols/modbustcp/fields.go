package modbustcp

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeMBAPFields decodes raw MBAP header bytes for error/discarded log entries.
func DescribeMBAPFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return nil
	}
	out := make([]core.FieldDetail, 0, 5)
	if len(raw) >= 2 {
		tid := binary.BigEndian.Uint16(raw[0:2])
		out = append(out, core.FieldDetail{Name: "TransactionID", Raw: fmt.Sprintf("%02X %02X", raw[0], raw[1]), Value: fmt.Sprintf("0x%04X (%d)", tid, tid)})
	}
	if len(raw) >= 4 {
		pid := binary.BigEndian.Uint16(raw[2:4])
		note := "Modbus TCP (0)"
		if pid != 0 {
			note = fmt.Sprintf(core.Tr("非 Modbus 协议ID=%d", "Non-Modbus ProtocolID=%d"), pid)
		}
		out = append(out, core.FieldDetail{Name: "ProtocolID", Raw: fmt.Sprintf("%02X %02X", raw[2], raw[3]), Value: note})
	}
	if len(raw) >= 6 {
		ln := binary.BigEndian.Uint16(raw[4:6])
		out = append(out, core.FieldDetail{Name: "Length", Raw: fmt.Sprintf("%02X %02X", raw[4], raw[5]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), ln)})
	}
	if len(raw) >= 7 {
		out = append(out, core.FieldDetail{Name: "UnitID", Raw: fmt.Sprintf("%02X", raw[6]), Value: fmt.Sprintf("%d", raw[6])})
	}
	if len(raw) >= 8 {
		out = append(out, core.FieldDetail{Name: "FunctionCode", Raw: fmt.Sprintf("%02X", raw[7]), Value: fmt.Sprintf("0x%02X", raw[7])})
	}
	return out
}
