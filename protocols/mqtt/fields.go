package mqtt

import (
	"fmt"

	"protosim/core"
)

// DescribePacketFields decodes an MQTT v3.1.1 / v5.0 fixed header + summary fields from raw wire bytes.
func DescribePacketFields(raw []byte, pktType byte, pktID *uint16, detail string) []core.FieldDetail {
	out := make([]core.FieldDetail, 0, 6)
	if len(raw) >= 1 {
		flags := raw[0] & 0x0F
		if pktType == 0 {
			pktType = raw[0] >> 4
		}
		out = append(out,
			core.FieldDetail{Name: "PacketType", Raw: fmt.Sprintf("0x%X", pktType), Value: PacketTypeName(pktType)},
			core.FieldDetail{Name: "Flags", Raw: fmt.Sprintf("0x%X", flags), Value: fmt.Sprintf("DUP=%d QoS=%d RETAIN=%d", (flags>>3)&1, (flags>>1)&3, flags&1)},
		)
	} else {
		out = append(out, core.FieldDetail{Name: "PacketType", Raw: fmt.Sprintf("0x%X", pktType), Value: PacketTypeName(pktType)})
	}
	if len(raw) >= 2 {
		rem := 0
		mult := 1
		for i := 1; i < len(raw) && i <= 4; i++ {
			b := raw[i]
			rem += int(b&0x7F) * mult
			mult *= 128
			if b&0x80 == 0 {
				out = append(out, core.FieldDetail{Name: "RemainingLen", Raw: fmt.Sprintf("%d B", rem), Value: fmt.Sprintf(core.Tr("剩余长度 %d 字节", "Remaining length %d bytes"), rem)})
				break
			}
		}
	}
	if pktID != nil {
		out = append(out, core.FieldDetail{Name: "PacketID", Raw: fmt.Sprintf("0x%04X", *pktID), Value: fmt.Sprintf("%d", *pktID)})
	}
	if detail != "" {
		out = append(out, core.FieldDetail{Name: "Detail", Raw: fmt.Sprintf("%d B", len(raw)), Value: detail})
	}
	return out
}
