package enip

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeEncapFields decodes an EtherNet/IP Encapsulation packet (24B header + CPF data).
func DescribeEncapFields(raw []byte) []core.FieldDetail {
	if len(raw) < 24 {
		return []core.FieldDetail{{Name: "ENIP", Raw: FormatHex(raw), Value: fmt.Sprintf(core.Tr("长度不足 (%d B)", "Too short (%d B)"), len(raw))}}
	}
	cmd := binary.LittleEndian.Uint16(raw[0:2])
	length := binary.LittleEndian.Uint16(raw[2:4])
	sess := binary.LittleEndian.Uint32(raw[4:8])
	status := binary.LittleEndian.Uint32(raw[8:12])
	ctx := strings.ToUpper(hex.EncodeToString(raw[12:20]))
	opts := binary.LittleEndian.Uint32(raw[20:24])
	out := []core.FieldDetail{
		{Name: "Command", Raw: fmt.Sprintf("0x%04X", cmd), Value: CmdName(cmd)},
		{Name: "Length", Raw: fmt.Sprintf("0x%04X", length), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), length)},
		{Name: "SessionHandle", Raw: fmt.Sprintf("0x%08X", sess), Value: fmt.Sprintf("%d", sess)},
		{Name: "Status", Raw: fmt.Sprintf("0x%08X", status), Value: fmt.Sprintf("0x%04X", status)},
		{Name: "SenderContext", Raw: ctx, Value: core.Tr("8 字节上下文", "8-byte context")},
		{Name: "Options", Raw: fmt.Sprintf("0x%08X", opts), Value: "Encap Options"},
	}
	if len(raw) > 24 {
		data := raw[24:]
		if cmd == CmdSendRRData || cmd == CmdSendUnitData {
			if len(data) >= 6 {
				iface := binary.LittleEndian.Uint32(data[0:4])
				to := binary.LittleEndian.Uint16(data[4:6])
				out = append(out,
					core.FieldDetail{Name: "InterfaceHandle", Raw: fmt.Sprintf("0x%08X", iface), Value: "CIP (0)"},
					core.FieldDetail{Name: "Timeout", Raw: fmt.Sprintf("%d", to), Value: fmt.Sprintf("%d s", to)},
				)
				if items, err := DecodeCPF(data[6:]); err == nil && len(items) > 0 {
					for i, it := range items {
						out = append(out, core.FieldDetail{
							Name:  fmt.Sprintf("CPF[%d]", i),
							Raw:   fmt.Sprintf("0x%04X", it.TypeID),
							Value: fmt.Sprintf(core.Tr("%d 字节: %s", "%d bytes: %s"), len(it.Data), FormatHex(it.Data[:min(len(it.Data), 16)])),
						})
					}
				}
			}
		} else if items, err := DecodeCPF(data); err == nil && len(items) > 0 {
			for i, it := range items {
				out = append(out, core.FieldDetail{
					Name:  fmt.Sprintf("CPF[%d]", i),
					Raw:   fmt.Sprintf("0x%04X", it.TypeID),
					Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(it.Data)),
				})
			}
		} else {
			out = append(out, core.FieldDetail{Name: "EncapData", Raw: fmt.Sprintf("%d B", len(data)), Value: FormatHex(data[:min(len(data), 16)])})
		}
	}
	return out
}

// DescribeIOUDPFields decodes a UDP 2222 Class 1 Implicit I/O CPF frame.
func DescribeIOUDPFields(raw []byte, connID uint32, dir string) []core.FieldDetail {
	out := []core.FieldDetail{
		{Name: "Transport", Raw: "UDP:2222", Value: core.Tr("Class 1 隐式 I/O (", "Class 1 Implicit I/O (") + dir + ")"},
		{Name: "ConnectionID", Raw: fmt.Sprintf("0x%08X", connID), Value: fmt.Sprintf("%d", connID)},
	}
	if items, err := DecodeCPF(raw); err == nil {
		for i, it := range items {
			out = append(out, core.FieldDetail{
				Name:  fmt.Sprintf("CPF[%d]", i),
				Raw:   fmt.Sprintf("0x%04X", it.TypeID),
				Value: fmt.Sprintf(core.Tr("%d 字节: %s", "%d bytes: %s"), len(it.Data), FormatHex(it.Data[:min(len(it.Data), 16)])),
			})
		}
	}
	return out
}
