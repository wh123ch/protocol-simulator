package oracle

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeTNSFields decodes an Oracle TNS packet header and payload metadata.
func DescribeTNSFields(raw []byte) []core.FieldDetail {
	if len(raw) < TNSHeaderLen {
		return []core.FieldDetail{{Name: "TNS", Raw: formatHex(raw), Value: fmt.Sprintf(core.Tr("长度不足 (%d B)", "Insufficient length (%d B)"), len(raw))}}
	}
	length := binary.BigEndian.Uint16(raw[0:2])
	pktChk := binary.BigEndian.Uint16(raw[2:4])
	pType := raw[4]
	flags := raw[5]
	hdrChk := binary.BigEndian.Uint16(raw[6:8])
	out := []core.FieldDetail{
		{Name: "Length", Raw: fmt.Sprintf("0x%04X", length), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), length)},
		{Name: "PacketChecksum", Raw: fmt.Sprintf("0x%04X", pktChk), Value: core.Tr("TNS 包校验和", "TNS packet checksum")},
		{Name: "Type", Raw: fmt.Sprintf("0x%02X", pType), Value: tnsTypeName(pType)},
		{Name: "Flags", Raw: fmt.Sprintf("0x%02X", flags), Value: core.Tr("TNS 标志字节", "TNS flags byte")},
		{Name: "HeaderChecksum", Raw: fmt.Sprintf("0x%04X", hdrChk), Value: core.Tr("TNS 报头校验和", "TNS header checksum")},
	}
	body := raw[TNSHeaderLen:]
	if len(body) > 0 {
		out = append(out, core.FieldDetail{Name: "BodyLen", Raw: fmt.Sprintf("%d B", len(body)), Value: fmt.Sprintf(core.Tr("负载 %d 字节", "Payload %d bytes"), len(body))})
		if pType == TNSTypeData && len(body) >= 3 {
			dataFlags := binary.BigEndian.Uint16(body[0:2])
			out = append(out, core.FieldDetail{Name: "DataFlags", Raw: fmt.Sprintf("0x%04X", dataFlags), Value: core.Tr("TNS Data 标志", "TNS Data flags")})
			out = append(out, core.FieldDetail{Name: "TTCCode", Raw: fmt.Sprintf("0x%02X", body[2]), Value: fmt.Sprintf(core.Tr("TTC 首字节 0x%02X", "TTC first byte 0x%02X"), body[2])})
		} else {
			preview := string(body)
			if len(preview) > 80 {
				preview = preview[:80] + "..."
			}
			out = append(out, core.FieldDetail{Name: "Payload", Raw: formatHex(body[:min(len(body), 16)]), Value: preview})
		}
	}
	return out
}
