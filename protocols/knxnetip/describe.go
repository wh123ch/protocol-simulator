package knxnetip

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes a KNXnet/IP packet into structured FieldDetail rows.
func DescribeFields(raw []byte) []core.FieldDetail {
	if len(raw) < 6 {
		return nil
	}
	svc := binary.BigEndian.Uint16(raw[2:4])
	total := binary.BigEndian.Uint16(raw[4:6])
	fields := []core.FieldDetail{
		{Name: "Header.Length", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), raw[0])},
		{Name: "Header.Version", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: "KNXnet/IP 1.0"},
		{Name: "Header.ServiceType", Raw: fmt.Sprintf("0x%04X", svc), Value: ServiceName(svc)},
		{Name: "Header.TotalLength", Raw: fmt.Sprintf("0x%04X", total), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), total)},
	}
	body := raw[6:]
	switch svc {
	case SvcTunnellingReq, SvcTunnellingAck:
		if len(body) >= 4 {
			fields = append(fields,
				core.FieldDetail{Name: "Conn.HeaderLen", Raw: fmt.Sprintf("0x%02X", body[0]), Value: fmt.Sprintf("%d", body[0])},
				core.FieldDetail{Name: "Conn.ChannelID", Raw: fmt.Sprintf("0x%02X", body[1]), Value: fmt.Sprintf("%d", body[1])},
				core.FieldDetail{Name: "Conn.SeqCounter", Raw: fmt.Sprintf("0x%02X", body[2]), Value: fmt.Sprintf("%d", body[2])},
				core.FieldDetail{Name: "Conn.Status", Raw: fmt.Sprintf("0x%02X", body[3]), Value: knxStatusName(body[3])},
			)
			if svc == SvcTunnellingReq && len(body) > 4 {
				fields = append(fields, describeCEMIFields(body[4:])...)
			}
		}
	case SvcRoutingInd:
		fields = append(fields, describeCEMIFields(body)...)
	case SvcConnectRes:
		if len(body) >= 2 {
			fields = append(fields,
				core.FieldDetail{Name: "Connect.ChannelID", Raw: fmt.Sprintf("0x%02X", body[0]), Value: fmt.Sprintf("%d", body[0])},
				core.FieldDetail{Name: "Connect.Status", Raw: fmt.Sprintf("0x%02X", body[1]), Value: knxStatusName(body[1])},
			)
		}
	case SvcConnectionStateReq, SvcDisconnectReq:
		if len(body) >= 1 {
			fields = append(fields, core.FieldDetail{Name: "Conn.ChannelID", Raw: fmt.Sprintf("0x%02X", body[0]), Value: fmt.Sprintf("%d", body[0])})
		}
	case SvcConnectionStateRes, SvcDisconnectRes:
		if len(body) >= 2 {
			fields = append(fields,
				core.FieldDetail{Name: "Conn.ChannelID", Raw: fmt.Sprintf("0x%02X", body[0]), Value: fmt.Sprintf("%d", body[0])},
				core.FieldDetail{Name: "Conn.Status", Raw: fmt.Sprintf("0x%02X", body[1]), Value: knxStatusName(body[1])},
			)
		}
	}
	return fields
}

func describeCEMIFields(b []byte) []core.FieldDetail {
	c, err := DecodeCEMI(b)
	if err != nil {
		return []core.FieldDetail{{Name: "cEMI.Error", Value: err.Error()}}
	}
	mc := fmt.Sprintf("0x%02X", c.MsgCode)
	switch c.MsgCode {
	case CEMILDataReq:
		mc += " (L_Data.req)"
	case CEMILDataCon:
		mc += " (L_Data.con)"
	case CEMILDataInd:
		mc += " (L_Data.ind)"
	}
	apci := fmt.Sprintf("0x%04X", c.APCI)
	switch c.APCI {
	case APCIGroupValueRead:
		apci += " (GroupValue_Read)"
	case APCIGroupValueResponse:
		apci += " (GroupValue_Response)"
	case APCIGroupValueWrite:
		apci += " (GroupValue_Write)"
	}
	return []core.FieldDetail{
		{Name: "cEMI.MessageCode", Raw: fmt.Sprintf("0x%02X", c.MsgCode), Value: mc},
		{Name: "cEMI.Ctrl1/Ctrl2", Raw: fmt.Sprintf("0x%02X 0x%02X", c.Ctrl1, c.Ctrl2), Value: fmt.Sprintf("Group=%v Hop=%d", c.IsGroup(), (c.Ctrl2>>4)&0x07)},
		{Name: "cEMI.SrcAddr", Raw: fmt.Sprintf("0x%04X", c.SrcAddr), Value: FormatIndividualAddr(c.SrcAddr)},
		{Name: "cEMI.DstAddr", Raw: fmt.Sprintf("0x%04X", c.DstAddr), Value: FormatGroupAddr(c.DstAddr)},
		{Name: "cEMI.APCI", Raw: fmt.Sprintf("0x%04X", c.APCI), Value: apci},
		{Name: "cEMI.Data", Raw: fmt.Sprintf("% X", c.Data), Value: fmt.Sprintf("compact=%v len=%d", c.Compact, len(c.Data))},
	}
}

func knxStatusName(st byte) string {
	switch st {
	case ErrNoError:
		return "E_NO_ERROR"
	case ErrConnectionID:
		return "E_CONNECTION_ID"
	case ErrConnectionType:
		return "E_CONNECTION_TYPE"
	case ErrConnectionOption:
		return "E_CONNECTION_OPTION"
	case ErrNoMoreConnections:
		return "E_NO_MORE_CONNECTIONS"
	case ErrTunnellingLayer:
		return "E_TUNNELLING_LAYER"
	default:
		return fmt.Sprintf("0x%02X", st)
	}
}
