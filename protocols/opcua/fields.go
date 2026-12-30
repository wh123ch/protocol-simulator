package opcua

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeUACPFields decodes an OPC UA Binary UACP chunk header (HEL/ACK/ERR/OPN/CLO/MSG).
func DescribeUACPFields(raw []byte, serviceName string) []core.FieldDetail {
	if len(raw) < 8 {
		return []core.FieldDetail{{Name: "UACP", Raw: FormatHex(raw), Value: fmt.Sprintf(core.Tr("长度不足 (%d B)", "Too short (%d B)"), len(raw))}}
	}
	msgType := string(raw[0:3])
	chunkType := string(raw[3:4])
	msgSize := binary.LittleEndian.Uint32(raw[4:8])
	out := []core.FieldDetail{
		{Name: "MessageType", Raw: msgType, Value: "OPC UA UACP " + msgType},
		{Name: "ChunkType", Raw: chunkType, Value: "F=Final / C=Intermediate / A=Abort"},
		{Name: "MessageSize", Raw: fmt.Sprintf("0x%08X", msgSize), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), msgSize)},
	}
	switch msgType {
	case "HEL":
		if len(raw) >= 28 {
			out = append(out,
				core.FieldDetail{Name: "ProtocolVersion", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[8:12])), Value: core.Tr("UACP 版本", "UACP version")},
				core.FieldDetail{Name: "RecvBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[12:16])), Value: core.Tr("接收缓冲字节", "Receive buffer bytes")},
				core.FieldDetail{Name: "SendBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[16:20])), Value: core.Tr("发送缓冲字节", "Send buffer bytes")},
				core.FieldDetail{Name: "MaxMsgSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[20:24])), Value: core.Tr("最大消息字节", "Max message bytes")},
			)
		}
	case "ACK":
		if len(raw) >= 28 {
			out = append(out,
				core.FieldDetail{Name: "ProtocolVersion", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[8:12])), Value: core.Tr("UACP 版本", "UACP version")},
				core.FieldDetail{Name: "RecvBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[12:16])), Value: core.Tr("协商接收缓冲", "Negotiated receive buffer")},
				core.FieldDetail{Name: "SendBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[16:20])), Value: core.Tr("协商发送缓冲", "Negotiated send buffer")},
			)
		}
	case "ERR":
		if len(raw) >= 12 {
			code := binary.LittleEndian.Uint32(raw[8:12])
			out = append(out, core.FieldDetail{Name: "StatusCode", Raw: fmt.Sprintf("0x%08X", code), Value: StatusCodeName(code)})
			if _, reason, err := ParseERR(raw[8:]); err == nil && reason != "" {
				out = append(out, core.FieldDetail{Name: "Reason", Raw: reason, Value: core.Tr("错误原因说明", "Error reason")})
			}
		}
	case "OPN", "MSG", "CLO":
		if len(raw) >= 12 {
			chID := binary.LittleEndian.Uint32(raw[8:12])
			out = append(out, core.FieldDetail{Name: "SecureChannelId", Raw: fmt.Sprintf("0x%08X", chID), Value: fmt.Sprintf("%d", chID)})
		}
		if (msgType == "MSG" || msgType == "CLO") && len(raw) >= 24 {
			tok := binary.LittleEndian.Uint32(raw[12:16])
			seq := binary.LittleEndian.Uint32(raw[16:20])
			rid := binary.LittleEndian.Uint32(raw[20:24])
			out = append(out,
				core.FieldDetail{Name: "TokenId", Raw: fmt.Sprintf("%d", tok), Value: core.Tr("安全令牌 ID", "Security token ID")},
				core.FieldDetail{Name: "SequenceNumber", Raw: fmt.Sprintf("%d", seq), Value: core.Tr("序号", "Sequence number")},
				core.FieldDetail{Name: "RequestId", Raw: fmt.Sprintf("%d", rid), Value: core.Tr("请求 ID", "Request ID")},
			)
		}
	}
	if serviceName != "" {
		out = append(out, core.FieldDetail{Name: "Service", Raw: serviceName, Value: core.Tr("OPC UA 服务", "OPC UA service")})
	}
	return out
}

// DescribeServiceBodyFields decodes an OPC UA encoded service body (NodeID + reqId + size).
func DescribeServiceBodyFields(body []byte, serviceID uint32, reqID uint32) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "ServiceTypeID", Raw: fmt.Sprintf("i=%d", serviceID), Value: ServiceName(serviceID)},
		{Name: "RequestId", Raw: fmt.Sprintf("%d", reqID), Value: core.Tr("安全通道请求 ID", "Secure channel request ID")},
		{Name: "BodyLen", Raw: fmt.Sprintf("%d B", len(body)), Value: fmt.Sprintf(core.Tr("编码服务体 %d 字节", "Encoded service body %d bytes"), len(body))},
		{Name: "BodyHex", Raw: FormatHex(body[:min(len(body), 16)]), Value: core.Tr("UA Binary 起始字节", "UA Binary leading bytes")},
	}
}
