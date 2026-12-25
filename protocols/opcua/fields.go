package opcua

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeUACPFields decodes an OPC UA Binary UACP chunk header (HEL/ACK/ERR/OPN/CLO/MSG).
func DescribeUACPFields(raw []byte, serviceName string) []core.FieldDetail {
	if len(raw) < 8 {
		return []core.FieldDetail{{Name: "UACP", Raw: FormatHex(raw), Value: fmt.Sprintf("长度不足 (%d B)", len(raw))}}
	}
	msgType := string(raw[0:3])
	chunkType := string(raw[3:4])
	msgSize := binary.LittleEndian.Uint32(raw[4:8])
	out := []core.FieldDetail{
		{Name: "MessageType", Raw: msgType, Value: "OPC UA UACP " + msgType},
		{Name: "ChunkType", Raw: chunkType, Value: "F=Final / C=Intermediate / A=Abort"},
		{Name: "MessageSize", Raw: fmt.Sprintf("0x%08X", msgSize), Value: fmt.Sprintf("%d 字节", msgSize)},
	}
	switch msgType {
	case "HEL":
		if len(raw) >= 28 {
			out = append(out,
				core.FieldDetail{Name: "ProtocolVersion", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[8:12])), Value: "UACP 版本"},
				core.FieldDetail{Name: "RecvBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[12:16])), Value: "接收缓冲字节"},
				core.FieldDetail{Name: "SendBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[16:20])), Value: "发送缓冲字节"},
				core.FieldDetail{Name: "MaxMsgSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[20:24])), Value: "最大消息字节"},
			)
		}
	case "ACK":
		if len(raw) >= 28 {
			out = append(out,
				core.FieldDetail{Name: "ProtocolVersion", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[8:12])), Value: "UACP 版本"},
				core.FieldDetail{Name: "RecvBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[12:16])), Value: "协商接收缓冲"},
				core.FieldDetail{Name: "SendBufSize", Raw: fmt.Sprintf("%d", binary.LittleEndian.Uint32(raw[16:20])), Value: "协商发送缓冲"},
			)
		}
	case "ERR":
		if len(raw) >= 12 {
			code := binary.LittleEndian.Uint32(raw[8:12])
			out = append(out, core.FieldDetail{Name: "StatusCode", Raw: fmt.Sprintf("0x%08X", code), Value: StatusCodeName(code)})
			if _, reason, err := ParseERR(raw[8:]); err == nil && reason != "" {
				out = append(out, core.FieldDetail{Name: "Reason", Raw: reason, Value: "错误原因说明"})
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
				core.FieldDetail{Name: "TokenId", Raw: fmt.Sprintf("%d", tok), Value: "安全令牌 ID"},
				core.FieldDetail{Name: "SequenceNumber", Raw: fmt.Sprintf("%d", seq), Value: "序号"},
				core.FieldDetail{Name: "RequestId", Raw: fmt.Sprintf("%d", rid), Value: "请求 ID"},
			)
		}
	}
	if serviceName != "" {
		out = append(out, core.FieldDetail{Name: "Service", Raw: serviceName, Value: "OPC UA 服务"})
	}
	return out
}

// DescribeServiceBodyFields decodes an OPC UA encoded service body (NodeID + reqId + size).
func DescribeServiceBodyFields(body []byte, serviceID uint32, reqID uint32) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "ServiceTypeID", Raw: fmt.Sprintf("i=%d", serviceID), Value: ServiceName(serviceID)},
		{Name: "RequestId", Raw: fmt.Sprintf("%d", reqID), Value: "安全通道请求 ID"},
		{Name: "BodyLen", Raw: fmt.Sprintf("%d B", len(body)), Value: fmt.Sprintf("编码服务体 %d 字节", len(body))},
		{Name: "BodyHex", Raw: FormatHex(body[:min(len(body), 16)]), Value: "UA Binary 起始字节"},
	}
}
