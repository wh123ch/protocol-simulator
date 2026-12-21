package sparkplugb

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeFields parses a Sparkplug B topic & protobuf payload summary into FieldDetail rows.
func DescribeFields(topic string, payload []byte) []core.FieldDetail {
	parts := strings.Split(topic, "/")
	fields := []core.FieldDetail{
		{Name: "MQTT.Topic", Raw: topic, Value: topic},
	}
	if len(parts) >= 4 {
		fields = append(fields,
			core.FieldDetail{Name: "SPB.Namespace", Raw: parts[0], Value: parts[0]},
			core.FieldDetail{Name: "SPB.GroupID", Raw: parts[1], Value: parts[1]},
			core.FieldDetail{Name: "SPB.MsgType", Raw: parts[2], Value: parts[2]},
			core.FieldDetail{Name: "SPB.EdgeNodeID", Raw: parts[3], Value: parts[3]},
		)
	}
	if len(parts) >= 5 {
		fields = append(fields, core.FieldDetail{Name: "SPB.DeviceID", Raw: parts[4], Value: parts[4]})
	}
	if len(payload) > 0 {
		if pl, err := DecodePayload(payload); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "Payload.Timestamp", Raw: fmt.Sprintf("%d", pl.Timestamp), Value: fmt.Sprintf("%d ms", pl.Timestamp)},
				core.FieldDetail{Name: "Payload.Seq", Raw: fmt.Sprintf("%d", pl.Seq), Value: fmt.Sprintf("%d (0~255)", pl.Seq)},
				core.FieldDetail{Name: "Payload.Metrics", Raw: fmt.Sprintf("%d 项", len(pl.Metrics)), Value: fmt.Sprintf("%d 个指标", len(pl.Metrics))},
			)
		}
	}
	return fields
}
