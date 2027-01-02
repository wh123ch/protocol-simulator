package vda5050

import (
	"encoding/json"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeMQTTFields builds detailed MQTT 3.1.1 header + packet fields with password redaction.
func DescribeMQTTFields(hdr byte, body []byte) []core.FieldDetail {
	ptype := PacketTypeName(hdr)
	flags := hdr & 0x0F
	out := []core.FieldDetail{
		{Name: "MQTT.Type", Raw: fmt.Sprintf("0x%02X", hdr), Value: ptype},
		{Name: "MQTT.Flags", Raw: fmt.Sprintf("0x%X", flags), Value: fmt.Sprintf("DUP=%d QoS=%d RETAIN=%d", (flags>>3)&1, (flags>>1)&3, flags&1)},
		{Name: "MQTT.RemainingLen", Raw: fmt.Sprintf("%d", len(body)), Value: fmt.Sprintf(core.Tr("剩余长度 %d 字节", "Remaining length %d bytes"), len(body))},
	}

	switch hdr & 0xF0 {
	case 0x10: // CONNECT
		p, err := DecodeConnect(body)
		if err != nil {
			out = append(out, core.FieldDetail{Name: "MQTT.Error", Raw: "", Value: err.Error()})
			return out
		}
		out = append(out,
			core.FieldDetail{Name: "CONNECT.Protocol", Raw: fmt.Sprintf("%s/%d", p.ProtocolName, p.ProtocolLevel), Value: "MQTT 3.1.1"},
			core.FieldDetail{Name: "CONNECT.ClientID", Raw: p.ClientID, Value: p.ClientID},
			core.FieldDetail{Name: "CONNECT.CleanSession", Raw: fmt.Sprintf("%t", p.CleanSession), Value: fmt.Sprintf("%t", p.CleanSession)},
			core.FieldDetail{Name: "CONNECT.KeepAlive", Raw: fmt.Sprintf("%d", p.KeepAlive), Value: fmt.Sprintf("%d s", p.KeepAlive)},
		)
		if p.WillFlag {
			willSummary := string(p.WillMessage)
			var cm ConnectionMsg
			if json.Unmarshal(p.WillMessage, &cm) == nil && cm.ConnectionState != "" {
				willSummary = fmt.Sprintf("connectionState=%s", cm.ConnectionState)
			}
			out = append(out,
				core.FieldDetail{Name: "CONNECT.WillTopic", Raw: p.WillTopic, Value: fmt.Sprintf("%s (QoS=%d, retain=%t)", p.WillTopic, p.WillQoS, p.WillRetain)},
				core.FieldDetail{Name: "CONNECT.WillPayload", Raw: fmt.Sprintf("%d B", len(p.WillMessage)), Value: willSummary},
			)
		}
		if p.UsernameFlag {
			out = append(out, core.FieldDetail{Name: "CONNECT.Username", Raw: p.Username, Value: p.Username})
		}
		if p.PasswordFlag {
			out = append(out, core.FieldDetail{
				Name:  "CONNECT.Password",
				Raw:   "<redacted>",
				Value: core.Tr("******（已脱敏）", "****** (redacted)"),
			})
		}
	case 0x20: // CONNACK
		if len(body) >= 2 {
			out = append(out,
				core.FieldDetail{Name: "CONNACK.SessionPresent", Raw: fmt.Sprintf("0x%02X", body[0]), Value: fmt.Sprintf("%t", body[0]&1 != 0)},
				core.FieldDetail{Name: "CONNACK.ReturnCode", Raw: fmt.Sprintf("0x%02X", body[1]), Value: ConnackCodeText(body[1])},
			)
		}
	case 0x30: // PUBLISH
		topic, payload, qos, retain, _, pktID, err := DecodePublish(hdr, body)
		if err != nil {
			out = append(out, core.FieldDetail{Name: "PUBLISH.Error", Raw: "", Value: err.Error()})
			return out
		}
		return DescribeVDA5050PublishFields(hdr, body, topic, qos, retain, pktID, payload)
	case 0x40, 0x50, 0x60, 0x70, 0xB0: // PUBACK / PUBREC / PUBREL / PUBCOMP / UNSUBACK
		if id, err := DecodePacketID(body); err == nil {
			out = append(out, core.FieldDetail{Name: "MQTT.PacketID", Raw: fmt.Sprintf("0x%04X", id), Value: fmt.Sprintf("%d", id)})
		}
	case 0x80: // SUBSCRIBE
		if id, filters, err := DecodeSubscribe(body); err == nil {
			out = append(out, core.FieldDetail{Name: "MQTT.PacketID", Raw: fmt.Sprintf("0x%04X", id), Value: fmt.Sprintf("%d", id)})
			parts := make([]string, 0, len(filters))
			for _, f := range filters {
				parts = append(parts, fmt.Sprintf("%s (QoS=%d)", f.Filter, f.QoS))
			}
			out = append(out, core.FieldDetail{Name: "SUBSCRIBE.Filters", Raw: fmt.Sprintf("%d", len(filters)), Value: strings.Join(parts, ", ")})
		}
	case 0x90: // SUBACK
		if len(body) >= 3 {
			if id, err := DecodePacketID(body); err == nil {
				out = append(out, core.FieldDetail{Name: "MQTT.PacketID", Raw: fmt.Sprintf("0x%04X", id), Value: fmt.Sprintf("%d", id)})
			}
			codes := make([]string, 0, len(body)-2)
			for _, c := range body[2:] {
				codes = append(codes, fmt.Sprintf("0x%02X", c))
			}
			out = append(out, core.FieldDetail{Name: "SUBACK.ReturnCodes", Raw: strings.Join(codes, " "), Value: strings.Join(codes, ", ")})
		}
	case 0xA0: // UNSUBSCRIBE
		if id, filters, err := DecodeUnsubscribe(body); err == nil {
			out = append(out, core.FieldDetail{Name: "MQTT.PacketID", Raw: fmt.Sprintf("0x%04X", id), Value: fmt.Sprintf("%d", id)})
			out = append(out, core.FieldDetail{Name: "UNSUBSCRIBE.Filters", Raw: fmt.Sprintf("%d", len(filters)), Value: strings.Join(filters, ", ")})
		}
	case 0xC0:
		out = append(out, core.FieldDetail{Name: "MQTT.Control", Raw: "C0 00", Value: core.Tr("心跳请求 PINGREQ", "Keepalive PINGREQ")})
	case 0xD0:
		out = append(out, core.FieldDetail{Name: "MQTT.Control", Raw: "D0 00", Value: core.Tr("心跳响应 PINGRESP", "Keepalive PINGRESP")})
	case 0xE0:
		out = append(out, core.FieldDetail{Name: "MQTT.Control", Raw: "E0 00", Value: core.Tr("优雅断开 DISCONNECT", "Graceful DISCONNECT")})
	}
	return out
}

// DescribeVDA5050PublishFields decodes MQTT fixed header + VDA 5050 topic + JSON header/body fields.
func DescribeVDA5050PublishFields(hdr byte, body []byte, topic string, qos byte, retain bool, pktID *uint16, payload []byte) []core.FieldDetail {
	flags := hdr & 0x0F
	out := []core.FieldDetail{
		{Name: "MQTT.Type", Raw: fmt.Sprintf("0x%02X", hdr), Value: "PUBLISH"},
		{Name: "MQTT.Flags", Raw: fmt.Sprintf("0x%X", flags), Value: fmt.Sprintf("DUP=%d QoS=%d RETAIN=%t", (flags>>3)&1, qos, retain)},
		{Name: "MQTT.RemainingLen", Raw: fmt.Sprintf("%d", len(body)), Value: fmt.Sprintf(core.Tr("剩余长度 %d 字节", "Remaining length %d bytes"), len(body))},
	}
	if pktID != nil {
		out = append(out, core.FieldDetail{Name: "MQTT.PacketID", Raw: fmt.Sprintf("0x%04X", *pktID), Value: fmt.Sprintf("%d", *pktID)})
	}
	out = append(out, core.FieldDetail{Name: "MQTT.Topic", Raw: topic, Value: topic})

	ti, err := ParseTopic(topic)
	if err == nil {
		out = append(out,
			core.FieldDetail{Name: "VDA.Interface", Raw: ti.InterfaceName, Value: ti.InterfaceName},
			core.FieldDetail{Name: "VDA.MajorVer", Raw: ti.MajorVersion, Value: ti.MajorVersion},
			core.FieldDetail{Name: "VDA.Manufacturer", Raw: ti.Manufacturer, Value: ti.Manufacturer},
			core.FieldDetail{Name: "VDA.Serial", Raw: ti.SerialNumber, Value: ti.SerialNumber},
			core.FieldDetail{Name: "VDA.Subtopic", Raw: ti.Subtopic, Value: ti.Subtopic},
		)
	}
	if len(payload) == 0 {
		out = append(out, core.FieldDetail{Name: "Payload", Raw: "0 B", Value: core.Tr("空载荷（清除保留消息）", "Empty payload (clear retained)")})
		return out
	}

	var h Header
	if jerr := json.Unmarshal(payload, &h); jerr != nil {
		out = append(out, core.FieldDetail{Name: "Payload.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: fmt.Sprintf(core.Tr("JSON 解析失败: %v", "JSON parse error: %v"), jerr)})
		return out
	}
	out = append(out,
		core.FieldDetail{Name: "Header.ID", Raw: fmt.Sprintf("%d", h.HeaderID), Value: fmt.Sprintf("%d", h.HeaderID)},
		core.FieldDetail{Name: "Header.Timestamp", Raw: h.Timestamp, Value: h.Timestamp},
		core.FieldDetail{Name: "Header.Version", Raw: h.Version, Value: h.Version},
	)

	switch ti.Subtopic {
	case TopicConnection:
		var m ConnectionMsg
		if json.Unmarshal(payload, &m) == nil {
			out = append(out, core.FieldDetail{Name: "Connection.State", Raw: m.ConnectionState, Value: m.ConnectionState})
		}
	case TopicOrder:
		var m OrderMsg
		if json.Unmarshal(payload, &m) == nil {
			actCount := 0
			relNodes := 0
			for _, n := range m.Nodes {
				actCount += len(n.Actions)
				if n.Released {
					relNodes++
				}
			}
			for _, e := range m.Edges {
				actCount += len(e.Actions)
			}
			out = append(out,
				core.FieldDetail{Name: "Order.ID", Raw: m.OrderID, Value: fmt.Sprintf("%s (update=%d)", m.OrderID, m.OrderUpdateID)},
				core.FieldDetail{Name: "Order.Nodes", Raw: fmt.Sprintf("%d", len(m.Nodes)), Value: fmt.Sprintf(core.Tr("%d 节点 (%d 已放行)", "%d nodes (%d released)"), len(m.Nodes), relNodes)},
				core.FieldDetail{Name: "Order.Edges", Raw: fmt.Sprintf("%d", len(m.Edges)), Value: fmt.Sprintf(core.Tr("%d 边", "%d edges"), len(m.Edges))},
				core.FieldDetail{Name: "Order.Actions", Raw: fmt.Sprintf("%d", actCount), Value: fmt.Sprintf(core.Tr("%d 动作", "%d actions"), actCount)},
			)
		}
	case TopicInstantActions:
		var m InstantActionsMsg
		if json.Unmarshal(payload, &m) == nil {
			types := make([]string, 0, len(m.Actions))
			for _, a := range m.Actions {
				types = append(types, fmt.Sprintf("%s(%s)", a.ActionType, a.ActionID))
			}
			out = append(out,
				core.FieldDetail{Name: "InstantActions.Count", Raw: fmt.Sprintf("%d", len(m.Actions)), Value: fmt.Sprintf(core.Tr("%d 个即时动作", "%d instant actions"), len(m.Actions))},
				core.FieldDetail{Name: "InstantActions.Types", Raw: "", Value: strings.Join(types, ", ")},
			)
		}
	case TopicState:
		var m StateMsg
		if json.Unmarshal(payload, &m) == nil {
			pos := "-"
			if m.AGVPosition != nil {
				pos = fmt.Sprintf("(%.2f, %.2f, %.2f rad) map=%s", m.AGVPosition.X, m.AGVPosition.Y, m.AGVPosition.Theta, m.AGVPosition.MapID)
			}
			vel := "-"
			if m.Velocity != nil {
				vel = fmt.Sprintf("vx=%.2f vy=%.2f ω=%.2f", m.Velocity.Vx, m.Velocity.Vy, m.Velocity.Omega)
			}
			out = append(out,
				core.FieldDetail{Name: "State.OrderID", Raw: m.OrderID, Value: fmt.Sprintf("%s (update=%d)", m.OrderID, m.OrderUpdateID)},
				core.FieldDetail{Name: "State.LastNode", Raw: m.LastNodeID, Value: fmt.Sprintf("%s (seq=%d)", m.LastNodeID, m.LastNodeSequenceID)},
				core.FieldDetail{Name: "State.Driving", Raw: fmt.Sprintf("%t", m.Driving), Value: fmt.Sprintf("driving=%t paused=%t newBase=%t", m.Driving, m.Paused, m.NewBaseRequest)},
				core.FieldDetail{Name: "State.Battery", Raw: fmt.Sprintf("%.1f%%", m.BatteryState.BatteryCharge), Value: fmt.Sprintf("%.1f%% charging=%t", m.BatteryState.BatteryCharge, m.BatteryState.Charging)},
				core.FieldDetail{Name: "State.Position", Raw: pos, Value: pos},
				core.FieldDetail{Name: "State.Velocity", Raw: vel, Value: vel},
				core.FieldDetail{Name: "State.OperatingMode", Raw: m.OperatingMode, Value: m.OperatingMode},
				core.FieldDetail{Name: "State.Safety", Raw: m.SafetyState.EStop, Value: fmt.Sprintf("eStop=%s fieldViolation=%t", m.SafetyState.EStop, m.SafetyState.FieldViolation)},
				core.FieldDetail{Name: "State.Remaining", Raw: fmt.Sprintf("N=%d E=%d", len(m.NodeStates), len(m.EdgeStates)), Value: fmt.Sprintf("nodeStates=%d edgeStates=%d actionStates=%d errors=%d", len(m.NodeStates), len(m.EdgeStates), len(m.ActionStates), len(m.Errors))},
			)
		}
	case TopicVisualization:
		var m VisualizationMsg
		if json.Unmarshal(payload, &m) == nil {
			if m.AGVPosition != nil {
				p := fmt.Sprintf("(%.2f, %.2f, %.2f rad) map=%s init=%t", m.AGVPosition.X, m.AGVPosition.Y, m.AGVPosition.Theta, m.AGVPosition.MapID, m.AGVPosition.PositionInitialized)
				out = append(out, core.FieldDetail{Name: "Vis.Position", Raw: p, Value: p})
			}
			if m.Velocity != nil {
				v := fmt.Sprintf("vx=%.2f vy=%.2f ω=%.2f", m.Velocity.Vx, m.Velocity.Vy, m.Velocity.Omega)
				out = append(out, core.FieldDetail{Name: "Vis.Velocity", Raw: v, Value: v})
			}
		}
	case TopicFactsheet:
		var m FactsheetMsg
		if json.Unmarshal(payload, &m) == nil {
			out = append(out,
				core.FieldDetail{Name: "Factsheet.Series", Raw: m.TypeSpecification.SeriesName, Value: m.TypeSpecification.SeriesName},
				core.FieldDetail{Name: "Factsheet.Kinematic", Raw: m.TypeSpecification.AGVKinematic, Value: fmt.Sprintf("%s / %s", m.TypeSpecification.AGVKinematic, m.TypeSpecification.AGVClass)},
				core.FieldDetail{Name: "Factsheet.MaxLoad", Raw: fmt.Sprintf("%.1f", m.TypeSpecification.MaxLoadMass), Value: fmt.Sprintf("%.1f kg", m.TypeSpecification.MaxLoadMass)},
				core.FieldDetail{Name: "Factsheet.Actions", Raw: fmt.Sprintf("%d", len(m.ProtocolFeatures.AGVActions)), Value: fmt.Sprintf(core.Tr("%d 种支持动作", "%d supported actions"), len(m.ProtocolFeatures.AGVActions))},
			)
		}
	default:
		out = append(out, core.FieldDetail{Name: "Payload.Size", Raw: fmt.Sprintf("%d", len(payload)), Value: fmt.Sprintf("%d B", len(payload))})
	}
	return out
}
