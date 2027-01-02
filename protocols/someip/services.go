package someip

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

// MethodDef describes an RPC method on a SOME/IP service.
type MethodDef struct {
	MethodID    uint16 `json:"methodId"`
	Name        string `json:"name"`
	Kind        string `json:"kind"` // "rr" (Request/Response) | "ff" (Fire&Forget REQUEST_NO_RETURN)
	Description string `json:"description"`
}

// EventDef describes an event emitted under an eventgroup.
type EventDef struct {
	EventID     uint16 `json:"eventId"` // bit 15 = 1 (e.g. 0x8001)
	Name        string `json:"name"`
	Description string `json:"description"`
}

// EventgroupDef groups related events for SOME/IP-SD subscription.
type EventgroupDef struct {
	EventgroupID uint16     `json:"eventgroupId"`
	Name         string     `json:"name"`
	Events       []EventDef `json:"events"`
}

// ServiceDef describes a demo AUTOSAR SOME/IP service instance.
type ServiceDef struct {
	ServiceID    uint16          `json:"serviceId"`
	InstanceID   uint16          `json:"instanceId"`
	MajorVersion byte            `json:"majorVersion"`
	MinorVersion uint32          `json:"minorVersion"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Methods      []MethodDef     `json:"methods"`
	Eventgroups  []EventgroupDef `json:"eventgroups"`
}

// DefaultDemoServices returns the built-in AUTOSAR demo service catalog.
func DefaultDemoServices() []ServiceDef {
	return []ServiceDef{
		{
			ServiceID:    0x1234,
			InstanceID:   0x0001,
			MajorVersion: 1,
			MinorVersion: 0,
			Name:         "VehicleState",
			Description:  "车辆状态服务 (车速/驾驶模式/里程重置)",
			Methods: []MethodDef{
				{MethodID: 0x0001, Name: "GetSpeed", Kind: "rr", Description: "返回 float32 BE 车速 (km/h)"},
				{MethodID: 0x0002, Name: "SetDriveMode", Kind: "rr", Description: "入参 1B (0=Eco,1=Comfort,2=Sport)"},
				{MethodID: 0x0003, Name: "ResetTrip", Kind: "ff", Description: "Fire&Forget 重置里程 (REQUEST_NO_RETURN)"},
			},
			Eventgroups: []EventgroupDef{
				{
					EventgroupID: 0x0001,
					Name:         "VehicleTelemetry",
					Events: []EventDef{
						{EventID: 0x8001, Name: "SpeedEvent", Description: "float32 speed + uint16 rpm + uint8 mode + uint8 gear"},
					},
				},
			},
		},
		{
			ServiceID:    0x2000,
			InstanceID:   0x0001,
			MajorVersion: 1,
			MinorVersion: 0,
			Name:         "ClimateControl",
			Description:  "空调温控服务 (舱温/目标温度/AC开关)",
			Methods: []MethodDef{
				{MethodID: 0x0001, Name: "GetCabinTemp", Kind: "rr", Description: "返回 float32 BE 舱内温度 (°C)"},
				{MethodID: 0x0002, Name: "SetTargetTemp", Kind: "rr", Description: "入参 float32 BE 目标温度 (°C)"},
				{MethodID: 0x0003, Name: "ToggleAC", Kind: "rr", Description: "切换空调开关，返回 1B (0/1)"},
			},
			Eventgroups: []EventgroupDef{
				{
					EventgroupID: 0x0001,
					Name:         "ClimateStatus",
					Events: []EventDef{
						{EventID: 0x8001, Name: "TempEvent", Description: "float32 cabinTemp + float32 targetTemp + uint8 acOn"},
					},
				},
			},
		},
	}
}

func cloneServices(in []ServiceDef) []ServiceDef {
	out := make([]ServiceDef, len(in))
	for i, s := range in {
		cp := s
		cp.Methods = append([]MethodDef(nil), s.Methods...)
		cp.Eventgroups = make([]EventgroupDef, len(s.Eventgroups))
		for j, eg := range s.Eventgroups {
			egcp := eg
			egcp.Events = append([]EventDef(nil), eg.Events...)
			cp.Eventgroups[j] = egcp
		}
		out[i] = cp
	}
	return out
}

func DriveModeName(m byte) string {
	switch m {
	case 0:
		return "Eco"
	case 1:
		return "Comfort"
	case 2:
		return "Sport"
	default:
		return fmt.Sprintf("Unknown(%d)", m)
	}
}

func LookupServiceName(serviceID uint16) string {
	switch serviceID {
	case 0x1234:
		return "VehicleState"
	case 0x2000:
		return "ClimateControl"
	default:
		return ""
	}
}

func LookupMethodOrEventName(serviceID, methodID uint16) string {
	switch serviceID {
	case 0x1234:
		switch methodID {
		case 0x0001:
			return "GetSpeed"
		case 0x0002:
			return "SetDriveMode"
		case 0x0003:
			return "ResetTrip"
		case 0x8001:
			return "SpeedEvent"
		}
	case 0x2000:
		switch methodID {
		case 0x0001:
			return "GetCabinTemp"
		case 0x0002:
			return "SetTargetTemp"
		case 0x0003:
			return "ToggleAC"
		case 0x8001:
			return "TempEvent"
		}
	}
	return ""
}

func EncodeFloat32BE(v float32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], math.Float32bits(v))
	return b[:]
}

func DecodeFloat32BE(b []byte) (float32, bool) {
	if len(b) < 4 {
		return 0, false
	}
	return math.Float32frombits(binary.BigEndian.Uint32(b[0:4])), true
}

func EncodeSpeedEvent(speed float32, rpm uint16, mode, gear byte) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[0:4], math.Float32bits(speed))
	binary.BigEndian.PutUint16(b[4:6], rpm)
	b[6] = mode
	b[7] = gear
	return b
}

func EncodeTempEvent(cabinTemp, targetTemp float32, acOn bool) []byte {
	b := make([]byte, 9)
	binary.BigEndian.PutUint32(b[0:4], math.Float32bits(cabinTemp))
	binary.BigEndian.PutUint32(b[4:8], math.Float32bits(targetTemp))
	if acOn {
		b[8] = 1
	}
	return b
}

// DecodeDemoPayloadPreview decodes known demo payloads into a concise human-readable string.
func DecodeDemoPayloadPreview(serviceID, methodID uint16, msgType byte, payload []byte) string {
	if len(payload) == 0 {
		return "(empty)"
	}
	base := msgType & MsgTypeNoFlagsMask
	switch serviceID {
	case 0x1234:
		switch methodID {
		case 0x0001: // GetSpeed
			if base == MsgTypeResponse && len(payload) == 4 {
				v, _ := DecodeFloat32BE(payload)
				return fmt.Sprintf("speed=%.2f km/h", v)
			}
		case 0x0002: // SetDriveMode
			if len(payload) == 1 {
				return fmt.Sprintf("mode=%d (%s)", payload[0], DriveModeName(payload[0]))
			}
		case 0x8001: // SpeedEvent
			if len(payload) == 8 {
				spd := math.Float32frombits(binary.BigEndian.Uint32(payload[0:4]))
				rpm := binary.BigEndian.Uint16(payload[4:6])
				return fmt.Sprintf("speed=%.2f km/h, rpm=%d, mode=%s, gear=%d", spd, rpm, DriveModeName(payload[6]), payload[7])
			}
		}
	case 0x2000:
		switch methodID {
		case 0x0001, 0x0002: // GetCabinTemp / SetTargetTemp
			if len(payload) == 4 {
				v, _ := DecodeFloat32BE(payload)
				return fmt.Sprintf("temp=%.2f C", v)
			}
		case 0x0003: // ToggleAC
			if len(payload) == 1 {
				return fmt.Sprintf("acOn=%v", payload[0] != 0)
			}
		case 0x8001: // TempEvent
			if len(payload) == 9 {
				cab := math.Float32frombits(binary.BigEndian.Uint32(payload[0:4]))
				tgt := math.Float32frombits(binary.BigEndian.Uint32(payload[4:8]))
				return fmt.Sprintf("cabin=%.2f C, target=%.2f C, acOn=%v", cab, tgt, payload[8] != 0)
			}
		}
	}
	if isPrintableASCII(payload) {
		return fmt.Sprintf("%q (%dB)", string(payload), len(payload))
	}
	return fmt.Sprintf("%d B [%s]", len(payload), strings.ToUpper(toHexUpper(payload)))
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}
