package bacnetip

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const ServerConfigFileName = "bacnet-ip-server.json"

type PrioritySlot struct {
	Active bool  `json:"active"`
	Value  Value `json:"value"`
}

type BACnetObject struct {
	Type              uint16         `json:"type"`
	Instance          uint32         `json:"instance"`
	Name              string         `json:"name"`
	Description       string         `json:"description"`
	PresentValue      Value          `json:"presentValue"`
	Units             uint32         `json:"units,omitempty"`
	COVIncrement      float64        `json:"covIncrement,omitempty"`
	OutOfService      bool           `json:"outOfService,omitempty"`
	Writable          bool           `json:"writable,omitempty"`
	Commandable       bool           `json:"commandable,omitempty"`
	RelinquishDefault *Value         `json:"relinquishDefault,omitempty"`
	PriorityArray     []PrioritySlot `json:"priorityArray,omitempty"` // 16 slots (index 0 => priority 1)
	NumberOfStates    uint32         `json:"numberOfStates,omitempty"`
	AutoSim           bool           `json:"autoSim,omitempty"`
	FileType          string         `json:"fileType,omitempty"`
	FileContent       string         `json:"fileContent,omitempty"`
}

func (o *BACnetObject) OID() ObjectID {
	return ObjectID{Type: o.Type, Instance: o.Instance}
}

func (o *BACnetObject) EnsurePriorityArray() {
	if !o.Commandable {
		return
	}
	if len(o.PriorityArray) != 16 {
		o.PriorityArray = make([]PrioritySlot, 16)
	}
	if o.RelinquishDefault == nil {
		def := o.PresentValue
		o.RelinquishDefault = &def
	}
}

func (o *BACnetObject) RecomputePresentValue() {
	if !o.Commandable || o.OutOfService {
		return
	}
	o.EnsurePriorityArray()
	for i := 0; i < 16; i++ {
		if o.PriorityArray[i].Active {
			o.PresentValue = o.PriorityArray[i].Value
			return
		}
	}
	if o.RelinquishDefault != nil {
		o.PresentValue = *o.RelinquishDefault
	}
}

type ServerConfig struct {
	Host             string         `json:"host"`
	Port             int            `json:"port"`
	DeviceID         uint32         `json:"deviceId"`
	DeviceName       string         `json:"deviceName"`
	VendorID         uint32         `json:"vendorId"`
	VendorName       string         `json:"vendorName"`
	ModelName        string         `json:"modelName"`
	FirmwareRevision string         `json:"firmwareRevision"`
	AppVersion       string         `json:"appVersion"`
	Password         string         `json:"password"`
	MaxAPDU          uint32         `json:"maxApdu"`
	AutoSimEnabled   bool           `json:"autoSimEnabled"`
	SimIntervalMs    int            `json:"simIntervalMs"`
	Objects          []BACnetObject `json:"objects"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	valveDef := Value{Kind: "real", Float: 25}
	fanDef := Value{Kind: "enum", Uint: 0}
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		DeviceID:         1001,
		DeviceName:       "ProtoSim-BACnet-Device",
		VendorID:         999,
		VendorName:       "ProtoSim",
		ModelName:        "PS-BAC-135",
		FirmwareRevision: "1.0.0",
		AppVersion:       "1.0.0",
		Password:         "",
		MaxAPDU:          1476,
		AutoSimEnabled:   false,
		SimIntervalMs:    2000,
		Objects: []BACnetObject{
			{
				Type: ObjAnalogInput, Instance: 0, Name: "AI_ZoneTemp", Description: "Zone Temperature (°C)",
				PresentValue: Value{Kind: "real", Float: 22.5}, Units: 62, COVIncrement: 0.5, AutoSim: true,
			},
			{
				Type: ObjAnalogOutput, Instance: 0, Name: "AO_ValvePos", Description: "Chilled Water Valve (%)",
				PresentValue: Value{Kind: "real", Float: 25}, Units: 98, COVIncrement: 1.0,
				Writable: true, Commandable: true, RelinquishDefault: &valveDef, PriorityArray: make([]PrioritySlot, 16),
			},
			{
				Type: ObjAnalogValue, Instance: 0, Name: "AV_TempSetpoint", Description: "Temperature Setpoint (°C)",
				PresentValue: Value{Kind: "real", Float: 23.0}, Units: 62, COVIncrement: 0.2, Writable: true,
			},
			{
				Type: ObjBinaryInput, Instance: 0, Name: "BI_DoorContact", Description: "Room Door Contact",
				PresentValue: Value{Kind: "enum", Uint: 0}, AutoSim: false,
			},
			{
				Type: ObjBinaryOutput, Instance: 0, Name: "BO_FanCmd", Description: "Supply Fan Command",
				PresentValue: Value{Kind: "enum", Uint: 0}, Writable: true, Commandable: true,
				RelinquishDefault: &fanDef, PriorityArray: make([]PrioritySlot, 16),
			},
			{
				Type: ObjBinaryValue, Instance: 0, Name: "BV_Occupancy", Description: "Occupancy Status",
				PresentValue: Value{Kind: "enum", Uint: 1}, Writable: true,
			},
			{
				Type: ObjMultiStateValue, Instance: 0, Name: "MSV_HVACMode", Description: "1=Off 2=Heat 3=Cool 4=Auto",
				PresentValue: Value{Kind: "unsigned", Uint: 4}, NumberOfStates: 4, Writable: true,
			},
			{
				Type: ObjFile, Instance: 0, Name: "FILE_Config", Description: "Controller Configuration Sample",
				FileType: "text/plain", FileContent: "# ProtoSim BACnet/IP sample file\nzone=Zone-A\nsetpoint=23.0\n",
				Writable: true,
			},
		},
	}
}

type ClientConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	TimeoutMs        int    `json:"timeoutMs"`
	MaxRetries       int    `json:"maxRetries"`
	UseBroadcast     bool   `json:"useBroadcast"`
	LocalPort        int    `json:"localPort"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:       "127.0.0.1",
		Port:       DefaultPort,
		TimeoutMs:  2500,
		MaxRetries: 1,
		LocalPort:  0,
	}
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	IntervalMs int    `json:"intervalMs"`
	ObjType    uint16 `json:"objType"`
	Instance   uint32 `json:"instance"`
	PropertyID uint32 `json:"propertyId"`
	ArrayIndex *int32 `json:"arrayIndex,omitempty"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	OKCount    uint64 `json:"okCount"`
	ErrCount   uint64 `json:"errCount"`
	LastRttMs  int64  `json:"lastRttMs"`
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	if err := json.Unmarshal(b, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if fc.Server.Port <= 0 {
		fc.Server.Port = DefaultPort
	}
	if fc.Server.MaxAPDU < 50 {
		fc.Server.MaxAPDU = 1476
	}
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
