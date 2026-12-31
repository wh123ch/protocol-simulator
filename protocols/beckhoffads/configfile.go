package beckhoffads

import (
	"strings"

	"protosim/core"
)

// SymbolConfig defines a symbolic PLC variable exposed by the ADS server.
type SymbolConfig struct {
	Name        string `json:"name"`
	DataType    string `json:"dataType"`
	IndexGroup  uint32 `json:"indexGroup"`
	IndexOffset uint32 `json:"indexOffset"`
	Size        uint32 `json:"size"`
	InitValue   string `json:"initValue,omitempty"`
	ReadOnly    bool   `json:"readOnly,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

// ServerConfig configures the Beckhoff ADS server simulator.
type ServerConfig struct {
	Host              string                `json:"host"`
	Port              int                   `json:"port"`
	Transport         string                `json:"transport"`
	LocalNetID        string                `json:"localNetId"`
	LocalPort         uint16                `json:"localPort"`
	StrictNetID       bool                  `json:"strictNetId"`
	DeviceName        string                `json:"deviceName"`
	MajorVersion      uint8                 `json:"majorVersion"`
	MinorVersion      uint8                 `json:"minorVersion"`
	Build             uint16                `json:"build"`
	AdsState          string                `json:"adsState"` // RUN | STOP | CONFIG
	DeviceState       uint16                `json:"deviceState"`
	InputsSize        int                   `json:"inputsSize"`
	OutputsSize       int                   `json:"outputsSize"`
	MerkersSize       int                   `json:"merkersSize"`
	AllowWrite        bool                  `json:"allowWrite"`
	AllowStateControl bool                  `json:"allowStateControl"`
	Symbols           []SymbolConfig        `json:"symbols"`
	Governance        core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the Beckhoff ADS client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	TargetNetID         string `json:"targetNetId"`
	TargetPort          uint16 `json:"targetPort"`
	SourceNetID         string `json:"sourceNetId"`
	SourcePort          uint16 `json:"sourcePort"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// DefaultSymbols returns realistic TwinCAT 3 PLC example symbols covering %MX, %M, %I, and %Q.
func DefaultSymbols() []SymbolConfig {
	return []SymbolConfig{
		{Name: "MAIN.bMotorRun", DataType: "BOOL", IndexGroup: GrpMXCompat, IndexOffset: 0, Size: 1, InitValue: "true", Comment: "Motor running flag (%MX0.0)"},
		{Name: "MAIN.bAlarm", DataType: "BOOL", IndexGroup: GrpMXCompat, IndexOffset: 1, Size: 1, InitValue: "false", Comment: "Alarm flag (%MX0.1)"},
		{Name: "MAIN.nCounter", DataType: "DINT", IndexGroup: GrpMBytes, IndexOffset: 4, Size: 4, InitValue: "100", Comment: "Cycle counter (%MD4)"},
		{Name: "MAIN.fTemp", DataType: "REAL", IndexGroup: GrpMBytes, IndexOffset: 8, Size: 4, InitValue: "25.5", Comment: "Temperature degC (%MD8)"},
		{Name: "MAIN.fPressure", DataType: "LREAL", IndexGroup: GrpMBytes, IndexOffset: 12, Size: 8, InitValue: "101.325", Comment: "Pressure kPa (%ML12)"},
		{Name: "MAIN.sStatus", DataType: "STRING", IndexGroup: GrpMBytes, IndexOffset: 20, Size: 32, InitValue: "READY", Comment: "Station status text"},
		{Name: "MAIN.wSetpoint", DataType: "UINT", IndexGroup: GrpMBytes, IndexOffset: 52, Size: 2, InitValue: "1500", Comment: "Speed setpoint RPM (%MW52)"},
		{Name: "MAIN.bStartBtn", DataType: "BOOL", IndexGroup: GrpIOImageRWIB, IndexOffset: 0, Size: 1, InitValue: "true", Comment: "Digital input start button (%IB0)"},
		{Name: "MAIN.bValveOut", DataType: "BOOL", IndexGroup: GrpIOImageRWOB, IndexOffset: 0, Size: 1, InitValue: "false", Comment: "Digital output valve (%QB0)"},
	}
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		Transport:         "tcp",
		LocalNetID:        DefaultLocalNetID,
		LocalPort:         DefaultAMSPort,
		StrictNetID:       false,
		DeviceName:        "Plc30 App",
		MajorVersion:      3,
		MinorVersion:      1,
		Build:             4024,
		AdsState:          "RUN",
		DeviceState:       0,
		InputsSize:        256,
		OutputsSize:       256,
		MerkersSize:       1024,
		AllowWrite:        true,
		AllowStateControl: true,
		Symbols:           DefaultSymbols(),
		Governance:        core.DefaultGovernanceConfig(),
	}
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		TargetNetID:         DefaultLocalNetID,
		TargetPort:          DefaultAMSPort,
		SourceNetID:         DefaultClientNetID,
		SourcePort:          DefaultClientPort,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if _, err := ParseNetID(c.LocalNetID); err != nil {
		c.LocalNetID = DefaultLocalNetID
	} else {
		c.LocalNetID = strings.TrimSpace(c.LocalNetID)
	}
	if c.LocalPort == 0 {
		c.LocalPort = DefaultAMSPort
	}
	c.DeviceName = strings.TrimSpace(c.DeviceName)
	if c.DeviceName == "" {
		c.DeviceName = "Plc30 App"
	}
	if len(c.DeviceName) > 15 {
		c.DeviceName = c.DeviceName[:15]
	}
	if c.MajorVersion == 0 && c.MinorVersion == 0 && c.Build == 0 {
		c.MajorVersion = 3
		c.MinorVersion = 1
		c.Build = 4024
	}
	st := strings.ToUpper(strings.TrimSpace(c.AdsState))
	switch st {
	case "RUN", "STOP", "CONFIG":
		c.AdsState = st
	default:
		c.AdsState = "RUN"
	}
	if c.InputsSize < 16 {
		c.InputsSize = 256
	} else if c.InputsSize > 65536 {
		c.InputsSize = 65536
	}
	if c.OutputsSize < 16 {
		c.OutputsSize = 256
	} else if c.OutputsSize > 65536 {
		c.OutputsSize = 65536
	}
	if c.MerkersSize < 64 {
		c.MerkersSize = 1024
	} else if c.MerkersSize > 65536 {
		c.MerkersSize = 65536
	}
	if c.Symbols == nil {
		c.Symbols = []SymbolConfig{}
	} else {
		seen := make(map[string]bool, len(c.Symbols))
		cleaned := make([]SymbolConfig, 0, len(c.Symbols))
		for _, sym := range c.Symbols {
			sym.Name = strings.TrimSpace(sym.Name)
			if sym.Name == "" {
				continue
			}
			key := strings.ToLower(sym.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			sym.DataType = NormalizeDataType(sym.DataType)
			if sym.IndexGroup == 0 {
				sym.IndexGroup = GrpMBytes
			}
			if sym.Size == 0 {
				sym.Size = DataTypeSize(sym.DataType)
			}
			cleaned = append(cleaned, sym)
		}
		c.Symbols = cleaned
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if _, err := ParseNetID(c.TargetNetID); err != nil {
		c.TargetNetID = DefaultLocalNetID
	} else {
		c.TargetNetID = strings.TrimSpace(c.TargetNetID)
	}
	if c.TargetPort == 0 {
		c.TargetPort = DefaultAMSPort
	}
	if _, err := ParseNetID(c.SourceNetID); err != nil {
		c.SourceNetID = DefaultClientNetID
	} else {
		c.SourceNetID = strings.TrimSpace(c.SourceNetID)
	}
	if c.SourcePort == 0 {
		c.SourcePort = DefaultClientPort
	}
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	} else if c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}
