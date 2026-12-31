package s7plus

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "s7-plus"
	DefaultPort          = 102
	ServerConfigFileName = "s7-plus-server.json"
)

// TagConfig defines one symbolic variable exposed by the S7-PLUS server simulator.
type TagConfig struct {
	Name      string `json:"name"`
	Area      string `json:"area"` // DB | I | Q | M | C | T
	DBNumber  int    `json:"dbNumber,omitempty"`
	LID       uint32 `json:"lid"`
	Offset    string `json:"offset,omitempty"`
	DataType  string `json:"dataType"` // Bool | Byte | Word | DWord | Int | UInt | DInt | UDInt | LInt | ULInt | Real | LReal | WString
	Value     string `json:"value"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	Comment   string `json:"comment,omitempty"`
}

// ServerConfig stores persisted & runtime settings for the S7commPlus server simulator.
type ServerConfig struct {
	Host                 string                `json:"host"`
	Port                 int                   `json:"port"`
	Transport            string                `json:"transport"`
	ProtocolVersion      string                `json:"protocolVersion"` // "V2" (default) or "V1"
	LocalTSAP            string                `json:"localTsap"`
	StrictTSAP           bool                  `json:"strictTsap"`
	IdleTimeoutSec       int                   `json:"idleTimeoutSec"`
	CPUModel             string                `json:"cpuModel"`
	OrderCode            string                `json:"orderCode"`
	Firmware             string                `json:"firmware"`
	SerialNumber         string                `json:"serialNumber"`
	CPUState             string                `json:"cpuState"` // "RUN" or "STOP"
	AllowWrite           bool                  `json:"allowWrite"`
	AutoNotifyIntervalMs int                   `json:"autoNotifyIntervalMs"` // 0 = push on write/sim only
	Tags                 []TagConfig           `json:"tags"`
	Governance           core.GovernanceConfig `json:"governance"`
}

// ServerFileConfig wraps ServerConfig with a schema version.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns realistic S7-1511 / S7-1200 defaults with symbolic DB/M/I/Q tags.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                 "0.0.0.0",
		Port:                 DefaultPort,
		Transport:            "tcp",
		ProtocolVersion:      "V2",
		LocalTSAP:            DefaultDstTSAPHMI,
		StrictTSAP:           false,
		IdleTimeoutSec:       120,
		CPUModel:             "CPU 1511-1 PN",
		OrderCode:            "6ES7 511-1AK00-0AB0",
		Firmware:             "V1.2",
		SerialNumber:         "S C-PS2026123101",
		CPUState:             "RUN",
		AllowWrite:           true,
		AutoNotifyIntervalMs: 0,
		Tags:                 DefaultTags(),
		Governance:           core.DefaultGovernanceConfig(),
	}
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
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
	c.ProtocolVersion = strings.ToUpper(strings.TrimSpace(c.ProtocolVersion))
	if c.ProtocolVersion != "V1" && c.ProtocolVersion != "V2" {
		c.ProtocolVersion = "V2"
	}
	if strings.TrimSpace(c.LocalTSAP) == "" {
		c.LocalTSAP = DefaultDstTSAPHMI
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 120
	} else if c.IdleTimeoutSec > 3600 {
		c.IdleTimeoutSec = 3600
	}
	if strings.TrimSpace(c.CPUModel) == "" {
		c.CPUModel = "CPU 1511-1 PN"
	}
	if strings.TrimSpace(c.OrderCode) == "" {
		c.OrderCode = "6ES7 511-1AK00-0AB0"
	}
	if strings.TrimSpace(c.Firmware) == "" {
		c.Firmware = "V1.2"
	}
	if strings.TrimSpace(c.SerialNumber) == "" {
		c.SerialNumber = "S C-PS2026123101"
	}
	c.CPUState = strings.ToUpper(strings.TrimSpace(c.CPUState))
	if c.CPUState != "RUN" && c.CPUState != "STOP" {
		c.CPUState = "RUN"
	}
	if c.AutoNotifyIntervalMs < 0 {
		c.AutoNotifyIntervalMs = 0
	} else if c.AutoNotifyIntervalMs > 0 && c.AutoNotifyIntervalMs < 200 {
		c.AutoNotifyIntervalMs = 200
	} else if c.AutoNotifyIntervalMs > 60000 {
		c.AutoNotifyIntervalMs = 60000
	}
	if c.Tags == nil {
		c.Tags = DefaultTags()
	} else {
		cleaned := make([]TagConfig, 0, len(c.Tags))
		seen := make(map[string]bool, len(c.Tags))
		for _, tc := range c.Tags {
			tc.Name = strings.TrimSpace(tc.Name)
			if tc.Name == "" || seen[tc.Name] {
				continue
			}
			tc.Area = normalizeAreaName(tc.Area)
			if tc.Area == "DB" && tc.DBNumber <= 0 {
				tc.DBNumber = 1
			}
			if tc.Area != "DB" {
				tc.DBNumber = 0
			}
			tc.DataType = normalizeDataTypeName(tc.DataType)
			if tc.LID == 0 {
				tc.LID = uint32(len(cleaned) + 1)
			}
			seen[tc.Name] = true
			cleaned = append(cleaned, tc)
		}
		c.Tags = cleaned
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

// ClientConfig holds settings for the S7commPlus client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	ProtocolVersion     string `json:"protocolVersion"` // "V2" (default) or "V1"
	SrcTSAP             string `json:"srcTsap"`         // e.g. "06 20" or ASCII
	DstTSAP             string `json:"dstTsap"`         // e.g. "SIMATIC-ROOT-HMI" or "SIMATIC-ROOT-ES"
	TPDUSizeExp         int    `json:"tpduSizeExp"`     // 10 = 1024B
	ClientName          string `json:"clientName"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		ProtocolVersion:     "V2",
		SrcTSAP:             "06 20",
		DstTSAP:             DefaultDstTSAPHMI,
		TPDUSizeExp:         10,
		ClientName:          "ProtoSim_S7Plus_Client",
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	c.ProtocolVersion = strings.ToUpper(strings.TrimSpace(c.ProtocolVersion))
	if c.ProtocolVersion != "V1" && c.ProtocolVersion != "V2" {
		c.ProtocolVersion = "V2"
	}
	if strings.TrimSpace(c.SrcTSAP) == "" {
		c.SrcTSAP = "06 20"
	}
	if strings.TrimSpace(c.DstTSAP) == "" {
		c.DstTSAP = DefaultDstTSAPHMI
	}
	if c.TPDUSizeExp < 7 || c.TPDUSizeExp > 13 {
		c.TPDUSizeExp = 10
	}
	if strings.TrimSpace(c.ClientName) == "" {
		c.ClientName = "ProtoSim_S7Plus_Client"
	}
	if c.ConnectTimeoutMs < 500 || c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 || c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 5000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}
