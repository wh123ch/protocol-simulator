package moxanport

import (
	"encoding/json"
	"strings"

	"protosim/core"
)

const ServerConfigFileName = "moxa-nport-server.json"

// ServerConfig defines persistent configuration for the Moxa NPort RealCOM server simulator.
type ServerConfig struct {
	Host              string                `json:"host"`
	Port              int                   `json:"port"`              // Data TCP port (default 950)
	CmdPort           int                   `json:"cmdPort"`           // Command TCP port (default 966; 0 = auto port+16)
	Transport         string                `json:"transport"`         // "tcp" only
	DeviceName        string                `json:"deviceName"`
	DataMode          string                `json:"dataMode"`          // "echo" | "template" | "sink"
	TemplateFormat    string                `json:"templateFormat"`    // "text" | "hex"
	TemplatePayload   string                `json:"templatePayload"`
	PollingIntervalMs int                   `json:"pollingIntervalMs"` // 0 = disabled; else server sends ASPP_CMD_POLLING
	NotifyEnabled     bool                  `json:"notifyEnabled"`
	BridgeSerial      bool                  `json:"bridgeSerial"`
	Serial            core.SerialConfig     `json:"serial"`
	InitLine          LineParams            `json:"initLine"`
	InitModem         ModemLines            `json:"initModem"`
	Governance        core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe out-of-the-box virtual-loopback defaults.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		CmdPort:           DefaultCmdPort,
		Transport:         "tcp",
		DeviceName:        "NPort-5150A-Sim",
		DataMode:          "echo",
		TemplateFormat:    "text",
		TemplatePayload:   "OK\r\n",
		PollingIntervalMs: 5000,
		NotifyEnabled:     true,
		BridgeSerial:      false,
		Serial:            core.DefaultSerialConfig(9600, 8, "N", "1", 500),
		InitLine:          DefaultLineParams(),
		InitModem:         ModemLines{DSR: true, CTS: true, DCD: true, RI: false},
		Governance:        core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.CmdPort < 0 || c.CmdPort > 65535 {
		c.CmdPort = DefaultCmdPort
	}
	c.Transport = "tcp"
	c.DeviceName = strings.TrimSpace(c.DeviceName)
	if c.DeviceName == "" {
		c.DeviceName = "NPort-5150A-Sim"
	}
	switch strings.ToLower(strings.TrimSpace(c.DataMode)) {
	case "echo", "template", "sink":
		c.DataMode = strings.ToLower(strings.TrimSpace(c.DataMode))
	default:
		c.DataMode = "echo"
	}
	if strings.ToLower(strings.TrimSpace(c.TemplateFormat)) == "hex" {
		c.TemplateFormat = "hex"
	} else {
		c.TemplateFormat = "text"
	}
	if c.PollingIntervalMs < 0 {
		c.PollingIntervalMs = 0
	} else if c.PollingIntervalMs > 60000 {
		c.PollingIntervalMs = 60000
	}
	c.Serial = core.NormalizeSerialConfig(c.Serial, 9600, 8, "N", "1", 500)
	if c.InitLine.BaudRate <= 0 {
		c.InitLine.BaudRate = 9600
	}
	if c.InitLine.DataBits < 5 || c.InitLine.DataBits > 8 {
		c.InitLine.DataBits = 8
	}
	if c.InitLine.Parity == "" {
		c.InitLine.Parity = "N"
	}
	if c.InitLine.StopBits == "" {
		c.InitLine.StopBits = "1"
	}
	if c.InitLine.XonChar == 0 {
		c.InitLine.XonChar = 0x11
	}
	if c.InitLine.XoffChar == 0 {
		c.InitLine.XoffChar = 0x13
	}
	if c.InitLine.TxFIFO == 0 {
		c.InitLine.TxFIFO = 16
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig defines connection settings for the Moxa NPort RealCOM client simulator.
type ClientConfig struct {
	Host                string     `json:"host"`
	Port                int        `json:"port"`    // Data TCP port (default 950)
	CmdPort             int        `json:"cmdPort"` // Command TCP port (default 966; 0 = auto port+16)
	Transport           string     `json:"transport"`
	ConnectTimeoutMs    int        `json:"connectTimeoutMs"`
	RequestTimeoutMs    int        `json:"requestTimeoutMs"`
	AutoReconnect       bool       `json:"autoReconnect"`
	ReconnectIntervalMs int        `json:"reconnectIntervalMs"`
	AliveIntervalMs     int        `json:"aliveIntervalMs"` // 0 = disabled; else periodic ASPP_CMD_ALIVE
	InitOnConnect       bool       `json:"initOnConnect"`
	Line                LineParams `json:"line"`
}

// DefaultClientConfig returns client defaults aligned with ServerConfig.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		CmdPort:             DefaultCmdPort,
		Transport:           "tcp",
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		AliveIntervalMs:     5000,
		InitOnConnect:       true,
		Line:                DefaultLineParams(),
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.CmdPort < 0 || c.CmdPort > 65535 {
		c.CmdPort = DefaultCmdPort
	}
	c.Transport = "tcp"
	if c.ConnectTimeoutMs < 200 || c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 200 || c.RequestTimeoutMs > 30000 {
		c.RequestTimeoutMs = 3000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.AliveIntervalMs < 0 {
		c.AliveIntervalMs = 0
	} else if c.AliveIntervalMs > 60000 {
		c.AliveIntervalMs = 60000
	}
	if c.Line.BaudRate <= 0 {
		c.Line.BaudRate = 9600
	}
	if c.Line.DataBits < 5 || c.Line.DataBits > 8 {
		c.Line.DataBits = 8
	}
	if c.Line.Parity == "" {
		c.Line.Parity = "N"
	}
	if c.Line.StopBits == "" {
		c.Line.StopBits = "1"
	}
	if c.Line.XonChar == 0 {
		c.Line.XonChar = 0x11
	}
	if c.Line.XoffChar == 0 {
		c.Line.XoffChar = 0x13
	}
	if c.Line.TxFIFO == 0 {
		c.Line.TxFIFO = 16
	}
}

// DataMessageRecord is a serial-data log row exposed to the UI (no raw []byte).
type DataMessageRecord struct {
	Time   string `json:"time"`
	Dir    string `json:"dir"`
	Peer   string `json:"peer"`
	Length int    `json:"length"`
	RawHex string `json:"rawHex"`
	Text   string `json:"text"`
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp
}
