package mbus

import (
	"fmt"
	"strings"

	"protosim/core"
)

// MeterRecordConfig models one configurable EN 13757-3 variable data record on a simulated meter.
type MeterRecordConfig struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	DIF       uint8   `json:"dif"`
	VIF       uint8   `json:"vif"`
	VIFE      uint8   `json:"vife,omitempty"`
	Value     float64 `json:"value"`
	TextValue string  `json:"textValue,omitempty"`
	Unit      string  `json:"unit"`
}

// MeterConfig models one simulated M-Bus slave meter on the bus.
type MeterConfig struct {
	ID           string              `json:"id"`           // 8-digit BCD identification number
	PrimaryAddr  uint8               `json:"primaryAddr"`  // 0..250
	Manufacturer string              `json:"manufacturer"` // 3-letter FLAG code (e.g. KAM, SEN)
	Version      uint8               `json:"version"`
	Medium       uint8               `json:"medium"` // EN 13757-3 medium code
	AccessNo     uint8               `json:"accessNo"`
	Status       uint8               `json:"status"`
	Name         string              `json:"name"`
	Records      []MeterRecordConfig `json:"records"`
}

// SecondaryHex returns the 16-hex-char libmbus secondary address string for this meter.
func (m MeterConfig) SecondaryHex() string {
	b, err := BuildSecondaryBytes(m.ID, m.Manufacturer, m.Version, m.Medium)
	if err != nil {
		return ""
	}
	return FormatSecondaryMask(b[:])
}

// ServerConfig holds transport and governance settings for the M-Bus slave simulator.
type ServerConfig struct {
	core.SerialConfig
	Transport  string                `json:"transport"` // "tcp" | "serial"
	Host       string                `json:"host"`
	Port       int                   `json:"port"`
	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults (TCP 10001 ready out-of-the-box; serial defaults 2400 8E1).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(2400, 8, "E", "1", 1000),
		Transport:    TransportTCP,
		Host:         "0.0.0.0",
		Port:         DefaultPort,
		Governance:   core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 2400, 8, "E", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TransportSerial:
		return TransportSerial
	default:
		return TransportTCP
	}
}

// ServerFileConfig is persisted in protocolSim/mbus-server.json.
type ServerFileConfig struct {
	Version int           `json:"version"`
	Server  ServerConfig  `json:"server"`
	Meters  []MeterConfig `json:"meters"`
}

// DefaultMeters returns a heat/energy meter (primary 1) and a water meter (primary 2).
func DefaultMeters() []MeterConfig {
	return []MeterConfig{
		{
			ID:           "12345678",
			PrimaryAddr:  1,
			Manufacturer: "KAM",
			Version:      0x02,
			Medium:       MediumHeatOutlet,
			AccessNo:     1,
			Status:       0x00,
			Name:         "热量表 #1 (Heat Meter)",
			Records: []MeterRecordConfig{
				{ID: "energy", Name: "累计热量", DIF: 0x0C, VIF: 0x06, Value: 12345000, Unit: "Wh"},     // 8-digit BCD, 10^3 Wh (kWh)
				{ID: "volume", Name: "累计体积", DIF: 0x0C, VIF: 0x13, Value: 256.432, Unit: "m³"},      // 8-digit BCD, 10^-3 m³
				{ID: "power", Name: "瞬时热功率", DIF: 0x04, VIF: 0x2B, Value: 4200, Unit: "W"},         // int32, 10^0 W
				{ID: "flow", Name: "瞬时流量", DIF: 0x04, VIF: 0x3B, Value: 1.250, Unit: "m³/h"},        // int32, 10^-3 m³/h
				{ID: "flow_temp", Name: "供水温度", DIF: 0x02, VIF: 0x5A, Value: 68.5, Unit: "°C"},      // int16, 10^-1 °C
				{ID: "ret_temp", Name: "回水温度", DIF: 0x02, VIF: 0x5E, Value: 45.2, Unit: "°C"},       // int16, 10^-1 °C
				{ID: "diff_temp", Name: "温差", DIF: 0x02, VIF: 0x62, Value: 23.3, Unit: "K"},         // int16, 10^-1 K
				{ID: "datetime", Name: "表内时间", DIF: 0x04, VIF: 0x6D, Value: 0, Unit: "datetime"},    // CP32 DateTime
			},
		},
		{
			ID:           "87654321",
			PrimaryAddr:  2,
			Manufacturer: "SEN",
			Version:      0x01,
			Medium:       MediumWater,
			AccessNo:     1,
			Status:       0x00,
			Name:         "冷水表 #2 (Water Meter)",
			Records: []MeterRecordConfig{
				{ID: "volume", Name: "累计用水量", DIF: 0x0C, VIF: 0x13, Value: 148.765, Unit: "m³"},   // 8-digit BCD, 10^-3 m³
				{ID: "flow", Name: "瞬时流量", DIF: 0x05, VIF: 0x3E, Value: 0.68, Unit: "m³/h"},         // IEEE754 float32, 10^0 m³/h
				{ID: "ext_temp", Name: "环境温度", DIF: 0x02, VIF: 0x66, Value: 21.4, Unit: "°C"},       // int16, 10^-1 °C
				{ID: "op_time", Name: "运行时间", DIF: 0x04, VIF: 0x26, Value: 4320, Unit: "h"},         // int32 hours
				{ID: "date", Name: "抄表日期", DIF: 0x02, VIF: 0x6C, Value: 0, Unit: "date"},            // CP16 Date
			},
		},
	}
}

// DefaultServerFileConfig builds the initial mbus-server.json payload.
func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
		Meters:  DefaultMeters(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if len(fc.Meters) == 0 {
		fc.Meters = DefaultMeters()
	}
	for i := range fc.Meters {
		normalizeMeter(&fc.Meters[i], i)
	}
}

func normalizeMeter(m *MeterConfig, idx int) {
	m.ID = strings.TrimSpace(m.ID)
	if m.ID == "" {
		m.ID = fmt.Sprintf("%08d", idx+1)
	}
	if len(m.ID) < 8 {
		m.ID = strings.Repeat("0", 8-len(m.ID)) + m.ID
	}
	if m.PrimaryAddr > MaxPrimaryAddr {
		m.PrimaryAddr = uint8((idx % int(MaxPrimaryAddr)) + 1)
	}
	m.Manufacturer = strings.ToUpper(strings.TrimSpace(m.Manufacturer))
	if _, err := EncodeManufacturer(m.Manufacturer); err != nil {
		m.Manufacturer = "KAM"
	}
	if m.Name == "" {
		m.Name = fmt.Sprintf("Meter #%d", m.PrimaryAddr)
	}
	for j := range m.Records {
		r := &m.Records[j]
		if r.ID == "" {
			r.ID = fmt.Sprintf("rec_%d", j+1)
		}
		if r.Unit == "" {
			r.Unit = LookupVIFInfo(r.VIF, []byte{r.VIFE}, "").Unit
		}
	}
}

func cloneMeters(in []MeterConfig) []MeterConfig {
	out := make([]MeterConfig, len(in))
	for i, m := range in {
		m.Records = append([]MeterRecordConfig(nil), m.Records...)
		out[i] = m
	}
	return out
}

// ClientConfig holds settings for the M-Bus master simulator.
type ClientConfig struct {
	core.SerialConfig
	Transport           string `json:"transport"`           // "tcp" | "serial"
	Host                string `json:"host"`                // TCP gateway host
	Port                int    `json:"port"`                // TCP gateway port (default 10001)
	PrimaryAddr         uint8  `json:"primaryAddr"`         // target address (0..250, 253=secondary, 254/255=broadcast)
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`    // per-request timeout
	AutoReconnect       bool   `json:"autoReconnect"`       // TCP auto-reconnect (default true)
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"` // TCP reconnect interval (default 3000)
}

// DefaultClientConfig returns default M-Bus master settings.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:        core.DefaultSerialConfig(2400, 8, "E", "1", 1000),
		Transport:           TransportTCP,
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		PrimaryAddr:         1,
		RequestTimeoutMs:    1500,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 2400, 8, "E", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.RequestTimeoutMs < 150 {
		c.RequestTimeoutMs = 1500
	} else if c.RequestTimeoutMs > 30000 {
		c.RequestTimeoutMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}
