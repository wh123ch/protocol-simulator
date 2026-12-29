package ntp

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the UDP NTPv3/v4 server (RFC 5905 / RFC 4330).
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	Transport           string                `json:"transport"` // always "udp"
	Version             uint8                 `json:"version"`   // 3 or 4
	Stratum             uint8                 `json:"stratum"`   // 0..16
	LeapIndicator       uint8                 `json:"leapIndicator"`
	Poll                int8                  `json:"poll"`             // log2 seconds (-4..17)
	Precision           int8                  `json:"precision"`        // log2 seconds (-30..0)
	RootDelayMs         float64               `json:"rootDelayMs"`      // signed 16.16 ms
	RootDispersionMs    float64               `json:"rootDispersionMs"` // unsigned 16.16 ms
	RefID               string                `json:"refId"`            // ASCII for stratum 0/1, IPv4 for >=2
	TimeOffsetMs        int64                 `json:"timeOffsetMs"`     // simulated clock offset in ms
	KoDEnabled          bool                  `json:"kodEnabled"`       // force Stratum 0 KoD reply
	KoDCode             string                `json:"kodCode"`          // RATE | DENY | RSTR | INIT | STEP
	BroadcastEnabled    bool                  `json:"broadcastEnabled"`
	BroadcastAddr       string                `json:"broadcastAddr"`       // e.g. 224.0.1.1:123 or 127.0.0.1:1123
	BroadcastIntervalMs int                   `json:"broadcastIntervalMs"` // ms (min 200)
	Governance          core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		Transport:           "udp",
		Version:             4,
		Stratum:             StratumPrimary,
		LeapIndicator:       LINoWarning,
		Poll:                6,
		Precision:           -20,
		RootDelayMs:         0,
		RootDispersionMs:    1.5,
		RefID:               "LOCL",
		TimeOffsetMs:        0,
		KoDEnabled:          false,
		KoDCode:             "RATE",
		BroadcastEnabled:    false,
		BroadcastAddr:       "224.0.1.1:123",
		BroadcastIntervalMs: 5000,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Version < 1 || c.Version > 4 {
		c.Version = 4
	}
	if c.Stratum > StratumUnsync {
		c.Stratum = StratumUnsync
	}
	if c.LeapIndicator > LIAlarm {
		c.LeapIndicator = LIAlarm
	}
	if c.Poll < -4 {
		c.Poll = -4
	} else if c.Poll > 17 {
		c.Poll = 17
	}
	if c.Precision < -30 {
		c.Precision = -30
	} else if c.Precision > 0 {
		c.Precision = 0
	}
	if c.RootDispersionMs < 0 {
		c.RootDispersionMs = 0
	}
	c.RefID = strings.TrimSpace(c.RefID)
	if c.RefID == "" {
		if c.Stratum >= 2 {
			c.RefID = "127.0.0.1"
		} else {
			c.RefID = "LOCL"
		}
	}
	c.KoDCode = normalizeKoDCode(c.KoDCode)
	if strings.TrimSpace(c.BroadcastAddr) == "" {
		c.BroadcastAddr = "224.0.1.1:123"
	}
	if c.BroadcastIntervalMs < 200 {
		c.BroadcastIntervalMs = 200
	} else if c.BroadcastIntervalMs > 3600000 {
		c.BroadcastIntervalMs = 3600000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func normalizeKoDCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	if s == "" {
		return "RATE"
	}
	if len(s) > 4 {
		s = s[:4]
	}
	return s
}

// ClockUpdate allows live adjustment of clock/stratum/KoD settings while the server runs.
type ClockUpdate struct {
	TimeOffsetMs     *int64   `json:"timeOffsetMs"`
	Stratum          *uint8   `json:"stratum"`
	LeapIndicator    *uint8   `json:"leapIndicator"`
	RefID            *string  `json:"refId"`
	Poll             *int8    `json:"poll"`
	Precision        *int8    `json:"precision"`
	RootDelayMs      *float64 `json:"rootDelayMs"`
	RootDispersionMs *float64 `json:"rootDispersionMs"`
	KoDEnabled       *bool    `json:"kodEnabled"`
	KoDCode          *string  `json:"kodCode"`
}

// ClientConfig configures the UDP NTPv3/v4 client.
type ClientConfig struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Transport         string `json:"transport"` // always "udp"
	Version           uint8  `json:"version"`   // 3 or 4
	Mode              uint8  `json:"mode"`      // 3 (Client) or 1 (Symmetric Active)
	Poll              int8   `json:"poll"`
	TimeoutMs         int    `json:"timeoutMs"`
	PollEnabled       bool   `json:"pollEnabled"`
	PollIntervalMs    int    `json:"pollIntervalMs"` // min 200ms (RFC 4330 recommends >=15s for public servers)
	StrictOriginCheck bool   `json:"strictOriginCheck"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:              "127.0.0.1",
		Port:              DefaultPort,
		Transport:         "udp",
		Version:           4,
		Mode:              ModeClient,
		Poll:              6,
		TimeoutMs:         2000,
		PollEnabled:       false,
		PollIntervalMs:    2000,
		StrictOriginCheck: true,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Version < 1 || c.Version > 4 {
		c.Version = 4
	}
	if c.Mode != ModeSymmetricActive {
		c.Mode = ModeClient
	}
	if c.Poll < -4 {
		c.Poll = -4
	} else if c.Poll > 17 {
		c.Poll = 17
	}
	if c.TimeoutMs < 100 {
		c.TimeoutMs = 100
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
	if c.PollIntervalMs < 200 {
		c.PollIntervalMs = 200
	} else if c.PollIntervalMs > 3600000 {
		c.PollIntervalMs = 3600000
	}
}

// QueryParams holds optional per-query overrides from the client UI.
type QueryParams struct {
	Version uint8 `json:"version"`
	Mode    uint8 `json:"mode"`
}

// QueryRecord captures the complete result of a single NTP exchange.
type QueryRecord struct {
	ID               string  `json:"id"`
	Time             string  `json:"time"`
	Peer             string  `json:"peer"`
	RequestMode      uint8   `json:"requestMode"`
	Version          uint8   `json:"version"`
	Mode             uint8   `json:"mode"`
	ModeLabel        string  `json:"modeLabel"`
	Stratum          uint8   `json:"stratum"`
	LeapIndicator    uint8   `json:"leapIndicator"`
	Poll             int8    `json:"poll"`
	Precision        int8    `json:"precision"`
	RefID            string  `json:"refId"`
	RefIDLabel       string  `json:"refIdLabel"`
	KoDCode          string  `json:"kodCode"`
	KoDMeaning       string  `json:"kodMeaning"`
	RootDelayMs      float64 `json:"rootDelayMs"`
	RootDispersionMs float64 `json:"rootDispersionMs"`
	OffsetMs         float64 `json:"offsetMs"`
	DelayMs          float64 `json:"delayMs"`
	T1               string  `json:"t1"`
	T2               string  `json:"t2"`
	T3               string  `json:"t3"`
	T4               string  `json:"t4"`
	T1Hex            string  `json:"t1Hex"`
	T2Hex            string  `json:"t2Hex"`
	T3Hex            string  `json:"t3Hex"`
	T4Hex            string  `json:"t4Hex"`
	OriginValid      bool    `json:"originValid"`
	Valid            bool    `json:"valid"`
	Warning          string  `json:"warning"`
	Error            string  `json:"error"`
	ExtCount         int     `json:"extCount"`
	RawHex           string  `json:"rawHex"`
}
