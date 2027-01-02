package ptp

import (
	"strings"

	"protosim/core"
)

const (
	DelayModeE2E = "e2e"
	DelayModeP2P = "p2p"

	DefaultServerClockID = "00:1B:1B:FF:FE:00:00:01"
	DefaultClientClockID = "00:1B:1B:FF:FE:00:01:01"
)

// ServerConfig configures the IEEE 1588v2 Grandmaster / Boundary Clock simulator.
type ServerConfig struct {
	Host                    string                `json:"host"`
	Transport               string                `json:"transport"`   // always "udp"
	EventPort               int                   `json:"eventPort"`   // default 319
	GeneralPort             int                   `json:"generalPort"` // default 320 (0 => eventPort+1)
	DomainNumber            uint8                 `json:"domainNumber"`
	MinorVersionPTP         uint8                 `json:"minorVersionPTP"` // 0 = 1588-2008, 1 = 1588-2019
	ClockIdentity           string                `json:"clockIdentity"`
	PortNumber              uint16                `json:"portNumber"`
	Priority1               uint8                 `json:"priority1"`
	ClockClass              uint8                 `json:"clockClass"`
	ClockAccuracy           uint8                 `json:"clockAccuracy"`
	OffsetScaledLogVariance uint16                `json:"offsetScaledLogVariance"`
	Priority2               uint8                 `json:"priority2"`
	TimeSource              uint8                 `json:"timeSource"`
	StepsRemoved            uint16                `json:"stepsRemoved"`
	UtcOffset               int16                 `json:"utcOffset"`
	PtpTimescale            bool                  `json:"ptpTimescale"`
	TwoStep                 bool                  `json:"twoStep"`
	MulticastEnabled        bool                  `json:"multicastEnabled"` // false by default for Windows/CI 127.0.0.1 loopback
	MulticastAddr           string                `json:"multicastAddr"`    // 224.0.1.129
	PdelayMulticastAddr     string                `json:"pdelayMulticastAddr"`
	MulticastInterface      string                `json:"multicastInterface"`
	UnicastPeers            []string              `json:"unicastPeers"`       // optional "ip:eventPort" or "ip:eventPort:generalPort"
	AnnounceIntervalMs      int                   `json:"announceIntervalMs"` // 0 disables periodic
	SyncIntervalMs          int                   `json:"syncIntervalMs"`     // 0 disables periodic
	TimeOffsetNs            int64                 `json:"timeOffsetNs"`       // simulated clock skew in nanoseconds
	CorrectionFieldNs       int64                 `json:"correctionFieldNs"`  // simulated TC residence correction (ns)
	LogEveryN               int                   `json:"logEveryN"`          // log throttling (default 1 = log every frame)
	Governance              core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                    "0.0.0.0",
		Transport:               "udp",
		EventPort:               DefaultEventPort,
		GeneralPort:             DefaultGeneralPort,
		DomainNumber:            0,
		MinorVersionPTP:         MinorVersion2008,
		ClockIdentity:           DefaultServerClockID,
		PortNumber:              1,
		Priority1:               128,
		ClockClass:              6,
		ClockAccuracy:           ClockAccuracyWithin100ns,
		OffsetScaledLogVariance: 0x4E5D,
		Priority2:               128,
		TimeSource:              TimeSourceGPS,
		StepsRemoved:            0,
		UtcOffset:               37,
		PtpTimescale:            true,
		TwoStep:                 true,
		MulticastEnabled:        false,
		MulticastAddr:           PrimaryMulticastAddr,
		PdelayMulticastAddr:     PdelayMulticastAddr,
		MulticastInterface:      "",
		UnicastPeers:            []string{},
		AnnounceIntervalMs:      1000,
		SyncIntervalMs:          1000,
		TimeOffsetNs:            0,
		CorrectionFieldNs:       0,
		LogEveryN:               1,
		Governance:              core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.EventPort <= 0 || c.EventPort > 65535 {
		c.EventPort = DefaultEventPort
	}
	if c.GeneralPort <= 0 || c.GeneralPort > 65535 {
		if c.EventPort < 65535 {
			c.GeneralPort = c.EventPort + 1
		} else {
			c.GeneralPort = DefaultGeneralPort
		}
	}
	if c.MinorVersionPTP > 15 {
		c.MinorVersionPTP = MinorVersion2019
	}
	if _, err := ParseClockIdentity(c.ClockIdentity); err != nil {
		c.ClockIdentity = DefaultServerClockID
	} else {
		cid, _ := ParseClockIdentity(c.ClockIdentity)
		c.ClockIdentity = cid.String()
	}
	if c.PortNumber == 0 {
		c.PortNumber = 1
	}
	if strings.TrimSpace(c.MulticastAddr) == "" {
		c.MulticastAddr = PrimaryMulticastAddr
	}
	if strings.TrimSpace(c.PdelayMulticastAddr) == "" {
		c.PdelayMulticastAddr = PdelayMulticastAddr
	}
	if c.UnicastPeers == nil {
		c.UnicastPeers = []string{}
	} else {
		clean := make([]string, 0, len(c.UnicastPeers))
		for _, p := range c.UnicastPeers {
			if s := strings.TrimSpace(p); s != "" {
				clean = append(clean, s)
			}
		}
		c.UnicastPeers = clean
	}
	if c.AnnounceIntervalMs < 0 {
		c.AnnounceIntervalMs = 0
	} else if c.AnnounceIntervalMs > 0 && c.AnnounceIntervalMs < 100 {
		c.AnnounceIntervalMs = 100
	} else if c.AnnounceIntervalMs > 60000 {
		c.AnnounceIntervalMs = 60000
	}
	if c.SyncIntervalMs < 0 {
		c.SyncIntervalMs = 0
	} else if c.SyncIntervalMs > 0 && c.SyncIntervalMs < 100 {
		c.SyncIntervalMs = 100
	} else if c.SyncIntervalMs > 60000 {
		c.SyncIntervalMs = 60000
	}
	if c.LogEveryN <= 0 {
		c.LogEveryN = 1
	} else if c.LogEveryN > 1000 {
		c.LogEveryN = 1000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// DatasetUpdate allows live modification of Grandmaster BMCA dataset & clock parameters.
type DatasetUpdate struct {
	DomainNumber            *uint8  `json:"domainNumber"`
	ClockIdentity           *string `json:"clockIdentity"`
	Priority1               *uint8  `json:"priority1"`
	ClockClass              *uint8  `json:"clockClass"`
	ClockAccuracy           *uint8  `json:"clockAccuracy"`
	OffsetScaledLogVariance *uint16 `json:"offsetScaledLogVariance"`
	Priority2               *uint8  `json:"priority2"`
	TimeSource              *uint8  `json:"timeSource"`
	StepsRemoved            *uint16 `json:"stepsRemoved"`
	UtcOffset               *int16  `json:"utcOffset"`
	PtpTimescale            *bool   `json:"ptpTimescale"`
	TwoStep                 *bool   `json:"twoStep"`
	TimeOffsetNs            *int64  `json:"timeOffsetNs"`
	CorrectionFieldNs       *int64  `json:"correctionFieldNs"`
	AnnounceIntervalMs      *int    `json:"announceIntervalMs"`
	SyncIntervalMs          *int    `json:"syncIntervalMs"`
	LogEveryN               *int    `json:"logEveryN"`
}

// ClientConfig configures the IEEE 1588v2 Slave Clock simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Transport           string `json:"transport"`        // always "udp"
	EventPort           int    `json:"eventPort"`        // server event port (default 319)
	GeneralPort         int    `json:"generalPort"`      // server general port (default 320; 0 => eventPort+1)
	LocalHost           string `json:"localHost"`        // default 127.0.0.1 for unicast loopback
	LocalEventPort      int    `json:"localEventPort"`   // 0 => auto adjacent free pair (E, E+1)
	LocalGeneralPort    int    `json:"localGeneralPort"` // 0 => auto localEventPort+1
	DomainNumber        uint8  `json:"domainNumber"`
	MinorVersionPTP     uint8  `json:"minorVersionPTP"`
	ClockIdentity       string `json:"clockIdentity"`
	PortNumber          uint16 `json:"portNumber"`
	DelayMode           string `json:"delayMode"`        // "e2e" | "p2p"
	MulticastEnabled    bool   `json:"multicastEnabled"` // false by default
	MulticastAddr       string `json:"multicastAddr"`
	PdelayMulticastAddr string `json:"pdelayMulticastAddr"`
	MulticastInterface  string `json:"multicastInterface"`
	TimeoutMs           int    `json:"timeoutMs"`
	PollEnabled         bool   `json:"pollEnabled"`
	PollIntervalMs      int    `json:"pollIntervalMs"`
	TimeOffsetNs        int64  `json:"timeOffsetNs"` // optional simulated local slave skew (ns)
	LogEveryN           int    `json:"logEveryN"`    // default 1
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Transport:           "udp",
		EventPort:           DefaultEventPort,
		GeneralPort:         DefaultGeneralPort,
		LocalHost:           "127.0.0.1",
		LocalEventPort:      0,
		LocalGeneralPort:    0,
		DomainNumber:        0,
		MinorVersionPTP:     MinorVersion2008,
		ClockIdentity:       DefaultClientClockID,
		PortNumber:          1,
		DelayMode:           DelayModeE2E,
		MulticastEnabled:    false,
		MulticastAddr:       PrimaryMulticastAddr,
		PdelayMulticastAddr: PdelayMulticastAddr,
		MulticastInterface:  "",
		TimeoutMs:           2000,
		PollEnabled:         false,
		PollIntervalMs:      1000,
		TimeOffsetNs:        0,
		LogEveryN:           1,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "udp"
	if c.EventPort <= 0 || c.EventPort > 65535 {
		c.EventPort = DefaultEventPort
	}
	if c.GeneralPort <= 0 || c.GeneralPort > 65535 {
		if c.EventPort < 65535 {
			c.GeneralPort = c.EventPort + 1
		} else {
			c.GeneralPort = DefaultGeneralPort
		}
	}
	if strings.TrimSpace(c.LocalHost) == "" {
		c.LocalHost = "127.0.0.1"
	}
	if c.LocalEventPort < 0 || c.LocalEventPort > 65535 {
		c.LocalEventPort = 0
	}
	if c.LocalGeneralPort < 0 || c.LocalGeneralPort > 65535 {
		c.LocalGeneralPort = 0
	}
	if c.LocalEventPort > 0 && c.LocalGeneralPort == 0 && c.LocalEventPort < 65535 {
		c.LocalGeneralPort = c.LocalEventPort + 1
	}
	if c.MinorVersionPTP > 15 {
		c.MinorVersionPTP = MinorVersion2019
	}
	if _, err := ParseClockIdentity(c.ClockIdentity); err != nil {
		c.ClockIdentity = DefaultClientClockID
	} else {
		cid, _ := ParseClockIdentity(c.ClockIdentity)
		c.ClockIdentity = cid.String()
	}
	if c.PortNumber == 0 {
		c.PortNumber = 1
	}
	switch strings.ToLower(strings.TrimSpace(c.DelayMode)) {
	case DelayModeP2P:
		c.DelayMode = DelayModeP2P
	default:
		c.DelayMode = DelayModeE2E
	}
	if strings.TrimSpace(c.MulticastAddr) == "" {
		c.MulticastAddr = PrimaryMulticastAddr
	}
	if strings.TrimSpace(c.PdelayMulticastAddr) == "" {
		c.PdelayMulticastAddr = PdelayMulticastAddr
	}
	if c.TimeoutMs < 100 {
		c.TimeoutMs = 100
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
	if c.PollIntervalMs < 200 {
		c.PollIntervalMs = 200
	} else if c.PollIntervalMs > 60000 {
		c.PollIntervalMs = 60000
	}
	if c.LogEveryN <= 0 {
		c.LogEveryN = 1
	} else if c.LogEveryN > 1000 {
		c.LogEveryN = 1000
	}
}

// MeasurementRecord stores one completed E2E or P2P measurement (zero raw []byte).
type MeasurementRecord struct {
	ID              string  `json:"id"`
	Time            string  `json:"time"`
	Mode            string  `json:"mode"` // "e2e" | "p2p"
	SeqID           uint16  `json:"seqId"`
	SyncSeqID       uint16  `json:"syncSeqId"`
	TwoStep         bool    `json:"twoStep"`
	DomainNumber    uint8   `json:"domainNumber"`
	MasterID        string  `json:"masterId"`
	HasSync         bool    `json:"hasSync"`
	T1              string  `json:"t1"`
	T2              string  `json:"t2"`
	T3              string  `json:"t3"`
	T4              string  `json:"t4"`
	T1Raw           string  `json:"t1Raw"`
	T2Raw           string  `json:"t2Raw"`
	T3Raw           string  `json:"t3Raw"`
	T4Raw           string  `json:"t4Raw"`
	CorrectionNs    int64   `json:"correctionNs"`
	OffsetNs        int64   `json:"offsetNs"`
	MeanPathDelayNs int64   `json:"meanPathDelayNs"`
	OffsetMs        float64 `json:"offsetMs"`
	MeanPathDelayMs float64 `json:"meanPathDelayMs"`
	Valid           bool    `json:"valid"`
	Warning         string  `json:"warning"`
	Error           string  `json:"error"`
	RawHex          string  `json:"rawHex"`
}

// MasterRecord represents a foreign master discovered via Announce messages.
type MasterRecord struct {
	SourcePortID            string `json:"sourcePortId"`
	ClockIdentity           string `json:"clockIdentity"`
	PortNumber              uint16 `json:"portNumber"`
	GMIdentity              string `json:"gmIdentity"`
	GMPriority1             uint8  `json:"gmPriority1"`
	ClockClass              uint8  `json:"clockClass"`
	ClockAccuracy           uint8  `json:"clockAccuracy"`
	ClockAccuracyLabel      string `json:"clockAccuracyLabel"`
	OffsetScaledLogVariance uint16 `json:"offsetScaledLogVariance"`
	GMPriority2             uint8  `json:"gmPriority2"`
	StepsRemoved            uint16 `json:"stepsRemoved"`
	TimeSource              uint8  `json:"timeSource"`
	TimeSourceLabel         string `json:"timeSourceLabel"`
	UtcOffset               int16  `json:"utcOffset"`
	TwoStep                 bool   `json:"twoStep"`
	DomainNumber            uint8  `json:"domainNumber"`
	Peer                    string `json:"peer"`
	LastSeen                string `json:"lastSeen"`
	AnnounceCount           uint64 `json:"announceCount"`
	IsBest                  bool   `json:"isBest"`
	BestReason              string `json:"bestReason"`
}
