package iec101

import (
	"protosim/core"
	"protosim/protocols/iec104"
)

// ServerConfig configures the pure-serial IEC 60870-5-101 controlled station (slave).
type ServerConfig struct {
	core.SerialConfig
	LinkMode         string                `json:"linkMode"`         // "unbalanced" | "balanced"
	LinkAddrLen      int                   `json:"linkAddrLen"`      // 0 (balanced only) | 1 | 2
	LinkAddr         uint16                `json:"linkAddr"`         // local link address
	RemoteLinkAddr   uint16                `json:"remoteLinkAddr"`   // balanced mode peer link address
	UseSingleCharAck bool                  `json:"useSingleCharAck"` // respond with 0xE5 where permitted
	AckTimeoutMs     int                   `json:"ackTimeoutMs"`     // balanced primary ACK timeout
	RepeatTimeoutMs  int                   `json:"repeatTimeoutMs"`  // balanced primary retry budget
	IdleTimeoutMs    int                   `json:"idleTimeoutMs"`    // link idle timeout
	CommonAddress    uint16                `json:"commonAddress"`
	StrictCA         bool                  `json:"strictCa"`
	SendInitEnd      bool                  `json:"sendInitEnd"`      // enqueue M_EI_NA_1 on Reset Remote Link
	UseTimeTagOnGI   bool                  `json:"useTimeTagOnGi"`   // optional time tag in GI
	UseCP24Time      bool                  `json:"useCp24Time"`      // emit 3-byte CP24Time2a (_TA_1) for time-tagged points
	FileDir          string                `json:"fileDir"`
	AllowFileWrite   bool                  `json:"allowFileWrite"`
	AppParams        iec104.AppParams      `json:"appParams"`
	Governance       core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:     core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		LinkMode:         LinkModeUnbalanced,
		LinkAddrLen:      1,
		LinkAddr:         1,
		RemoteLinkAddr:   1,
		UseSingleCharAck: true,
		AckTimeoutMs:     1000,
		RepeatTimeoutMs:  3000,
		IdleTimeoutMs:    5000,
		CommonAddress:    1,
		StrictCA:         true,
		SendInitEnd:      true,
		UseTimeTagOnGI:   false,
		UseCP24Time:      false,
		AllowFileWrite:   true,
		AppParams:        iec104.AppParams{SizeCOT: 2, SizeCA: 2, SizeIOA: 3, OA: 0},
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	if c.LinkMode != LinkModeBalanced {
		c.LinkMode = LinkModeUnbalanced
	}
	c.LinkAddrLen = normalizeLinkAddrLen(c.LinkMode, c.LinkAddrLen)
	if c.AckTimeoutMs < 100 {
		c.AckTimeoutMs = 1000
	}
	if c.RepeatTimeoutMs < c.AckTimeoutMs {
		c.RepeatTimeoutMs = c.AckTimeoutMs * 3
	}
	if c.IdleTimeoutMs < 500 {
		c.IdleTimeoutMs = 5000
	}
	if c.AppParams.SizeCOT != 1 && c.AppParams.SizeCOT != 2 {
		c.AppParams.SizeCOT = 2
	}
	if c.AppParams.SizeCA != 1 && c.AppParams.SizeCA != 2 {
		c.AppParams.SizeCA = 2
	}
	if c.AppParams.SizeIOA < 1 || c.AppParams.SizeIOA > 3 {
		c.AppParams.SizeIOA = 3
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ServerFileConfig is the persisted JSON structure for protocolSim/iec101-server.json.
type ServerFileConfig struct {
	Version int                 `json:"version"`
	Server  ServerConfig        `json:"server"`
	Points  []iec104.PointEntry `json:"points"`
}

func DefaultServerFileConfig() ServerFileConfig {
	ps := iec104.NewPointStore()
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
		Points:  ps.Snapshot(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.Points == nil {
		fc.Points = []iec104.PointEntry{}
	}
}

// ClientConfig configures the pure-serial IEC 60870-5-101 controlling station (master).
type ClientConfig struct {
	core.SerialConfig
	LinkMode         string           `json:"linkMode"`         // "unbalanced" | "balanced"
	LinkAddrLen      int              `json:"linkAddrLen"`      // 0 (balanced only) | 1 | 2
	LinkAddr         uint16           `json:"linkAddr"`         // target slave link address
	OwnLinkAddr      uint16           `json:"ownLinkAddr"`      // own address (balanced mode)
	UseSingleCharAck bool             `json:"useSingleCharAck"` // balanced secondary ACK style
	AckTimeoutMs     int              `json:"ackTimeoutMs"`
	RepeatTimeoutMs  int              `json:"repeatTimeoutMs"`
	PollIntervalMs   int              `json:"pollIntervalMs"`   // Class 2 cyclic poll interval in unbalanced mode (0=manual)
	AutoInitLink     bool             `json:"autoInitLink"`     // send FC=9 -> FC=0 on open
	AutoGI           bool             `json:"autoGi"`           // send GI after link ready
	CommonAddress    uint16           `json:"commonAddress"`
	AppParams        iec104.AppParams `json:"appParams"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:     core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		LinkMode:         LinkModeUnbalanced,
		LinkAddrLen:      1,
		LinkAddr:         1,
		OwnLinkAddr:      0,
		UseSingleCharAck: true,
		AckTimeoutMs:     1000,
		RepeatTimeoutMs:  3000,
		PollIntervalMs:   1000,
		AutoInitLink:     true,
		AutoGI:           false,
		CommonAddress:    1,
		AppParams:        iec104.AppParams{SizeCOT: 2, SizeCA: 2, SizeIOA: 3, OA: 0},
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	if c.LinkMode != LinkModeBalanced {
		c.LinkMode = LinkModeUnbalanced
	}
	c.LinkAddrLen = normalizeLinkAddrLen(c.LinkMode, c.LinkAddrLen)
	if c.AckTimeoutMs < 100 {
		c.AckTimeoutMs = 1000
	}
	if c.RepeatTimeoutMs < c.AckTimeoutMs {
		c.RepeatTimeoutMs = c.AckTimeoutMs * 3
	}
	if c.PollIntervalMs < 0 {
		c.PollIntervalMs = 0
	} else if c.PollIntervalMs > 60000 {
		c.PollIntervalMs = 60000
	}
	if c.AppParams.SizeCOT != 1 && c.AppParams.SizeCOT != 2 {
		c.AppParams.SizeCOT = 2
	}
	if c.AppParams.SizeCA != 1 && c.AppParams.SizeCA != 2 {
		c.AppParams.SizeCA = 2
	}
	if c.AppParams.SizeIOA < 1 || c.AppParams.SizeIOA > 3 {
		c.AppParams.SizeIOA = 3
	}
}
