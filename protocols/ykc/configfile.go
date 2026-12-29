package ykc

import (
	"strings"

	"protosim/core"
)

type ServerConfig struct {
	Host         string                `json:"host"`
	Port         int                   `json:"port"`
	Transport    string                `json:"transport"`
	BillingMatch bool                  `json:"billingMatch"` // 0x05 -> 0x06 result (true=0x00 match, false=0x01 mismatch)
	Governance   core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:         "0.0.0.0",
		Port:         DefaultPort,
		Transport:    "tcp",
		BillingMatch: true,
		Governance:   core.DefaultGovernanceConfig(),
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
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

type PileRecord struct {
	PileNo   string  `json:"pileNo"`
	GunNo    uint8   `json:"gunNo"`
	Online   bool    `json:"online"`
	Status   string  `json:"status"`
	Voltage  float64 `json:"voltage"`
	Current  float64 `json:"current"`
	SOC      uint8   `json:"soc"`
	Energy   float64 `json:"energy"`
	LastSeen string  `json:"lastSeen"`
	Peer     string  `json:"peer"`
	ConnID   string  `json:"connId"`
	Trades   uint64  `json:"trades"`
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	PileNo              string `json:"pileNo"`
	GunNo               uint8  `json:"gunNo"`
	ProtoVer            string `json:"protoVer"` // "V1.6" | "V1.5"
	PileType            uint8  `json:"pileType"` // 0=直流 1=交流
	GunCnt              uint8  `json:"gunCnt"`
	FWVer               string `json:"fwVer"`
	NetType             uint8  `json:"netType"` // 0=SIM 1=LAN 2=WAN 3=其他
	SIM                 string `json:"sim"`
	Carrier             uint8  `json:"carrier"` // 0=移动 2=电信 3=联通 4=其他
	ModelNo             string `json:"modelNo"` // 2B BCD e.g. "0100"
	AutoReplyDownlink   bool   `json:"autoReplyDownlink"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		PileNo:              "32010200000001",
		GunNo:               1,
		ProtoVer:            "V1.6",
		PileType:            0,
		GunCnt:              2,
		FWVer:               "V1.6.000",
		NetType:             0,
		SIM:                 "00000000000000000000",
		Carrier:             4,
		ModelNo:             "0100",
		AutoReplyDownlink:   true,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
		TimeoutMs:           3000,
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
	if strings.TrimSpace(c.PileNo) == "" {
		c.PileNo = "32010200000001"
	}
	if c.GunNo == 0 {
		c.GunNo = 1
	} else if c.GunNo > 99 {
		c.GunNo = 99
	}
	if c.ProtoVer != "V1.5" {
		c.ProtoVer = "V1.6"
	}
	if c.GunCnt == 0 {
		c.GunCnt = 1
	}
	if strings.TrimSpace(c.FWVer) == "" {
		c.FWVer = c.ProtoVer + ".000"
	}
	if strings.TrimSpace(c.ModelNo) == "" {
		c.ModelNo = "0100"
	}
	if strings.TrimSpace(c.SIM) == "" {
		c.SIM = "00000000000000000000"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}

func (c ClientConfig) protoVerByte() byte {
	if c.ProtoVer == "V1.5" {
		return ProtoVerV15
	}
	return ProtoVerV16
}

type HistoryEntry struct {
	Time    string `json:"time"`
	Op      string `json:"op"`
	Summary string `json:"summary"`
	ReqHex  string `json:"reqHex"`
	RspHex  string `json:"rspHex"`
	IsError bool   `json:"isError"`
}
