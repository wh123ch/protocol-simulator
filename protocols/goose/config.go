package goose

import (
	"strings"
	"time"

	"protosim/core"
)

// ControlBlockConfig configures a single GOOSE Publisher Control Block (GoCB).
type ControlBlockConfig struct {
	ID         string      `json:"id"`
	Enabled    bool        `json:"enabled"`
	Name       string      `json:"name"`
	GocbRef    string      `json:"gocbRef"`
	DatSet     string      `json:"datSet"`
	GoID       string      `json:"goID"`
	AppID      uint16      `json:"appId"`
	DstMAC     string      `json:"dstMac"`
	UseVLAN    bool        `json:"useVlan"`
	VLANPrio   uint8       `json:"vlanPrio"`
	VLANID     uint16      `json:"vlanId"`
	ConfRev    uint32      `json:"confRev"`
	Simulation bool        `json:"simulation"`
	NdsCom     bool        `json:"ndsCom"`
	MinTimeMs  int         `json:"minTimeMs"` // T1: initial fast retransmission interval
	MaxTimeMs  int         `json:"maxTimeMs"` // T0: steady-state heartbeat interval
	Entries    []DataValue `json:"entries"`
}

// ServerConfig persists GOOSE Publisher configuration in goose-server.json.
type ServerConfig struct {
	Transport     string                `json:"transport"` // "l2" (primary) | "udp-sim"
	Host          string                `json:"host"`      // udp-sim destination host (default 127.0.0.1)
	Port          int                   `json:"port"`      // udp-sim destination port (default 10288)
	L2Adapter     string                `json:"l2Adapter"`
	L2MAC         string                `json:"l2Mac"`
	ControlBlocks []ControlBlockConfig  `json:"controlBlocks"`
	Governance    core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns realistic substation GOOSE Publisher defaults covering major MMS data types.
func DefaultServerConfig() ServerConfig {
	nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	return ServerConfig{
		Transport: TransportL2,
		Host:      "127.0.0.1",
		Port:      DefaultUDPSimPort,
		L2Adapter: "",
		L2MAC:     "",
		ControlBlocks: []ControlBlockConfig{
			{
				ID:        "cb-trip-1",
				Enabled:   true,
				Name:      "PTRC1 跳闸信号",
				GocbRef:   "IED1_PROT/LLN0$GO$gocbTrip1",
				DatSet:    "IED1_PROT/LLN0$dsTrip1",
				GoID:      "IED1_GOOSE_TRIP1",
				AppID:     0x0001,
				DstMAC:    "01:0C:CD:01:00:01",
				UseVLAN:   true,
				VLANPrio:  4,
				VLANID:    0,
				ConfRev:   1,
				MinTimeMs: 50,
				MaxTimeMs: 1000,
				Entries: []DataValue{
					{Name: "PTRC1.Tr.general", Type: TypeBoolean, Value: "false"},
					{Name: "PTRC1.Tr.q", Type: TypeBitString, Value: "0000000000000"},
					{Name: "PTRC1.Tr.t", Type: TypeUTCTime, Value: nowISO, Quality: "0x0A"},
					{Name: "XCBR1.Pos.stVal", Type: TypeBitString, Value: "10"}, // Dbpos: 10=ON(closed), 01=OFF(open)
					{Name: "XCBR1.BayName", Type: TypeVisibleString, Value: "110kV-Line1"},
				},
			},
			{
				ID:        "cb-meas-2",
				Enabled:   true,
				Name:      "MMXU1 联锁/遥测",
				GocbRef:   "IED1_MEAS/LLN0$GO$gocbMeas1",
				DatSet:    "IED1_MEAS/LLN0$dsMeas1",
				GoID:      "IED1_GOOSE_MEAS1",
				AppID:     0x0002,
				DstMAC:    "01:0C:CD:01:00:02",
				UseVLAN:   true,
				VLANPrio:  4,
				VLANID:    100,
				ConfRev:   2,
				MinTimeMs: 100,
				MaxTimeMs: 2000,
				Entries: []DataValue{
					{Name: "MMXU1.PhV.phsA", Type: TypeFloat, Value: "63508.5"},
					{Name: "ATCC1.TapChg.valWTr", Type: TypeInt, Value: "3"},
					{Name: "XCBR1.OpCnt.stVal", Type: TypeUint, Value: "142"},
					{Name: "LD0.Note", Type: TypeMMSString, Value: "母线联锁正常"},
					{Name: "LD0.Tag", Type: TypeOctetString, Value: "DE AD BE EF"},
					{
						Name: "CSWI1.Composite",
						Type: TypeStruct,
						Children: []DataValue{
							{Name: "Enable", Type: TypeBoolean, Value: "true"},
							{Name: "Mode", Type: TypeUint, Value: "1"},
						},
					},
					{
						Name: "GGIO1.Flags",
						Type: TypeArray,
						Children: []DataValue{
							{Type: TypeBoolean, Value: "true"},
							{Type: TypeBoolean, Value: "false"},
						},
					},
				},
			},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDPSim:
		c.Transport = TransportUDPSim
	default:
		c.Transport = TransportL2
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultUDPSimPort
	}
	if len(c.ControlBlocks) == 0 {
		c.ControlBlocks = DefaultServerConfig().ControlBlocks
	}
	for i := range c.ControlBlocks {
		cb := &c.ControlBlocks[i]
		if strings.TrimSpace(cb.ID) == "" {
			cb.ID = "cb-" + strings.ToLower(strings.ReplaceAll(cb.GoID, " ", "-"))
			if cb.ID == "cb-" {
				cb.ID = "cb-" + string(rune('1'+i%9))
			}
		}
		if strings.TrimSpace(cb.GocbRef) == "" {
			cb.GocbRef = "IED1_LD0/LLN0$GO$" + cb.ID
		}
		if strings.TrimSpace(cb.DatSet) == "" {
			cb.DatSet = "IED1_LD0/LLN0$ds_" + cb.ID
		}
		if strings.TrimSpace(cb.GoID) == "" {
			cb.GoID = cb.GocbRef
		}
		if strings.TrimSpace(cb.DstMAC) == "" {
			cb.DstMAC = DefaultDstMAC
		}
		if cb.VLANPrio > 7 {
			cb.VLANPrio = 7
		}
		if cb.VLANID > 4095 {
			cb.VLANID = 4095
		}
		if cb.ConfRev == 0 {
			cb.ConfRev = 1
		}
		if cb.MinTimeMs < 1 {
			cb.MinTimeMs = 1
		} else if cb.MinTimeMs > 60000 {
			cb.MinTimeMs = 60000
		}
		if cb.MaxTimeMs < cb.MinTimeMs {
			cb.MaxTimeMs = cb.MinTimeMs
		} else if cb.MaxTimeMs > 60000 {
			cb.MaxTimeMs = 60000
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func cloneServerConfig(c ServerConfig) ServerConfig {
	cp := c
	cp.ControlBlocks = make([]ControlBlockConfig, len(c.ControlBlocks))
	for i, cb := range c.ControlBlocks {
		cbCp := cb
		cbCp.Entries = cloneDataSlice(cb.Entries)
		cp.ControlBlocks[i] = cbCp
	}
	return cp
}

// ClientConfig configures the GOOSE Subscriber client.
type ClientConfig struct {
	Transport        string `json:"transport"` // "l2" (primary) | "udp-sim"
	Host             string `json:"host"`      // udp-sim listen host (default 127.0.0.1)
	Port             int    `json:"port"`      // udp-sim listen port (default 10288)
	L2Adapter        string `json:"l2Adapter"`
	L2MAC            string `json:"l2Mac"`
	IgnoreSelfEcho   bool   `json:"ignoreSelfEcho"`
	FilterAppID      string `json:"filterAppId"`   // optional hex/dec filter
	FilterGocbRef    string `json:"filterGocbRef"` // optional substring filter
	FilterDstMAC     string `json:"filterDstMac"`  // optional exact MAC filter
	ExpectedConfRev  uint32 `json:"expectedConfRev"`
	AlertSimulation  bool   `json:"alertSimulation"`
	MaxHistory       int    `json:"maxHistory"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Transport:       TransportL2,
		Host:            "127.0.0.1",
		Port:            DefaultUDPSimPort,
		AlertSimulation: true,
		MaxHistory:      100,
	}
}

func (c *ClientConfig) normalize() {
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDPSim:
		c.Transport = TransportUDPSim
	default:
		c.Transport = TransportL2
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultUDPSimPort
	}
	c.FilterAppID = strings.TrimSpace(c.FilterAppID)
	c.FilterGocbRef = strings.TrimSpace(c.FilterGocbRef)
	c.FilterDstMAC = strings.TrimSpace(c.FilterDstMAC)
	if c.MaxHistory < 10 {
		c.MaxHistory = 100
	} else if c.MaxHistory > 500 {
		c.MaxHistory = 500
	}
}
