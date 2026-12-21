package trdp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPDPort        = 17224
	DefaultMDPort        = 17225
	ServerConfigFileName = "trdp-server.json"
)

// DatasetField defines a typed IEC 61375-2-3 marshalled element inside a ComID payload.
type DatasetField struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // BOOL8|CHAR8|INT8|INT16|INT32|INT64|UINT8|UINT16|UINT32|UINT64|REAL32|REAL64|UTF16
	Value string `json:"value"`
}

// ComIDEntry defines a TRDP Process Data or Message Data ComID entry.
type ComIDEntry struct {
	ComID       uint32         `json:"comId"`
	Name        string         `json:"name"`
	Kind        string         `json:"kind"` // "PD" | "MD"
	ReplyComID  uint32         `json:"replyComId"`
	DataHex     string         `json:"dataHex"`
	Text        string         `json:"text"`
	Fields      []DatasetField `json:"fields"`
	CycleMs     int            `json:"cycleMs"`
	AutoPublish bool           `json:"autoPublish"`
	TargetAddr  string         `json:"targetAddr"` // unicast or multicast IP:port
	EnableSDTv2 bool           `json:"enableSdtV2"`
	SMI         uint32         `json:"smi"`
	STC         uint32         `json:"stc"`
}

// ServerConfig holds TRDP node settings persisted in trdp-server.json.
type ServerConfig struct {
	Host             string       `json:"host"`
	Transport        string       `json:"transport"` // "both" | "udp" | "tcp"
	PDPort           int          `json:"pdPort"`
	MDPort           int          `json:"mdPort"`
	EtbTopoCnt       uint32       `json:"etbTopoCnt"`
	OpTrnTopoCnt     uint32       `json:"opTrnTopoCnt"`
	StrictTopoCheck  bool         `json:"strictTopoCheck"`
	MDRequireConfirm bool         `json:"mdRequireConfirm"`
	ConfirmTimeoutMs int          `json:"confirmTimeoutMs"`
	SourceURI        string       `json:"sourceUri"`
	MulticastGroups  []string     `json:"multicastGroups"`
	CSTUUIDHex       string       `json:"cstUuidHex"`
	ComIDs           []ComIDEntry `json:"comIds"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Transport:        "both",
		PDPort:           DefaultPDPort,
		MDPort:           DefaultMDPort,
		EtbTopoCnt:       1,
		OpTrnTopoCnt:     1,
		StrictTopoCheck:  false,
		MDRequireConfirm: true,
		ConfirmTimeoutMs: 2000,
		SourceURI:        "svc.protosim.train",
		MulticastGroups:  []string{},
		CSTUUIDHex:       "00112233445566778899AABBCCDDEEFF",
		ComIDs: []ComIDEntry{
			{
				ComID: 1000, Name: "TCMS Speed/Traction PD", Kind: "PD", ReplyComID: 1001,
				Fields: []DatasetField{
					{Name: "speedKmh", Type: "REAL32", Value: "80.5"},
					{Name: "tractionPct", Type: "INT16", Value: "45"},
					{Name: "doorClosed", Type: "BOOL8", Value: "true"},
				},
				CycleMs: 500, AutoPublish: false, TargetAddr: "127.0.0.1:17224",
				EnableSDTv2: false, SMI: 0x00001000, STC: 0,
			},
			{ComID: 1001, Name: "TCMS Brake Status PD", Kind: "PD", ReplyComID: 1001, DataHex: "01 00 00 64 00 00 00 00", CycleMs: 1000},
			{ComID: 1002, Name: "Safe Vital PD (SDTv2)", Kind: "PD", ReplyComID: 1002, DataHex: "AA 55 01 02", EnableSDTv2: true, SMI: 0x00002001, STC: 1},
			{ComID: 2000, Name: "Door Control Status MD", Kind: "MD", ReplyComID: 2001, Text: `{"doors":"closed","speedKmh":80}`},
			{ComID: 2001, Name: "HVAC Telemetry MD", Kind: "MD", ReplyComID: 2001, Text: `{"tempC":23.5,"mode":"cool"}`},
		},
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.PDPort < 0 || c.PDPort > 65535 {
		c.PDPort = DefaultPDPort
	}
	if c.MDPort < 0 || c.MDPort > 65535 {
		c.MDPort = DefaultMDPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp", "udp", "both":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "both"
	}
	if c.ConfirmTimeoutMs <= 0 {
		c.ConfirmTimeoutMs = 2000
	}
	if strings.TrimSpace(c.SourceURI) == "" {
		c.SourceURI = "svc.protosim.train"
	}
	if c.MulticastGroups == nil {
		c.MulticastGroups = []string{}
	}
	if c.ComIDs == nil {
		c.ComIDs = []ComIDEntry{}
	}
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.Server.normalize()
	if fc.Version <= 0 {
		fc.Version = 1
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
	var probe struct {
		Server struct {
			ComIDs json.RawMessage `json:"comIds"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if strings.TrimSpace(string(probe.Server.ComIDs)) == "[]" {
		fc.Server.ComIDs = []ComIDEntry{}
	}
	fc.Server.normalize()
	return fc, nil
}
