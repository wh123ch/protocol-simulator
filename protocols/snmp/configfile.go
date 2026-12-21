package snmp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 161
	DefaultTrapPort      = 162
	ServerConfigFileName = "snmp-server.json"
)

// USMUser defines an SNMPv3 USM account.
type USMUser struct {
	UserName  string `json:"userName"`
	AuthProto string `json:"authProto"` // "none"|"MD5"|"SHA1"|"SHA224"|"SHA256"|"SHA384"|"SHA512"
	AuthPass  string `json:"authPass"`
	PrivProto string `json:"privProto"` // "none"|"DES"|"AES128"|"AES192"|"AES256"
	PrivPass  string `json:"privPass"`
	Writable  bool   `json:"writable"`
	ReadView  string `json:"readView"`
	WriteView string `json:"writeView"`
}

// VACMView defines an RFC 3415 OID subtree view.
type VACMView struct {
	Name     string   `json:"name"`
	Included []string `json:"included"`
	Excluded []string `json:"excluded"`
}

// MIBObject represents one scalar/instance entry in the simulated MIB tree.
type MIBObject struct {
	OID      string `json:"oid"`
	Name     string `json:"name"`
	Type     string `json:"type"` // "STRING" | "INT" | "TIMETICKS" | "COUNTER32" | "GAUGE32" | "COUNTER64" | "IP" | "OID"
	Value    string `json:"value"`
	Writable bool   `json:"writable"`
}

// ServerConfig holds SNMP Agent simulator settings persisted in snmp-server.json.
type ServerConfig struct {
	Host              string      `json:"host"`
	Port              int         `json:"port"`
	Transport         string      `json:"transport"` // "both" | "udp" | "tcp"
	EnableTCP         bool        `json:"enableTcp"` // RFC 3430 SNMP over TCP
	EngineIDHex       string      `json:"engineIdHex"`
	EngineBoots       uint32      `json:"engineBoots"`
	EnforceTimeWindow bool        `json:"enforceTimeWindow"` // RFC 3414 ±150s
	ReadCommunity     string      `json:"readCommunity"`
	WriteCommunity    string      `json:"writeCommunity"`
	TrapTarget        string      `json:"trapTarget"`
	Users             []USMUser   `json:"users"`
	Views             []VACMView  `json:"views"`
	OIDs              []MIBObject `json:"oids"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		Transport:         "both",
		EnableTCP:         true,
		EngineIDHex:       "80001F888050524F544F53494D01",
		EngineBoots:       1,
		EnforceTimeWindow: true,
		ReadCommunity:     "public",
		WriteCommunity:    "private",
		TrapTarget:        "127.0.0.1:162",
		Users: []USMUser{
			{UserName: "simuser", AuthProto: "SHA256", AuthPass: "AuthPass1234", PrivProto: "AES128", PrivPass: "PrivPass1234", Writable: true, ReadView: "all", WriteView: "all"},
			{UserName: "rouser", AuthProto: "SHA1", AuthPass: "ReadOnly1234", PrivProto: "DES", PrivPass: "PrivPass1234", Writable: false, ReadView: "systemOnly", WriteView: ""},
		},
		Views: []VACMView{
			{Name: "all", Included: []string{"1.3.6.1"}, Excluded: []string{}},
			{Name: "systemOnly", Included: []string{"1.3.6.1.2.1.1"}, Excluded: []string{"1.3.6.1.2.1.1.4.0"}},
		},
		OIDs: []MIBObject{
			{OID: "1.3.6.1.2.1.1.1.0", Name: "sysDescr", Type: "STRING", Value: "ProtoSim SNMP Agent (v1/v2c/v3 USM+VACM)", Writable: false},
			{OID: "1.3.6.1.2.1.1.2.0", Name: "sysObjectID", Type: "OID", Value: "1.3.6.1.4.1.99999", Writable: false},
			{OID: "1.3.6.1.2.1.1.3.0", Name: "sysUpTime", Type: "TIMETICKS", Value: "0", Writable: false},
			{OID: "1.3.6.1.2.1.1.4.0", Name: "sysContact", Type: "STRING", Value: "ops@protosim.local", Writable: true},
			{OID: "1.3.6.1.2.1.1.5.0", Name: "sysName", Type: "STRING", Value: "ProtoSim-Agent-01", Writable: true},
			{OID: "1.3.6.1.2.1.1.6.0", Name: "sysLocation", Type: "STRING", Value: "Lab Rack A", Writable: true},
			{OID: "1.3.6.1.2.1.1.7.0", Name: "sysServices", Type: "INT", Value: "72", Writable: false},
			{OID: "1.3.6.1.2.1.2.1.0", Name: "ifNumber", Type: "INT", Value: "2", Writable: false},
			{OID: "1.3.6.1.4.1.99999.1.0", Name: "simTempC", Type: "GAUGE32", Value: "26", Writable: true},
			{OID: "1.3.6.1.4.1.99999.2.0", Name: "simPacketCount", Type: "COUNTER64", Value: "102400", Writable: false},
			{OID: "1.3.6.1.4.1.99999.3.0", Name: "simNote", Type: "STRING", Value: "OK", Writable: true},
			{OID: "1.3.6.1.4.1.99999.4.0", Name: "simIpAddr", Type: "IP", Value: "127.0.0.1", Writable: true},
		},
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp":
		c.Transport = "tcp"
		c.EnableTCP = true
	case "udp":
		c.Transport = "udp"
		c.EnableTCP = false
	case "both":
		c.Transport = "both"
		c.EnableTCP = true
	default:
		if c.EnableTCP {
			c.Transport = "both"
		} else {
			c.Transport = "udp"
		}
	}
	if c.EngineBoots == 0 {
		c.EngineBoots = 1
	}
	if strings.TrimSpace(c.EngineIDHex) == "" {
		c.EngineIDHex = "80001F888050524F544F53494D01"
	}
	if c.Users == nil {
		c.Users = []USMUser{}
	}
	if c.Views == nil {
		c.Views = []VACMView{}
	}
	if c.OIDs == nil {
		c.OIDs = []MIBObject{}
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
			OIDs  json.RawMessage `json:"oids"`
			Users json.RawMessage `json:"users"`
			Views json.RawMessage `json:"views"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if strings.TrimSpace(string(probe.Server.OIDs)) == "[]" {
		fc.Server.OIDs = []MIBObject{}
	}
	if strings.TrimSpace(string(probe.Server.Users)) == "[]" {
		fc.Server.Users = []USMUser{}
	}
	if strings.TrimSpace(string(probe.Server.Views)) == "[]" {
		fc.Server.Views = []VACMView{}
	}
	fc.Server.normalize()
	return fc, nil
}
