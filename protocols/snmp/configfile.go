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
	AuthProto string `json:"authProto"` // "none" | "SHA1" | "SHA256"
	AuthPass  string `json:"authPass"`
	PrivProto string `json:"privProto"` // "none" | "AES128"
	PrivPass  string `json:"privPass"`
	Writable  bool   `json:"writable"`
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
	Host           string      `json:"host"`
	Port           int         `json:"port"`
	EngineIDHex    string      `json:"engineIdHex"`
	ReadCommunity  string      `json:"readCommunity"`
	WriteCommunity string      `json:"writeCommunity"`
	TrapTarget     string      `json:"trapTarget"`
	Users          []USMUser   `json:"users"`
	OIDs           []MIBObject `json:"oids"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		EngineIDHex:    "80001F888050524F544F53494D01",
		ReadCommunity:  "public",
		WriteCommunity: "private",
		TrapTarget:     "127.0.0.1:162",
		Users: []USMUser{
			{UserName: "simuser", AuthProto: "SHA256", AuthPass: "AuthPass1234", PrivProto: "AES128", PrivPass: "PrivPass1234", Writable: true},
			{UserName: "rouser", AuthProto: "SHA1", AuthPass: "ReadOnly1234", PrivProto: "none", PrivPass: "", Writable: false},
		},
		OIDs: []MIBObject{
			{OID: "1.3.6.1.2.1.1.1.0", Name: "sysDescr", Type: "STRING", Value: "ProtoSim SNMP Agent (v1/v2c/v3 USM)", Writable: false},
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
	if strings.TrimSpace(c.EngineIDHex) == "" {
		c.EngineIDHex = "80001F888050524F544F53494D01"
	}
	if c.Users == nil {
		c.Users = []USMUser{}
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
	fc.Server.normalize()
	return fc, nil
}
