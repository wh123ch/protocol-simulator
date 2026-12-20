package oracle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 1521
	DefaultTLSPort       = 2484
	ServerConfigFileName = "oracle-server.json"
)

// OracleUser defines a simulated Oracle database account.
type OracleUser struct {
	UserName string `json:"userName"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// SimRow defines a row in the built-in in-memory SIM_TABLE.
type SimRow struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Val  string `json:"val"`
}

// ServerConfig holds Oracle TNS listener & simulated SQL engine settings.
type ServerConfig struct {
	Host         string       `json:"host"`
	Port         int          `json:"port"`
	EnableTLS    bool         `json:"enableTls"` // TCPS (2484)
	TLSPort      int          `json:"tlsPort"`
	ServiceNames []string     `json:"serviceNames"`
	Banner       string       `json:"banner"`
	SDUSize      uint16       `json:"sduSize"`
	Users        []OracleUser `json:"users"`
	Rows         []SimRow     `json:"rows"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:         "0.0.0.0",
		Port:         DefaultPort,
		EnableTLS:    false,
		TLSPort:      DefaultTLSPort,
		ServiceNames: []string{"ORCL", "XEPDB1", "SIMDB"},
		Banner:       "ProtoSim Simulated Oracle Database 19c Enterprise Edition (TNS 1521)",
		SDUSize:      8192,
		Users: []OracleUser{
			{UserName: "SYSTEM", Password: "oracle", Role: "DBA"},
			{UserName: "SIMUSER", Password: "simpass", Role: "CONNECT"},
		},
		Rows: []SimRow{
			{ID: 1, Name: "Pump-A", Val: "RUNNING"},
			{ID: 2, Name: "Valve-B", Val: "OPEN"},
			{ID: 3, Name: "Temp-C", Val: "42.5"},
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
	if c.TLSPort < 0 || c.TLSPort > 65535 {
		c.TLSPort = DefaultTLSPort
	}
	if c.SDUSize < 512 {
		c.SDUSize = 8192
	}
	if c.ServiceNames == nil {
		c.ServiceNames = []string{}
	}
	if c.Users == nil {
		c.Users = []OracleUser{}
	}
	if c.Rows == nil {
		c.Rows = []SimRow{}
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
			ServiceNames json.RawMessage `json:"serviceNames"`
			Users        json.RawMessage `json:"users"`
			Rows         json.RawMessage `json:"rows"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if strings.TrimSpace(string(probe.Server.ServiceNames)) == "[]" {
		fc.Server.ServiceNames = []string{}
	}
	if strings.TrimSpace(string(probe.Server.Users)) == "[]" {
		fc.Server.Users = []OracleUser{}
	}
	if strings.TrimSpace(string(probe.Server.Rows)) == "[]" {
		fc.Server.Rows = []SimRow{}
	}
	fc.Server.normalize()
	return fc, nil
}
