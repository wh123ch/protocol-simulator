package sip

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 5060
	ServerConfigFileName = "sip-server.json"
)

// SIPUser defines an account accepted by the simulated SIP Registrar.
type SIPUser struct {
	UserName    string `json:"userName"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
}

// ServerConfig holds SIP UAS/Registrar settings persisted in sip-server.json.
type ServerConfig struct {
	Host           string    `json:"host"`
	Port           int       `json:"port"`
	Domain         string    `json:"domain"`
	Realm          string    `json:"realm"`
	RequireAuth    bool      `json:"requireAuth"`
	AnswerMode     string    `json:"answerMode"` // "200" | "486" | "ringing"
	RingingDelayMs int       `json:"ringingDelayMs"`
	SDPAudioPort   int       `json:"sdpAudioPort"`
	Users          []SIPUser `json:"users"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		Domain:         "protosim.local",
		Realm:          "protosim.local",
		RequireAuth:    true,
		AnswerMode:     "200",
		RingingDelayMs: 80,
		SDPAudioPort:   40000,
		Users: []SIPUser{
			{UserName: "1001", Password: "sip1001", DisplayName: "Alice"},
			{UserName: "1002", Password: "sip1002", DisplayName: "Bob"},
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
	if strings.TrimSpace(c.Domain) == "" {
		c.Domain = "protosim.local"
	}
	if strings.TrimSpace(c.Realm) == "" {
		c.Realm = c.Domain
	}
	if c.AnswerMode == "" {
		c.AnswerMode = "200"
	}
	if c.RingingDelayMs < 0 {
		c.RingingDelayMs = 0
	}
	if c.SDPAudioPort <= 0 || c.SDPAudioPort > 65535 {
		c.SDPAudioPort = 40000
	}
	if c.Users == nil {
		c.Users = []SIPUser{}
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
			Users json.RawMessage `json:"users"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if strings.TrimSpace(string(probe.Server.Users)) == "[]" {
		fc.Server.Users = []SIPUser{}
	}
	fc.Server.normalize()
	return fc, nil
}
