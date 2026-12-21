package sip

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 5060
	DefaultTLSPort       = 5061
	ServerConfigFileName = "sip-server.json"
)

type SIPUser struct {
	UserName    string `json:"userName"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
}

type ServerConfig struct {
	Host           string    `json:"host"`
	Port           int       `json:"port"`
	Transport      string    `json:"transport"` // "both" | "udp" | "tcp"
	EnableTLS      bool      `json:"enableTls"` // SIPS/TLS (5061)
	TLSPort        int       `json:"tlsPort"`
	Domain         string    `json:"domain"`
	Realm          string    `json:"realm"`
	RequireAuth    bool      `json:"requireAuth"`
	ProxyAuth      bool      `json:"proxyAuth"`  // 407 instead of 401 on INVITE
	AnswerMode     string    `json:"answerMode"` // "200" | "486" | "ringing"
	RingingDelayMs int       `json:"ringingDelayMs"`
	SDPAudioPort   int       `json:"sdpAudioPort"`
	EnableRTP      bool      `json:"enableRtp"` // real RFC 3550 PCMU UDP echo on sdpAudioPort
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
		Transport:      "both",
		EnableTLS:      false,
		TLSPort:        DefaultTLSPort,
		Domain:         "protosim.local",
		Realm:          "protosim.local",
		RequireAuth:    true,
		ProxyAuth:      false,
		AnswerMode:     "200",
		RingingDelayMs: 80,
		SDPAudioPort:   40000,
		EnableRTP:      false,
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
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp", "udp", "both":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "both"
	}
	if c.TLSPort < 0 || c.TLSPort > 65535 {
		c.TLSPort = DefaultTLSPort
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
	if c.SDPAudioPort < 0 || c.SDPAudioPort > 65535 {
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
