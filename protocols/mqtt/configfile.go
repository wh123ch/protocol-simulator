package mqtt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 1883
	ServerConfigFileName = "mqtt-server.json"
)

// UserAccount configures MQTT broker authentication credentials.
type UserAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role,omitempty"`
}

// ServerConfig holds persisted and runtime configuration for the MQTT broker simulator.
type ServerConfig struct {
	Host                    string        `json:"host"`
	Port                    int           `json:"port"`
	AllowAnonymous          bool          `json:"allowAnonymous"`
	Users                   []UserAccount `json:"users"`
	AllowV311               bool          `json:"allowV311"`
	AllowV5                 bool          `json:"allowV5"`
	MaxQoS                  int           `json:"maxQoS"`
	RetainAvailable         bool          `json:"retainAvailable"`
	WildcardAvailable       bool          `json:"wildcardAvailable"`
	SharedSubAvailable      bool          `json:"sharedSubAvailable"`
	MaxPacketSize           int           `json:"maxPacketSize"`
	TopicAliasMax           int           `json:"topicAliasMax"`
	ReceiveMaximum          int           `json:"receiveMaximum"`
	ServerKeepAlive         int           `json:"serverKeepAlive"` // 0 = honor client keep alive
	EnforceKeepAlive        bool          `json:"enforceKeepAlive"`
	MaxConnections          int           `json:"maxConnections"`
	SessionExpiryDefaultSec int           `json:"sessionExpiryDefaultSec"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		AllowAnonymous: true,
		Users: []UserAccount{
			{Username: "admin", Password: "admin123", Role: "admin"},
			{Username: "device", Password: "device123", Role: "device"},
		},
		AllowV311:               true,
		AllowV5:                 true,
		MaxQoS:                  2,
		RetainAvailable:         true,
		WildcardAvailable:       true,
		SharedSubAvailable:      true,
		MaxPacketSize:           262144,
		TopicAliasMax:           16,
		ReceiveMaximum:          100,
		ServerKeepAlive:         0,
		EnforceKeepAlive:        true,
		MaxConnections:          100,
		SessionExpiryDefaultSec: 3600,
	}
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.MaxQoS < 0 || c.MaxQoS > 2 {
		c.MaxQoS = 2
	}
	if c.MaxPacketSize < 64 {
		c.MaxPacketSize = 262144
	}
	if c.TopicAliasMax < 0 || c.TopicAliasMax > 65535 {
		c.TopicAliasMax = 16
	}
	if c.ReceiveMaximum <= 0 || c.ReceiveMaximum > 65535 {
		c.ReceiveMaximum = 100
	}
	if c.ServerKeepAlive < 0 || c.ServerKeepAlive > 65535 {
		c.ServerKeepAlive = 0
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 100
	}
	if c.SessionExpiryDefaultSec < 0 {
		c.SessionExpiryDefaultSec = 3600
	}
	if !c.AllowV311 && !c.AllowV5 {
		c.AllowV311 = true
		c.AllowV5 = true
	}
	if c.Users == nil {
		c.Users = []UserAccount{}
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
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
	fc := DefaultServerFileConfig()
	var probe struct {
		Server struct {
			Users json.RawMessage `json:"users"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if len(probe.Server.Users) > 0 && string(probe.Server.Users) == "[]" {
		fc.Server.Users = []UserAccount{}
	}
	fc.normalize()
	return fc, nil
}
