package dnp3

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

const (
	DefaultPort          = 20000
	ServerConfigFileName = "dnp3-server.json"
)

// SimRule drives automatic value simulation for a DNP3 outstation point.
type SimRule struct {
	ID         string  `json:"id"`
	Enabled    bool    `json:"enabled"`
	Kind       string  `json:"kind"` // "bi" | "dbi" | "bo" | "counter" | "ai" | "ao"
	Index      uint16  `json:"index"`
	Mode       string  `json:"mode"` // "sine" | "ramp" | "random" | "toggle"
	Min        float64 `json:"min"`
	Max        float64 `json:"max"`
	Step       float64 `json:"step"`
	IntervalMs int     `json:"intervalMs"`
}

// ServerConfig configures the DNP3 outstation simulator.
type ServerConfig struct {
	Host                string    `json:"host"`
	Port                int       `json:"port"`
	LocalAddr           uint16    `json:"localAddr"`  // Outstation link address (default 10)
	MasterAddr          uint16    `json:"masterAddr"` // Expected master link address (0 = accept any)
	StrictAddr          bool      `json:"strictAddr"` // Ignore frames not addressed to LocalAddr/0xFFFF
	MaxConnections      int       `json:"maxConnections"`
	MaxEventBuffer      int       `json:"maxEventBuffer"` // Per-class event buffer cap
	SBOTimeoutMs        int       `json:"sboTimeoutMs"`
	UnsolicitedEnabled  bool      `json:"unsolicitedEnabled"` // Initial unsolicited state
	UnsolicitedDelayMs  int       `json:"unsolicitedDelayMs"`
	ResponseDelayMs     int       `json:"responseDelayMs"`
	IPWhitelistEnabled  bool      `json:"ipWhitelistEnabled"`
	IPWhitelist         []string  `json:"ipWhitelist"`
	SimRules            []SimRule `json:"simRules"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		LocalAddr:          10,
		MasterAddr:         0,
		StrictAddr:         true,
		MaxConnections:     16,
		MaxEventBuffer:     100,
		SBOTimeoutMs:       10000,
		UnsolicitedEnabled: false,
		UnsolicitedDelayMs: 300,
		ResponseDelayMs:    0,
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		SimRules: []SimRule{
			{
				ID:         "sim-ai-0",
				Enabled:    false,
				Kind:       "ai",
				Index:      2,
				Mode:       "sine",
				Min:        215.0,
				Max:        225.0,
				Step:       0.5,
				IntervalMs: 2000,
			},
		},
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 16
	}
	if c.MaxEventBuffer < 10 {
		c.MaxEventBuffer = 100
	}
	if c.SBOTimeoutMs < 500 {
		c.SBOTimeoutMs = 10000
	}
	if c.UnsolicitedDelayMs < 50 {
		c.UnsolicitedDelayMs = 300
	}
	if c.ResponseDelayMs < 0 {
		c.ResponseDelayMs = 0
	}
	if c.IPWhitelist == nil {
		c.IPWhitelist = []string{}
	}
	if c.SimRules == nil {
		c.SimRules = []SimRule{}
	}
}

// ServerFileConfig is the on-disk JSON configuration for the DNP3 outstation.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
	Points  []PointDef   `json:"points"`
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
		Points:  DefaultDemoPoints(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.Points == nil {
		fc.Points = []PointDef{}
	}
	for i := range fc.Points {
		fc.Points[i].normalize()
	}
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := DefaultServerFileConfig()
	var probe struct {
		Server map[string]json.RawMessage `json:"server"`
		Points json.RawMessage            `json:"points"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 DNP3 配置文件失败: %w", "Failed to parse DNP3 config file: %w"), err)
	}
	// Preserve explicit empty slices instead of falling back to defaults.
	if len(probe.Points) > 0 {
		fc.Points = []PointDef{}
	}
	if _, ok := probe.Server["ipWhitelist"]; ok {
		fc.Server.IPWhitelist = []string{}
	}
	if _, ok := probe.Server["simRules"]; ok {
		fc.Server.SimRules = []SimRule{}
	}
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 DNP3 配置文件失败: %w", "Failed to parse DNP3 config file: %w"), err)
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if path == "" {
		return errors.New(core.Tr("配置文件路径不能为空", "Config file path cannot be empty"))
	}
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf(core.Tr("创建配置目录失败: %w", "Failed to create config directory: %w"), err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf(core.Tr("写入配置文件失败: %w", "Failed to write config file: %w"), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if werr := os.WriteFile(path, data, 0o644); werr != nil {
			return fmt.Errorf(core.Tr("保存配置文件失败: %w", "Failed to save config file: %w"), werr)
		}
	}
	return nil
}
