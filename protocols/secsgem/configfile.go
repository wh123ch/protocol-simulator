package secsgem

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const ServerConfigFileName = "secs-gem-server.json"

type StatusVar struct {
	SVID  uint32 `json:"svid"`
	Name  string `json:"name"`
	Units string `json:"units"`
	Type  string `json:"type"` // A, U4, F4, BOOL
	Value string `json:"value"`
}

type EquipConst struct {
	ECID  uint32 `json:"ecid"`
	Name  string `json:"name"`
	Units string `json:"units"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type ServerConfig struct {
	Host      string       `json:"host"`
	Port      int          `json:"port"`
	SessionID uint16       `json:"sessionId"`
	MDLN      string       `json:"mdln"`    // 6-20 chars
	SoftRev   string       `json:"softRev"` // software version
	SVIDs     []StatusVar  `json:"svids"`
	ECIDs     []EquipConst `json:"ecids"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:      "0.0.0.0",
		Port:      DefaultPort,
		SessionID: 1,
		MDLN:      "PROTOSIM-EQP",
		SoftRev:   "1.0.0",
		SVIDs: []StatusVar{
			{SVID: 1001, Name: "ProcessState", Units: "", Type: "U4", Value: "4"},
			{SVID: 1002, Name: "ChamberTemp", Units: "degC", Type: "F4", Value: "350.5"},
			{SVID: 1003, Name: "ChamberPressure", Units: "mTorr", Type: "F4", Value: "12.4"},
			{SVID: 1004, Name: "WaferCount", Units: "pcs", Type: "U4", Value: "25"},
			{SVID: 1005, Name: "CurrentRecipe", Units: "", Type: "A", Value: "ETCH_V3"},
		},
		ECIDs: []EquipConst{
			{ECID: 2001, Name: "TempSetpoint", Units: "degC", Type: "F4", Value: "350.0"},
			{ECID: 2002, Name: "LinktestInterval", Units: "s", Type: "U4", Value: "30"},
		},
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	SessionID           uint16 `json:"sessionId"`
	TimeoutMs           int    `json:"timeoutMs"`
	LinktestSec         int    `json:"linktestSec"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		SessionID:           1,
		TimeoutMs:           3000,
		LinktestSec:         30,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	if err := json.Unmarshal(b, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if fc.Server.Port <= 0 {
		fc.Server.Port = DefaultPort
	}
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
