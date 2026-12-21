package hartip

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const ServerConfigFileName = "hart-ip-server.json"

type ServerConfig struct {
	Host            string  `json:"host"`
	Port            int     `json:"port"`
	Transport       string  `json:"transport"` // "tcp" or "udp"
	ManufacturerID  byte    `json:"manufacturerId"`
	DeviceType      byte    `json:"deviceType"`
	DeviceID        uint32  `json:"deviceId"`
	PollingAddr     byte    `json:"pollingAddr"`
	Tag             string  `json:"tag"`
	Descriptor      string  `json:"descriptor"`
	Message         string  `json:"message"`
	FinalAssembly   uint32  `json:"finalAssembly"`
	LoopCurrentMA   float32 `json:"loopCurrentMa"`
	PV              float32 `json:"pv"`
	PVUnit          byte    `json:"pvUnit"` // 32=degC, 7=bar, 39=L/s
	SV              float32 `json:"sv"`
	SVUnit          byte    `json:"svUnit"`
	TV              float32 `json:"tv"`
	TVUnit          byte    `json:"tvUnit"`
	QV              float32 `json:"qv"`
	QVUnit          byte    `json:"qvUnit"`
	LowerRange      float32 `json:"lowerRange"`
	UpperRange      float32 `json:"upperRange"`
	WriteProtect    bool    `json:"writeProtect"`
	AdditionalState byte    `json:"additionalState"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		Transport:      "tcp",
		ManufacturerID: 0x26, // example Emerson/Rosemount-like ID
		DeviceType:     0x4E,
		DeviceID:       0x123456,
		PollingAddr:    0,
		Tag:            "TT-101",
		Descriptor:     "REACTOR TEMP",
		Message:        "PROTOSIM HART-IP REV7",
		FinalAssembly:  1001,
		LoopCurrentMA:  12.0,
		PV:             50.25,
		PVUnit:         32, // degC
		SV:             1.013,
		SVUnit:         7, // bar
		TV:             24.5,
		TVUnit:         32,
		QV:             100.0,
		QVUnit:         57, // %
		LowerRange:     0,
		UpperRange:     100,
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" or "udp"
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		TimeoutMs:           2500,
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
