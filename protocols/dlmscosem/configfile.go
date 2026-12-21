package dlmscosem

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const ServerConfigFileName = "dlms-cosem-server.json"

type COSEMObject struct {
	ClassID     uint16     `json:"classId"`
	OBIS        string     `json:"obis"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Value       COSEMValue `json:"value"`
	Unit        string     `json:"unit,omitempty"`
	Scaler      int8       `json:"scaler,omitempty"`
	Writable    bool       `json:"writable,omitempty"`
}

type ServerConfig struct {
	Host        string        `json:"host"`
	Port        int           `json:"port"`
	Password    string        `json:"password"` // empty => no auth, non-empty => LLS
	ServerWPort uint16        `json:"serverWPort"`
	MaxPDUSize  uint16        `json:"maxPduSize"`
	Objects     []COSEMObject `json:"objects"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:        "0.0.0.0",
		Port:        DefaultPort,
		Password:    "",
		ServerWPort: 1,
		MaxPDUSize:  1024,
		Objects: []COSEMObject{
			{ClassID: 1, OBIS: "0.0.96.1.0.255", Name: "Meter_Serial", Description: "电表出厂编号", Value: COSEMValue{Type: "string", Val: "PSIM20260001"}},
			{ClassID: 8, OBIS: "0.0.1.0.0.255", Name: "Clock", Description: "设备实时时钟", Value: COSEMValue{Type: "string", Val: "2026-12-21 21:00:00"}, Writable: true},
			{ClassID: 3, OBIS: "1.0.1.8.0.255", Name: "ActiveEnergy_Imp", Description: "正向有功总电能", Value: COSEMValue{Type: "uint32", Val: "123456"}, Unit: "Wh", Scaler: 0},
			{ClassID: 3, OBIS: "1.0.2.8.0.255", Name: "ActiveEnergy_Exp", Description: "反向有功总电能", Value: COSEMValue{Type: "uint32", Val: "4500"}, Unit: "Wh", Scaler: 0},
			{ClassID: 3, OBIS: "1.0.32.7.0.255", Name: "Voltage_L1", Description: "A相电压", Value: COSEMValue{Type: "float32", Val: "220.5"}, Unit: "V", Scaler: 0},
			{ClassID: 3, OBIS: "1.0.31.7.0.255", Name: "Current_L1", Description: "A相电流", Value: COSEMValue{Type: "float32", Val: "5.25"}, Unit: "A", Scaler: 0},
			{ClassID: 3, OBIS: "1.0.1.7.0.255", Name: "ActivePower", Description: "总有功功率", Value: COSEMValue{Type: "float32", Val: "1157.6"}, Unit: "W", Scaler: 0},
			{ClassID: 70, OBIS: "0.0.96.3.10.255", Name: "DisconnectControl", Description: "负荷开关控制 (ACTION m1=断开 m2=合闸)", Value: COSEMValue{Type: "bool", Val: "true"}, Writable: true},
			{ClassID: 1, OBIS: "0.0.94.91.10.255", Name: "Threshold_W", Description: "需量阈值", Value: COSEMValue{Type: "uint32", Val: "5000"}, Unit: "W", Writable: true},
			{ClassID: 7, OBIS: "1.0.99.1.0.255", Name: "LoadProfile_1", Description: "负荷曲线 Profile Generic (示例缓冲区)", Value: COSEMValue{Type: "string", Val: "2026-12-21T21:00,123456,220.5;2026-12-21T21:15,123480,220.8"}},
		},
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ClientWPort         uint16 `json:"clientWPort"`
	ServerWPort         uint16 `json:"serverWPort"`
	Password            string `json:"password"`
	MaxPDUSize          uint16 `json:"maxPduSize"`
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		ClientWPort:         16,
		ServerWPort:         1,
		Password:            "",
		MaxPDUSize:          1024,
		TimeoutMs:           3000,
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
