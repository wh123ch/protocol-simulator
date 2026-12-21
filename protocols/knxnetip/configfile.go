package knxnetip

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const ServerConfigFileName = "knxnet-ip-server.json"

type GroupPoint struct {
	Address     string `json:"address"` // e.g. "1/1/1"
	Name        string `json:"name"`
	DPT         string `json:"dpt"` // 1.001, 5.001, 5.010, 9.001, 14.056, 16.001, 20.102
	Value       string `json:"value"`
	Description string `json:"description"`
	Writable    bool   `json:"writable"`
}

type ServerConfig struct {
	Host            string       `json:"host"`
	Port            int          `json:"port"`
	Transport       string       `json:"transport"` // "udp" | "tcp" | "both"
	DeviceName      string       `json:"deviceName"`
	PhysicalAddress string       `json:"physicalAddress"`
	TunnelBaseAddr  string       `json:"tunnelBaseAddr"`
	MaxTunnels      int          `json:"maxTunnels"`
	EnableMulticast bool         `json:"enableMulticast"`
	MulticastGroup  string       `json:"multicastGroup"`
	Points          []GroupPoint `json:"points"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "udp",
		DeviceName:      "ProtoSim KNX/IP Router",
		PhysicalAddress: "1.1.0",
		TunnelBaseAddr:  "1.1.240",
		MaxTunnels:      8,
		EnableMulticast: false,
		MulticastGroup:  DefaultMulticast,
		Points: []GroupPoint{
			{Address: "1/1/1", Name: "Light_Switch_1", DPT: "1.001", Value: "1", Description: "照明开关1", Writable: true},
			{Address: "1/1/2", Name: "Light_Status_1", DPT: "1.001", Value: "1", Description: "照明状态反馈", Writable: false},
			{Address: "1/2/1", Name: "Dimmer_Level_1", DPT: "5.001", Value: "75.0", Description: "调光亮度(%)", Writable: true},
			{Address: "2/1/1", Name: "Room_Temp_1", DPT: "9.001", Value: "22.50", Description: "室内温度(°C)", Writable: false},
			{Address: "2/1/2", Name: "HVAC_Setpoint", DPT: "9.001", Value: "23.00", Description: "空调设定温度(°C)", Writable: true},
			{Address: "2/2/1", Name: "HVAC_Mode", DPT: "20.102", Value: "1", Description: "HVAC模式(0=Auto,1=Comfort,2=Standby)", Writable: true},
			{Address: "3/1/1", Name: "Power_Meter_W", DPT: "14.056", Value: "1234.5", Description: "有功功率(W)", Writable: false},
			{Address: "4/1/1", Name: "Zone_Label", DPT: "16.001", Value: "Lobby-A", Description: "区域文本标签", Writable: true},
		},
	}
}

type ClientConfig struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Mode           string `json:"mode"` // "tunnel" or "routing"
	TimeoutMs      int    `json:"timeoutMs"`
	HeartbeatSec   int    `json:"heartbeatSec"`
	AutoReconnect  bool   `json:"autoReconnect"`
	MulticastGroup string `json:"multicastGroup"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:           "127.0.0.1",
		Port:           DefaultPort,
		Mode:           "tunnel",
		TimeoutMs:      2000,
		HeartbeatSec:   30,
		AutoReconnect:  true,
		MulticastGroup: DefaultMulticast,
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
	if fc.Server.MaxTunnels <= 0 {
		fc.Server.MaxTunnels = 8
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
