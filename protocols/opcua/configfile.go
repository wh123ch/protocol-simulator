package opcua

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 4840
	ServerConfigFileName = "opcua-server.json"
)

type UserAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role,omitempty"`
}

type SimNodeConfig struct {
	NodeID      string `json:"nodeId"`      // e.g. "ns=2;s=Simulation/Temperature"
	BrowseName  string `json:"browseName"`  // e.g. "Temperature"
	DisplayName string `json:"displayName"` // e.g. "温度 (℃)"
	Description string `json:"description,omitempty"`
	DataType    string `json:"dataType"`    // Boolean, Int32, UInt32, Float, Double, String
	Initial     string `json:"initial"`     // string representation
	Writable    bool   `json:"writable"`
	Historizing bool   `json:"historizing"`
	AutoSim     bool   `json:"autoSim"` // periodically drift numeric/bool value
}

type ServerConfig struct {
	Host                       string          `json:"host"`
	Port                       int             `json:"port"`
	EndpointPath               string          `json:"endpointPath"`
	ApplicationURI             string          `json:"applicationUri"`
	ProductURI                 string          `json:"productUri"`
	ApplicationName            string          `json:"applicationName"`
	AllowNone                  bool            `json:"allowNone"`
	AllowBasic256Sha256        bool            `json:"allowBasic256Sha256"`
	AllowAnonymous             bool            `json:"allowAnonymous"`
	Users                      []UserAccount   `json:"users"`
	MaxSessions                int             `json:"maxSessions"`
	SessionTimeoutMs           int             `json:"sessionTimeoutMs"`
	MaxSubscriptionsPerSession int             `json:"maxSubscriptionsPerSession"`
	SimIntervalMs              int             `json:"simIntervalMs"`
	HistoryMaxPerNode          int             `json:"historyMaxPerNode"`
	Nodes                      []SimNodeConfig `json:"nodes"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		EndpointPath:        "/protosim",
		ApplicationURI:      "urn:protosim:opcua:server",
		ProductURI:          "urn:protosim:opcua",
		ApplicationName:     "ProtoSim OPC UA Server",
		AllowNone:           true,
		AllowBasic256Sha256: true,
		AllowAnonymous:      true,
		Users: []UserAccount{
			{Username: "admin", Password: "admin123", Role: "admin"},
			{Username: "operator", Password: "op123456", Role: "operator"},
		},
		MaxSessions:                32,
		SessionTimeoutMs:           60000,
		MaxSubscriptionsPerSession: 16,
		SimIntervalMs:              1000,
		HistoryMaxPerNode:          200,
		Nodes: []SimNodeConfig{
			{NodeID: "ns=2;s=Simulation/Temperature", BrowseName: "Temperature", DisplayName: "Temperature", Description: "过程温度 (℃)", DataType: "Double", Initial: "25.4", Writable: true, Historizing: true, AutoSim: true},
			{NodeID: "ns=2;s=Simulation/Pressure", BrowseName: "Pressure", DisplayName: "Pressure", Description: "管道压力 (kPa)", DataType: "Float", Initial: "101.3", Writable: true, Historizing: true, AutoSim: true},
			{NodeID: "ns=2;s=Simulation/Counter", BrowseName: "Counter", DisplayName: "Counter", Description: "运行计数器", DataType: "Int32", Initial: "0", Writable: true, Historizing: true, AutoSim: true},
			{NodeID: "ns=2;s=Simulation/CycleId", BrowseName: "CycleId", DisplayName: "CycleId", Description: "周期编号", DataType: "UInt32", Initial: "1000", Writable: false, Historizing: false, AutoSim: true},
			{NodeID: "ns=2;s=Simulation/PumpRunning", BrowseName: "PumpRunning", DisplayName: "PumpRunning", Description: "水泵运行状态", DataType: "Boolean", Initial: "true", Writable: true, Historizing: true, AutoSim: false},
			{NodeID: "ns=2;s=Simulation/Setpoint", BrowseName: "Setpoint", DisplayName: "Setpoint", Description: "目标温度设定值", DataType: "Double", Initial: "30.0", Writable: true, Historizing: true, AutoSim: false},
			{NodeID: "ns=2;s=Simulation/DeviceMode", BrowseName: "DeviceMode", DisplayName: "DeviceMode", Description: "设备模式文本", DataType: "String", Initial: "AUTO", Writable: true, Historizing: false, AutoSim: false},
		},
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
	if c.EndpointPath != "" && !strings.HasPrefix(c.EndpointPath, "/") {
		c.EndpointPath = "/" + c.EndpointPath
	}
	if c.ApplicationURI == "" {
		c.ApplicationURI = "urn:protosim:opcua:server"
	}
	if c.ProductURI == "" {
		c.ProductURI = "urn:protosim:opcua"
	}
	if c.ApplicationName == "" {
		c.ApplicationName = "ProtoSim OPC UA Server"
	}
	if !c.AllowNone && !c.AllowBasic256Sha256 {
		c.AllowNone = true
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 32
	}
	if c.SessionTimeoutMs < 5000 {
		c.SessionTimeoutMs = 60000
	}
	if c.MaxSubscriptionsPerSession <= 0 {
		c.MaxSubscriptionsPerSession = 16
	}
	if c.SimIntervalMs < 200 {
		c.SimIntervalMs = 1000
	}
	if c.HistoryMaxPerNode < 10 {
		c.HistoryMaxPerNode = 200
	}
	if c.Users == nil {
		c.Users = []UserAccount{}
	}
	if c.Nodes == nil {
		c.Nodes = []SimNodeConfig{}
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
			Nodes json.RawMessage `json:"nodes"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if len(probe.Server.Users) > 0 && string(probe.Server.Users) == "[]" {
		fc.Server.Users = []UserAccount{}
	}
	if len(probe.Server.Nodes) > 0 && string(probe.Server.Nodes) == "[]" {
		fc.Server.Nodes = []SimNodeConfig{}
	}
	fc.normalize()
	return fc, nil
}
