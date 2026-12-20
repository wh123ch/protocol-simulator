package http

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 80
	ServerConfigFileName = "http-server.json"
)

type HeaderKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type MockRoute struct {
	ID          string     `json:"id"`
	Enabled     bool       `json:"enabled"`
	Method      string     `json:"method"` // "*", "GET", "POST", ...
	Path        string     `json:"path"`   // exact or trailing "*" prefix
	StatusCode  int        `json:"statusCode"`
	ContentType string     `json:"contentType"`
	Body        string     `json:"body"`
	Headers     []HeaderKV `json:"headers,omitempty"`
	DelayMs     int        `json:"delayMs,omitempty"`
	UseChunked  bool       `json:"useChunked,omitempty"`
	RedirectTo  string     `json:"redirectTo,omitempty"`
}

type ServerConfig struct {
	Host             string      `json:"host"`
	Port             int         `json:"port"`
	ServerName       string      `json:"serverName"`
	MaxConnections   int         `json:"maxConnections"`
	IdleTimeoutSec   int         `json:"idleTimeoutSec"`
	MaxBodyBytes     int         `json:"maxBodyBytes"`
	FileStoreDir     string      `json:"fileStoreDir"`
	AllowFileUpload  bool        `json:"allowFileUpload"`
	AllowFileDelete  bool        `json:"allowFileDelete"`
	KeepAliveEnabled bool        `json:"keepAliveEnabled"`
	StrictHostHeader bool        `json:"strictHostHeader"`
	EnableCORS       bool        `json:"enableCors"`
	EnableTrace      bool        `json:"enableTrace"`
	Routes           []MockRoute `json:"routes"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		ServerName:       "ProtoSim-HTTP/1.1",
		MaxConnections:   64,
		IdleTimeoutSec:   60,
		MaxBodyBytes:     16777216,
		FileStoreDir:     "http-files",
		AllowFileUpload:  true,
		AllowFileDelete:  true,
		KeepAliveEnabled: true,
		StrictHostHeader: true,
		EnableCORS:       true,
		EnableTrace:      true,
		Routes: []MockRoute{
			{
				ID:          "route-hello",
				Enabled:     true,
				Method:      "GET",
				Path:        "/custom/hello",
				StatusCode:  200,
				ContentType: "application/json; charset=utf-8",
				Body:        `{"message":"Hello from ProtoSim HTTP/1.1","rfc":"9110/9112"}`,
				Headers:     []HeaderKV{{Key: "X-ProtoSim", Value: "custom-route"}},
			},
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
	if c.ServerName == "" {
		c.ServerName = "ProtoSim-HTTP/1.1"
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 64
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 60
	}
	if c.MaxBodyBytes < 64 {
		c.MaxBodyBytes = 16777216
	}
	if strings.TrimSpace(c.FileStoreDir) == "" {
		c.FileStoreDir = "http-files"
	}
	if c.Routes == nil {
		c.Routes = []MockRoute{}
	}
	for i := range c.Routes {
		if c.Routes[i].Method == "" {
			c.Routes[i].Method = "GET"
		}
		c.Routes[i].Method = strings.ToUpper(strings.TrimSpace(c.Routes[i].Method))
		if c.Routes[i].StatusCode < 100 || c.Routes[i].StatusCode > 599 {
			c.Routes[i].StatusCode = 200
		}
		if c.Routes[i].Path == "" {
			c.Routes[i].Path = "/"
		}
		if c.Routes[i].Headers == nil {
			c.Routes[i].Headers = []HeaderKV{}
		}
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
			Routes json.RawMessage `json:"routes"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if len(probe.Server.Routes) > 0 && string(probe.Server.Routes) == "[]" {
		fc.Server.Routes = []MockRoute{}
	}
	fc.normalize()
	return fc, nil
}
