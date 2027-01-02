package zeromq

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename for ZeroMQ server settings.
const ServerConfigFileName = "zeromq-server.json"

// ServerConfig configures the ZeroMQ (ZMTP 3.0) server simulator.
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`
	Transport          string                `json:"transport"`
	SocketType         string                `json:"socketType"` // REP | PUB | PULL | PAIR
	Identity           string                `json:"identity"`
	ReplyMode          string                `json:"replyMode"` // echo | template | json
	ReplyTemplate      string                `json:"replyTemplate"`
	PairAutoEcho       bool                  `json:"pairAutoEcho"`
	EnablePingReply    bool                  `json:"enablePingReply"`
	MaxFrameBytes      int                   `json:"maxFrameBytes"`
	MaxMultipartFrames int                   `json:"maxMultipartFrames"`
	IdleTimeoutSec     int                   `json:"idleTimeoutSec"`
	Governance         core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the ZeroMQ (ZMTP 3.0) client simulator.
type ClientConfig struct {
	Host                   string   `json:"host"`
	Port                   int      `json:"port"`
	Transport              string   `json:"transport"`
	SocketType             string   `json:"socketType"` // REQ | SUB | PUSH | PAIR
	Identity               string   `json:"identity"`
	AutoReconnect          bool     `json:"autoReconnect"`
	ReconnectIntervalMs    int      `json:"reconnectIntervalMs"`
	ConnectTimeoutMs       int      `json:"connectTimeoutMs"`
	RequestTimeoutMs       int      `json:"requestTimeoutMs"`
	MaxFrameBytes          int      `json:"maxFrameBytes"`
	MaxMultipartFrames     int      `json:"maxMultipartFrames"`
	ResubscribeOnReconnect bool     `json:"resubscribeOnReconnect"`
	InitialSubscriptions   []string `json:"initialSubscriptions"`
}

// DefaultServerConfig returns recommended defaults for the ZeroMQ server simulator.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Transport:          "tcp",
		SocketType:         SockREP,
		Identity:           "protosim-zmq-srv",
		ReplyMode:          "echo",
		ReplyTemplate:      "OK: {{payload}}",
		PairAutoEcho:       false,
		EnablePingReply:    true,
		MaxFrameBytes:      DefaultMaxFrameBytes,
		MaxMultipartFrames: DefaultMaxMultipartFrames,
		IdleTimeoutSec:     300,
		Governance:         core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for the ZeroMQ client simulator.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                   "127.0.0.1",
		Port:                   DefaultPort,
		Transport:              "tcp",
		SocketType:             SockREQ,
		Identity:               "protosim-zmq-cli",
		AutoReconnect:          true,
		ReconnectIntervalMs:    core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:       5000,
		RequestTimeoutMs:       5000,
		MaxFrameBytes:          DefaultMaxFrameBytes,
		MaxMultipartFrames:     DefaultMaxMultipartFrames,
		ResubscribeOnReconnect: true,
		InitialSubscriptions:   []string{},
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
	c.Transport = "tcp"
	st := strings.ToUpper(strings.TrimSpace(c.SocketType))
	switch st {
	case SockREP, SockPUB, SockPULL, SockPAIR:
		c.SocketType = st
	default:
		c.SocketType = SockREP
	}
	c.Identity = strings.TrimSpace(c.Identity)
	if len(c.Identity) > 255 {
		c.Identity = c.Identity[:255]
	}
	rm := strings.ToLower(strings.TrimSpace(c.ReplyMode))
	switch rm {
	case "echo", "template", "json":
		c.ReplyMode = rm
	default:
		c.ReplyMode = "echo"
	}
	if c.ReplyTemplate == "" {
		c.ReplyTemplate = "OK: {{payload}}"
	}
	if c.MaxFrameBytes < 256 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if c.MaxMultipartFrames < 1 {
		c.MaxMultipartFrames = DefaultMaxMultipartFrames
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	st := strings.ToUpper(strings.TrimSpace(c.SocketType))
	switch st {
	case SockREQ, SockSUB, SockPUSH, SockPAIR:
		c.SocketType = st
	default:
		c.SocketType = SockREQ
	}
	c.Identity = strings.TrimSpace(c.Identity)
	if len(c.Identity) > 255 {
		c.Identity = c.Identity[:255]
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
	if c.MaxFrameBytes < 256 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if c.MaxMultipartFrames < 1 {
		c.MaxMultipartFrames = DefaultMaxMultipartFrames
	}
	if c.InitialSubscriptions == nil {
		c.InitialSubscriptions = []string{}
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for zeromq-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func defaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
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
	fc := defaultServerFileConfig()
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 ZeroMQ 配置文件失败: %w", "Failed to parse ZeroMQ config file: %w"), err)
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if strings.TrimSpace(path) == "" {
		return errors.New(core.Tr("配置文件路径不能为空", "Config file path cannot be empty"))
	}
	fc.normalize()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf(core.Tr("创建配置目录失败: %w", "Failed to create config directory: %w"), err)
	}
	return core.WriteJSONFileAtomic(path, fc)
}
