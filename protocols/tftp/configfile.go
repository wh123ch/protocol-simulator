package tftp

import "protosim/core"

// ServerConfig configures the UDP TFTP server (RFC 1350/2347/2348/2349/7440).
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"` // always "udp"
	RootDir          string                `json:"rootDir"`
	AllowWrite       bool                  `json:"allowWrite"`
	AllowOverwrite   bool                  `json:"allowOverwrite"`
	AllowOptions     bool                  `json:"allowOptions"`   // RFC 2347/2348/2349/7440
	MaxBlkSize       int                   `json:"maxBlkSize"`     // RFC 2348 upper cap (default 65464)
	MaxWindowSize    int                   `json:"maxWindowSize"`  // RFC 7440 upper cap (default 64)
	DefaultTimeoutS  int                   `json:"defaultTimeout"` // default retransmit timeout (s)
	MaxRetries       int                   `json:"maxRetries"`
	MaxFileSizeBytes int64                 `json:"maxFileSize"`
	Governance       core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		Transport:        "udp",
		AllowWrite:       true,
		AllowOverwrite:   true,
		AllowOptions:     true,
		MaxBlkSize:       MaxBlkSize,
		MaxWindowSize:    64,
		DefaultTimeoutS:  2,
		MaxRetries:       5,
		MaxFileSizeBytes: 64 * 1024 * 1024, // 64 MiB safety cap
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.MaxBlkSize < MinBlkSize {
		c.MaxBlkSize = DefaultBlkSize
	} else if c.MaxBlkSize > MaxBlkSize {
		c.MaxBlkSize = MaxBlkSize
	}
	if c.MaxWindowSize < MinWindowSize {
		c.MaxWindowSize = 1
	} else if c.MaxWindowSize > MaxWindowSize {
		c.MaxWindowSize = MaxWindowSize
	}
	if c.DefaultTimeoutS < MinTimeoutSec {
		c.DefaultTimeoutS = 2
	} else if c.DefaultTimeoutS > MaxTimeoutSec {
		c.DefaultTimeoutS = MaxTimeoutSec
	}
	if c.MaxRetries < 1 {
		c.MaxRetries = 5
	} else if c.MaxRetries > 20 {
		c.MaxRetries = 20
	}
	if c.MaxFileSizeBytes <= 0 {
		c.MaxFileSizeBytes = 64 * 1024 * 1024
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the UDP TFTP client.
type ClientConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Transport        string `json:"transport"`  // always "udp"
	Mode             string `json:"mode"`       // "octet" | "netascii"
	UseOptions       bool   `json:"useOptions"` // RFC 2347
	BlkSize          int    `json:"blkSize"`    // RFC 2348 (8..65464)
	TimeoutSec       int    `json:"timeoutSec"` // RFC 2349 (1..255)
	SendTSize        bool   `json:"sendTSize"`  // RFC 2349
	WindowSize       int    `json:"windowSize"` // RFC 7440 (1..65535)
	MaxRetries       int    `json:"maxRetries"`
	FallbackNoOption bool   `json:"fallbackNoOption"` // retry without options if legacy server rejects
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		Port:             DefaultPort,
		Transport:        "udp",
		Mode:             ModeOctet,
		UseOptions:       true,
		BlkSize:          1468, // Ethernet MTU 1500 - 20 IP - 8 UDP - 4 TFTP
		TimeoutSec:       2,
		SendTSize:        true,
		WindowSize:       4,
		MaxRetries:       5,
		FallbackNoOption: true,
	}
}

func (c *ClientConfig) normalize() {
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Mode != ModeNetASCII {
		c.Mode = ModeOctet
	}
	if c.BlkSize < MinBlkSize {
		c.BlkSize = DefaultBlkSize
	} else if c.BlkSize > MaxBlkSize {
		c.BlkSize = MaxBlkSize
	}
	if c.TimeoutSec < MinTimeoutSec {
		c.TimeoutSec = 2
	} else if c.TimeoutSec > MaxTimeoutSec {
		c.TimeoutSec = MaxTimeoutSec
	}
	if c.WindowSize < MinWindowSize {
		c.WindowSize = 1
	} else if c.WindowSize > MaxWindowSize {
		c.WindowSize = MaxWindowSize
	}
	if c.MaxRetries < 1 {
		c.MaxRetries = 5
	} else if c.MaxRetries > 20 {
		c.MaxRetries = 20
	}
}

// FileEntry describes a file stored in protocolSim/tftp-files/.
type FileEntry struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modifiedAt"`
}

// TransferRecord describes an active or recent TFTP transfer session.
type TransferRecord struct {
	ID         string `json:"id"`
	Direction  string `json:"direction"` // "RRQ (下载)" | "WRQ (上传)"
	Peer       string `json:"peer"`
	Filename   string `json:"filename"`
	Mode       string `json:"mode"`
	BlkSize    int    `json:"blkSize"`
	WindowSize int    `json:"windowSize"`
	TimeoutSec int    `json:"timeoutSec"`
	Bytes      int64  `json:"bytes"`
	TotalSize  int64  `json:"totalSize"`
	Status     string `json:"status"` // "进行中" | "完成" | "失败"
	Error      string `json:"error"`
	UpdatedAt  string `json:"updatedAt"`
}
