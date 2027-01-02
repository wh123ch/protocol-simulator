package smb

import (
	"strings"

	"protosim/core"
)

// ShareConfig defines one SMB2 share mapping to a local sandboxed folder.
type ShareConfig struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"readOnly"`
	Comment  string `json:"comment"`
}

// UserConfig defines a local account for NTLMv2 authentication.
type UserConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Domain   string `json:"domain"`
	Enabled  bool   `json:"enabled"`
}

// ServerConfig configures the SMB2/3 server simulator.
type ServerConfig struct {
	Host        string                `json:"host"`
	Port        int                   `json:"port"`
	Transport   string                `json:"transport"` // always "tcp"
	ServerName  string                `json:"serverName"`
	Domain      string                `json:"domain"`
	AllowGuest  bool                  `json:"allowGuest"`
	MaxDialect  string                `json:"maxDialect"` // "2.0.2"|"2.1"|"3.0"|"3.0.2"|"3.1.1"
	MaxReadWrite int                  `json:"maxReadWrite"`
	RootDir     string                `json:"rootDir"` // base dir for default share
	Shares      []ShareConfig         `json:"shares"`
	Users       []UserConfig          `json:"users"`
	Governance  core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:         "0.0.0.0",
		Port:         DefaultPort,
		Transport:    "tcp",
		ServerName:   "PROTOSIM-SMB",
		Domain:       "WORKGROUP",
		AllowGuest:   true,
		MaxDialect:   "3.1.1",
		MaxReadWrite: 65536,
		Shares: []ShareConfig{
			{
				Name:     DefaultShareName,
				Path:     "",
				ReadOnly: false,
				Comment:  "ProtoSim Demo Share",
			},
		},
		Users: []UserConfig{
			{
				Username: "admin",
				Password: "password",
				Domain:   "WORKGROUP",
				Enabled:  true,
			},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.ServerName) == "" {
		c.ServerName = "PROTOSIM-SMB"
	}
	if strings.TrimSpace(c.Domain) == "" {
		c.Domain = "WORKGROUP"
	}
	if ParseDialectString(c.MaxDialect) == 0 {
		c.MaxDialect = "3.1.1"
	}
	if c.MaxReadWrite < 4096 {
		c.MaxReadWrite = 65536
	} else if c.MaxReadWrite > 1048576 {
		c.MaxReadWrite = 1048576
	}
	if len(c.Shares) == 0 {
		c.Shares = []ShareConfig{
			{Name: DefaultShareName, Path: c.RootDir, Comment: "ProtoSim Demo Share"},
		}
	}
	cleanedShares := make([]ShareConfig, 0, len(c.Shares))
	seen := make(map[string]bool)
	for _, s := range c.Shares {
		name := strings.TrimSpace(s.Name)
		if name == "" || strings.EqualFold(name, "IPC$") {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		p := strings.TrimSpace(s.Path)
		if p == "" {
			p = c.RootDir
		}
		cleanedShares = append(cleanedShares, ShareConfig{
			Name:     name,
			Path:     p,
			ReadOnly: s.ReadOnly,
			Comment:  strings.TrimSpace(s.Comment),
		})
	}
	if len(cleanedShares) == 0 {
		cleanedShares = []ShareConfig{{Name: DefaultShareName, Path: c.RootDir, Comment: "ProtoSim Demo Share"}}
	}
	c.Shares = cleanedShares
	if c.Users == nil {
		c.Users = []UserConfig{}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) allowedDialects() []uint16 {
	maxD := ParseDialectString(c.MaxDialect)
	if maxD == 0 {
		maxD = Dialect311
	}
	var out []uint16
	for _, d := range AllDialects {
		if d <= maxD {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return []uint16{Dialect202}
	}
	return out
}

// ClientConfig configures the SMB2/3 client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // always "tcp"
	Dialect             string `json:"dialect"`   // "auto"|"2.0.2"|"2.1"|"3.0"|"3.0.2"|"3.1.1"
	Share               string `json:"share"`
	AuthMode            string `json:"authMode"` // "guest" | "ntlmv2"
	Domain              string `json:"domain"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	Workstation         string `json:"workstation"`
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		Dialect:             "auto",
		Share:               DefaultShareName,
		AuthMode:            "guest",
		Domain:              "WORKGROUP",
		Username:            "admin",
		Password:            "password",
		Workstation:         "PROTOSIM-CLI",
		TimeoutMs:           5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if d := strings.TrimSpace(c.Dialect); d == "" || (d != "auto" && ParseDialectString(d) == 0) {
		c.Dialect = "auto"
	}
	if strings.TrimSpace(c.Share) == "" {
		c.Share = DefaultShareName
	}
	if strings.ToLower(strings.TrimSpace(c.AuthMode)) == "ntlmv2" {
		c.AuthMode = "ntlmv2"
	} else {
		c.AuthMode = "guest"
	}
	if strings.TrimSpace(c.Workstation) == "" {
		c.Workstation = "PROTOSIM-CLI"
	}
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 5000
	} else if c.TimeoutMs > 60000 {
		c.TimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// JSON view structs (zero raw []byte fields).

type FileItem struct {
	Share      string `json:"share"`
	Path       string `json:"path"`
	IsDir      bool   `json:"isDir"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modifiedAt"`
}

type DirEntryItem struct {
	Name       string `json:"name"`
	IsDir      bool   `json:"isDir"`
	Size       uint64 `json:"size"`
	FileID     uint64 `json:"fileId"`
	Attrs      uint32 `json:"attrs"`
	ModifiedAt string `json:"modifiedAt"`
}

type FileInfoView struct {
	Path          string `json:"path"`
	Size          uint64 `json:"size"`
	AllocSize     uint64 `json:"allocSize"`
	Attrs         uint32 `json:"attrs"`
	IsDir         bool   `json:"isDir"`
	DeletePending bool   `json:"deletePending"`
	CreationTime  string `json:"creationTime"`
	LastWriteTime string `json:"lastWriteTime"`
}

type FSInfoView struct {
	VolumeLabel    string `json:"volumeLabel"`
	VolumeSerial   uint32 `json:"volumeSerial"`
	FSName         string `json:"fsName"`
	TotalBytes     uint64 `json:"totalBytes"`
	AvailableBytes uint64 `json:"availableBytes"`
}

type ReadResult struct {
	Path    string `json:"path"`
	Offset  uint64 `json:"offset"`
	Length  int    `json:"length"`
	Text    string `json:"text"`
	DataHex string `json:"dataHex"`
}

type SessionView struct {
	SessionID string `json:"sessionId"`
	Remote    string `json:"remote"`
	User      string `json:"user"`
	Domain    string `json:"domain"`
	AuthType  string `json:"authType"`
	Dialect   string `json:"dialect"`
	Trees     int    `json:"trees"`
	Handles   int    `json:"handles"`
}

type UserView struct {
	Username string `json:"username"`
	Domain   string `json:"domain"`
	Enabled  bool   `json:"enabled"`
	HasPass  bool   `json:"hasPass"`
}
