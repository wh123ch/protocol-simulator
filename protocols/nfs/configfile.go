package nfs

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the NFSv3 + Mount v3 + Portmap v2 server.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"`   // "tcp" | "udp" | "both"
	PortmapPort      int                   `json:"portmapPort"` // 0 = disabled (Portmap v2 still served on Port); e.g. 111 for OS clients
	RootDir          string                `json:"rootDir"`
	ExportPath       string                `json:"exportPath"`
	ReadOnly         bool                  `json:"readOnly"`
	AllowAuthNone    bool                  `json:"allowAuthNone"`
	AllowAuthSys     bool                  `json:"allowAuthSys"`
	MaxReadWriteSize int                   `json:"maxReadWriteSize"`
	Governance       core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		Transport:        "tcp",
		PortmapPort:      0,
		ExportPath:       DefaultExportPath,
		ReadOnly:         false,
		AllowAuthNone:    true,
		AllowAuthSys:     true,
		MaxReadWriteSize: 65536,
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "udp":
		c.Transport = "udp"
	case "both":
		c.Transport = "both"
	default:
		c.Transport = "tcp"
	}
	if c.PortmapPort < 0 || c.PortmapPort > 65535 {
		c.PortmapPort = 0
	}
	ep := strings.TrimSpace(c.ExportPath)
	if ep == "" {
		ep = DefaultExportPath
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}
	if len(ep) > 1 {
		ep = strings.TrimRight(ep, "/")
	}
	c.ExportPath = ep
	if !c.AllowAuthNone && !c.AllowAuthSys {
		c.AllowAuthNone = true
		c.AllowAuthSys = true
	}
	if c.MaxReadWriteSize < 1024 {
		c.MaxReadWriteSize = 65536
	} else if c.MaxReadWriteSize > 1024*1024 {
		c.MaxReadWriteSize = 1024 * 1024
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) usesTCP() bool { return c.Transport == "tcp" || c.Transport == "both" }
func (c ServerConfig) usesUDP() bool { return c.Transport == "udp" || c.Transport == "both" }

// ClientConfig configures the NFSv3 + Mount v3 + Portmap v2 client.
type ClientConfig struct {
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Transport           string   `json:"transport"` // "tcp" | "udp"
	ExportPath          string   `json:"exportPath"`
	AuthFlavor          string   `json:"authFlavor"` // "sys" | "none"
	UID                 uint32   `json:"uid"`
	GID                 uint32   `json:"gid"`
	GIDs                []uint32 `json:"gids"`
	MachineName         string   `json:"machineName"`
	TimeoutMs           int      `json:"timeoutMs"`
	AutoReconnect       bool     `json:"autoReconnect"`
	ReconnectIntervalMs int      `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		ExportPath:          DefaultExportPath,
		AuthFlavor:          "sys",
		UID:                 1000,
		GID:                 1000,
		GIDs:                []uint32{1000},
		MachineName:         "protosim-client",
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
	if strings.ToLower(strings.TrimSpace(c.Transport)) == "udp" {
		c.Transport = "udp"
	} else {
		c.Transport = "tcp"
	}
	ep := strings.TrimSpace(c.ExportPath)
	if ep == "" {
		ep = DefaultExportPath
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}
	if len(ep) > 1 {
		ep = strings.TrimRight(ep, "/")
	}
	c.ExportPath = ep
	if strings.ToLower(strings.TrimSpace(c.AuthFlavor)) == "none" {
		c.AuthFlavor = "none"
	} else {
		c.AuthFlavor = "sys"
	}
	if strings.TrimSpace(c.MachineName) == "" {
		c.MachineName = "protosim-client"
	}
	if c.GIDs == nil {
		c.GIDs = []uint32{c.GID}
	} else if len(c.GIDs) > 16 {
		c.GIDs = c.GIDs[:16]
	}
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 5000
	} else if c.TimeoutMs > 60000 {
		c.TimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// FileItem describes an exported file/directory for server snapshot display.
type FileItem struct {
	Path       string `json:"path"`
	IsDir      bool   `json:"isDir"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modifiedAt"`
	FHandleHex string `json:"fhandleHex"`
}

// MountRecord describes an active Mount v3 client entry on the server.
type MountRecord struct {
	Hostname  string `json:"hostname"`
	DirPath   string `json:"dirPath"`
	Peer      string `json:"peer"`
	MountedAt string `json:"mountedAt"`
}

// FAttrInfo is a JSON-friendly representation of NFSv3 fattr3.
type FAttrInfo struct {
	Type     uint32 `json:"type"`
	TypeName string `json:"typeName"`
	Mode     uint32 `json:"mode"`
	ModeOct  string `json:"modeOct"`
	NLink    uint32 `json:"nlink"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	Size     uint64 `json:"size"`
	Used     uint64 `json:"used"`
	FSID     uint64 `json:"fsid"`
	FileID   uint64 `json:"fileId"`
	MTimeSec uint32 `json:"mtimeSec"`
	MTime    string `json:"mtime"`
}

// DirEntryItem describes a directory entry returned by READDIR / READDIRPLUS.
type DirEntryItem struct {
	FileID     uint64     `json:"fileId"`
	Name       string     `json:"name"`
	Cookie     uint64     `json:"cookie"`
	FHandleHex string     `json:"fhandleHex"`
	HasAttr    bool       `json:"hasAttr"`
	Attr       *FAttrInfo `json:"attr,omitempty"`
}

// FSStatInfo is a JSON-friendly representation of NFSv3 FSSTAT3resok.
type FSStatInfo struct {
	TBytes   uint64 `json:"tbytes"`
	FBytes   uint64 `json:"fbytes"`
	ABytes   uint64 `json:"abytes"`
	TFiles   uint64 `json:"tfiles"`
	FFiles   uint64 `json:"ffiles"`
	AFiles   uint64 `json:"afiles"`
	InvarSec uint32 `json:"invarsec"`
}

// FSInfoData is a JSON-friendly representation of NFSv3 FSINFO3resok.
type FSInfoData struct {
	RTMax       uint32 `json:"rtmax"`
	RTPref      uint32 `json:"rtpref"`
	RTMult      uint32 `json:"rtmult"`
	WTMax       uint32 `json:"wtmax"`
	WTPred      uint32 `json:"wtpref"`
	WTMult      uint32 `json:"wtmult"`
	DTPref      uint32 `json:"dtpref"`
	MaxFileSize uint64 `json:"maxFileSize"`
	Properties  uint32 `json:"properties"`
}

// PathConfData is a JSON-friendly representation of NFSv3 PATHCONF3resok.
type PathConfData struct {
	LinkMax         uint32 `json:"linkMax"`
	NameMax         uint32 `json:"nameMax"`
	NoTrunc         bool   `json:"noTrunc"`
	ChownRestricted bool   `json:"chownRestricted"`
	CaseInsensitive bool   `json:"caseInsensitive"`
	CasePreserving  bool   `json:"casePreserving"`
}

// PortmapEntry describes one Portmap v2 DUMP mapping.
type PortmapEntry struct {
	Prog     uint32 `json:"prog"`
	ProgName string `json:"progName"`
	Vers     uint32 `json:"vers"`
	Prot     uint32 `json:"prot"`
	ProtName string `json:"protName"`
	Port     uint32 `json:"port"`
}

// ReadResult holds the client-visible output of a READ call.
type ReadResult struct {
	Path    string `json:"path"`
	FHHex   string `json:"fhHex"`
	Offset  uint64 `json:"offset"`
	Count   uint32 `json:"count"`
	EOF     bool   `json:"eof"`
	Text    string `json:"text"`
	DataHex string `json:"dataHex"`
}
