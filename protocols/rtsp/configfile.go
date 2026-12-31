package rtsp

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "rtsp"
	DefaultPort          = 8554
	DefaultTLSPort       = 8322
	ServerConfigFileName = "rtsp-server.json"
	CertsDirName         = "rtsp-certs"

	ModePlay    = "play"
	ModePublish = "publish"

	AuthNone   = "none"
	AuthBasic  = "basic"
	AuthDigest = "digest"

	AudioCodecPCMU = "PCMU"
	AudioCodecPCMA = "PCMA"
	AudioCodecNone = "none"
)

// AuthUser defines one RTSP Basic/Digest credential pair.
type AuthUser struct {
	UserName string `json:"userName"`
	Password string `json:"password"`
}

// RTPFaultConfig configures RTP/RTCP media impairment simulation on the server.
type RTPFaultConfig struct {
	DropPct     int  `json:"dropPct"`     // 0..100 random RTP drop percentage
	ReorderPct  int  `json:"reorderPct"`  // 0..100 swap adjacent RTP packets
	JitterMs    int  `json:"jitterMs"`    // 0..500 extra random send jitter
	DupPct      int  `json:"dupPct"`      // 0..100 duplicate RTP packet percentage
	DropFUAMid  bool `json:"dropFuaMid"`  // drop a middle FU-A fragment to test depacketizer discard
	CorruptSSRC bool `json:"corruptSsrc"` // randomize SSRC on a packet
	CorruptPT   bool `json:"corruptPt"`   // emit reserved/wrong PT
	DisableRTCP bool `json:"disableRtcp"` // suppress periodic SR/SDES
}

func (f *RTPFaultConfig) normalize() {
	if f.DropPct < 0 {
		f.DropPct = 0
	} else if f.DropPct > 100 {
		f.DropPct = 100
	}
	if f.ReorderPct < 0 {
		f.ReorderPct = 0
	} else if f.ReorderPct > 100 {
		f.ReorderPct = 100
	}
	if f.JitterMs < 0 {
		f.JitterMs = 0
	} else if f.JitterMs > 500 {
		f.JitterMs = 500
	}
	if f.DupPct < 0 {
		f.DupPct = 0
	} else if f.DupPct > 100 {
		f.DupPct = 100
	}
}

// ServerConfig configures the RTSP 1.0 / RTSPS server simulator.
type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // "tcp" | "tls"

	// Optional secondary RTSPS listener when Transport == "tcp".
	TLSEnabled bool   `json:"tlsEnabled"`
	TLSPort    int    `json:"tlsPort"`
	CertFile   string `json:"certFile"`
	KeyFile    string `json:"keyFile"`

	AuthMode    string     `json:"authMode"` // "none" | "basic" | "digest"
	Realm       string     `json:"realm"`
	NonceTTLSec int        `json:"nonceTtlSec"`
	Users       []AuthUser `json:"users"`

	AllowTCPInterleaved bool `json:"allowTcpInterleaved"`
	AllowUDP            bool `json:"allowUdp"`
	AllowRecord         bool `json:"allowRecord"`
	UDPPortStart        int  `json:"udpPortStart"`
	UDPPortEnd          int  `json:"udpPortEnd"`

	SessionTimeoutSec int `json:"sessionTimeoutSec"`
	RTCPIntervalMs    int `json:"rtcpIntervalMs"`

	SynthWidth        int    `json:"synthWidth"`
	SynthHeight       int    `json:"synthHeight"`
	SynthFPS          int    `json:"synthFps"`
	SynthGOP          int    `json:"synthGop"`
	MTU               int    `json:"mtu"`               // 1200..1400
	PacketizationMode int    `json:"packetizationMode"` // 0 or 1
	AudioCodec        string `json:"audioCodec"`        // "PCMU" | "PCMA" | "none"
	AudioToneHz       int    `json:"audioToneHz"`

	MediaFault RTPFaultConfig        `json:"mediaFault"`
	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns non-privileged defaults (TCP 8554, optional RTSPS 8322).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		Transport:           "tcp",
		TLSEnabled:          false,
		TLSPort:             DefaultTLSPort,
		AuthMode:            AuthNone,
		Realm:               "ProtoSim-RTSP",
		NonceTTLSec:         120,
		Users:               []AuthUser{{UserName: "admin", Password: "rtsp123"}},
		AllowTCPInterleaved: true,
		AllowUDP:            true,
		AllowRecord:         true,
		UDPPortStart:        5004,
		UDPPortEnd:          5099,
		SessionTimeoutSec:   60,
		RTCPIntervalMs:      2000,
		SynthWidth:          128,
		SynthHeight:         96,
		SynthFPS:            15,
		SynthGOP:            15,
		MTU:                 1200,
		PacketizationMode:   1,
		AudioCodec:          AudioCodecPCMU,
		AudioToneHz:         440,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if strings.EqualFold(strings.TrimSpace(c.Transport), "tls") {
		c.Transport = "tls"
	} else {
		c.Transport = "tcp"
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == "tls" {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	if c.TLSPort <= 0 || c.TLSPort > 65535 {
		c.TLSPort = DefaultTLSPort
	}
	switch strings.ToLower(strings.TrimSpace(c.AuthMode)) {
	case AuthBasic:
		c.AuthMode = AuthBasic
	case AuthDigest:
		c.AuthMode = AuthDigest
	default:
		c.AuthMode = AuthNone
	}
	if strings.TrimSpace(c.Realm) == "" {
		c.Realm = "ProtoSim-RTSP"
	}
	if c.NonceTTLSec < 10 || c.NonceTTLSec > 3600 {
		c.NonceTTLSec = 120
	}
	if c.Users == nil {
		c.Users = []AuthUser{}
	}
	if !c.AllowTCPInterleaved && !c.AllowUDP {
		c.AllowTCPInterleaved = true
		c.AllowUDP = true
	}
	if c.UDPPortStart < 1024 || c.UDPPortStart > 65000 {
		c.UDPPortStart = 5004
	}
	// RFC 3550 §11: RTP port must be even, RTCP port = RTP + 1 (odd).
	if c.UDPPortStart%2 != 0 {
		c.UDPPortStart++
	}
	if c.UDPPortEnd <= c.UDPPortStart || c.UDPPortEnd > 65535 {
		c.UDPPortEnd = c.UDPPortStart + 95
	}
	if c.SessionTimeoutSec < 5 || c.SessionTimeoutSec > 3600 {
		c.SessionTimeoutSec = 60
	}
	if c.RTCPIntervalMs < 200 || c.RTCPIntervalMs > 30000 {
		c.RTCPIntervalMs = 2000
	}
	if c.SynthWidth < 64 || c.SynthWidth > 640 {
		c.SynthWidth = 128
	}
	c.SynthWidth = (c.SynthWidth / 16) * 16
	if c.SynthHeight < 64 || c.SynthHeight > 480 {
		c.SynthHeight = 96
	}
	c.SynthHeight = (c.SynthHeight / 16) * 16
	if c.SynthFPS < 1 || c.SynthFPS > 30 {
		c.SynthFPS = 15
	}
	if c.SynthGOP < 1 || c.SynthGOP > 60 {
		c.SynthGOP = 15
	}
	if c.MTU < 1200 {
		c.MTU = 1200
	} else if c.MTU > 1400 {
		c.MTU = 1400
	}
	if c.PacketizationMode != 0 {
		c.PacketizationMode = 1
	}
	switch strings.ToUpper(strings.TrimSpace(c.AudioCodec)) {
	case AudioCodecPCMA:
		c.AudioCodec = AudioCodecPCMA
	case "NONE":
		c.AudioCodec = AudioCodecNone
	default:
		c.AudioCodec = AudioCodecPCMU
	}
	if c.AudioToneHz < 100 || c.AudioToneHz > 4000 {
		c.AudioToneHz = 440
	}
	c.MediaFault.normalize()
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the RTSP 1.0 / RTSPS client simulator (play or publish).
type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Transport          string `json:"transport"` // "tcp" | "tls"
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`
	Path               string `json:"path"`

	Mode           string `json:"mode"`           // "play" | "publish"
	MediaTransport string `json:"mediaTransport"` // "tcp" | "udp"
	UserName       string `json:"userName"`
	Password       string `json:"password"`
	RangeStart     string `json:"rangeStart"`
	KeepaliveSec   int    `json:"keepaliveSec"`
	RTCPIntervalMs int    `json:"rtcpIntervalMs"`

	SynthWidth        int    `json:"synthWidth"`
	SynthHeight       int    `json:"synthHeight"`
	SynthFPS          int    `json:"synthFps"`
	SynthGOP          int    `json:"synthGop"`
	MTU               int    `json:"mtu"`
	PacketizationMode int    `json:"packetizationMode"`
	AudioCodec        string `json:"audioCodec"`
	AudioToneHz       int    `json:"audioToneHz"`

	RequestTimeoutMs    int  `json:"requestTimeoutMs"`
	AutoReconnect       bool `json:"autoReconnect"`
	ReconnectIntervalMs int  `json:"reconnectIntervalMs"`
}

// DefaultClientConfig returns safe defaults targeting 127.0.0.1:8554/live.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		InsecureSkipVerify:  true,
		Path:                "/live",
		Mode:                ModePlay,
		MediaTransport:      "tcp",
		RangeStart:          "npt=0-",
		KeepaliveSec:        20,
		RTCPIntervalMs:      2000,
		SynthWidth:          128,
		SynthHeight:         96,
		SynthFPS:            15,
		SynthGOP:            15,
		MTU:                 1200,
		PacketizationMode:   1,
		AudioCodec:          AudioCodecPCMU,
		AudioToneHz:         440,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if strings.EqualFold(strings.TrimSpace(c.Transport), "tls") {
		c.Transport = "tls"
	} else {
		c.Transport = "tcp"
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == "tls" {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	c.Path = strings.TrimSpace(c.Path)
	if c.Path == "" {
		c.Path = "/live"
	}
	if !strings.HasPrefix(c.Path, "/") {
		c.Path = "/" + c.Path
	}
	if strings.EqualFold(strings.TrimSpace(c.Mode), ModePublish) {
		c.Mode = ModePublish
	} else {
		c.Mode = ModePlay
	}
	if strings.EqualFold(strings.TrimSpace(c.MediaTransport), "udp") {
		c.MediaTransport = "udp"
	} else {
		c.MediaTransport = "tcp"
	}
	if strings.TrimSpace(c.RangeStart) == "" {
		c.RangeStart = "npt=0-"
	}
	if c.KeepaliveSec < 0 || c.KeepaliveSec > 300 {
		c.KeepaliveSec = 20
	}
	if c.RTCPIntervalMs < 200 || c.RTCPIntervalMs > 30000 {
		c.RTCPIntervalMs = 2000
	}
	if c.SynthWidth < 64 || c.SynthWidth > 640 {
		c.SynthWidth = 128
	}
	c.SynthWidth = (c.SynthWidth / 16) * 16
	if c.SynthHeight < 64 || c.SynthHeight > 480 {
		c.SynthHeight = 96
	}
	c.SynthHeight = (c.SynthHeight / 16) * 16
	if c.SynthFPS < 1 || c.SynthFPS > 30 {
		c.SynthFPS = 15
	}
	if c.SynthGOP < 1 || c.SynthGOP > 60 {
		c.SynthGOP = 15
	}
	if c.MTU < 1200 {
		c.MTU = 1200
	} else if c.MTU > 1400 {
		c.MTU = 1400
	}
	if c.PacketizationMode != 0 {
		c.PacketizationMode = 1
	}
	switch strings.ToUpper(strings.TrimSpace(c.AudioCodec)) {
	case AudioCodecPCMA:
		c.AudioCodec = AudioCodecPCMA
	case "NONE":
		c.AudioCodec = AudioCodecNone
	default:
		c.AudioCodec = AudioCodecPCMU
	}
	if c.AudioToneHz < 100 || c.AudioToneHz > 4000 {
		c.AudioToneHz = 440
	}
	if c.RequestTimeoutMs < 200 || c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 5000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// SessionView exposes one RTSP session in server snapshots.
type SessionView struct {
	ID            string  `json:"id"`
	RemoteAddr    string  `json:"remoteAddr"`
	State         string  `json:"state"`
	Mode          string  `json:"mode"`
	Transport     string  `json:"transport"`
	Path          string  `json:"path"`
	Tracks        string  `json:"tracks"`
	TLS           bool    `json:"tls"`
	TimeoutSec    int     `json:"timeoutSec"`
	RemainingSec  int     `json:"remainingSec"`
	LastActivity  string  `json:"lastActivity"`
	TxPackets     uint64  `json:"txPackets"`
	RxPackets     uint64  `json:"rxPackets"`
	TxBytes       uint64  `json:"txBytes"`
	RxBytes       uint64  `json:"rxBytes"`
	BitrateKbps   float64 `json:"bitrateKbps"`
	FPS           float64 `json:"fps"`
	LossPct       float64 `json:"lossPct"`
	CumLost       int32   `json:"cumLost"`
	JitterMs      float64 `json:"jitterMs"`
	RTTMs         float64 `json:"rttMs"`
	LastCName     string  `json:"lastCName"`
	LastRTCPSumm  string  `json:"lastRtcpSummary"`
}

// StreamView exposes an active stream path in server snapshots.
type StreamView struct {
	Path        string `json:"path"`
	Source      string `json:"source"` // "publisher" | "synth"
	Publisher   string `json:"publisher"`
	Subscribers int    `json:"subscribers"`
	Tracks      string `json:"tracks"`
	UpdatedAt   string `json:"updatedAt"`
}

// ActionRecord records notable client lifecycle and RTSP events.
type ActionRecord struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Event   string `json:"event"`
	Detail  string `json:"detail"`
	IsError bool   `json:"isError,omitempty"`
}
