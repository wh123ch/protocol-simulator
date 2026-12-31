package rtmp

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "rtmp"
	DefaultPort          = 1935
	DefaultTLSPort       = 1936
	ServerConfigFileName = "rtmp-server.json"
	CertsDirName         = "rtmp-certs"

	DupKickOld = "kick_old"
	DupReject  = "reject"

	NoStreamSynth    = "synth"
	NoStreamNotFound = "not_found"
	NoStreamWait     = "wait"

	ModePlay    = "play"
	ModePublish = "publish"
)

// ServerConfig configures the RTMP 1.0 / RTMPS server simulator.
type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // "tcp" | "tls"

	// Optional secondary RTMPS listener when Transport == "tcp".
	TLSEnabled bool   `json:"tlsEnabled"`
	TLSPort    int    `json:"tlsPort"`
	CertFile   string `json:"certFile"`
	KeyFile    string `json:"keyFile"`

	ChunkSize     uint32 `json:"chunkSize"`
	WindowAckSize uint32 `json:"windowAckSize"`
	PeerBandwidth uint32 `json:"peerBandwidth"`

	VerifyHandshakeEcho    bool   `json:"verifyHandshakeEcho"`
	DuplicatePublishPolicy string `json:"duplicatePublishPolicy"` // "kick_old" | "reject"
	NoStreamPolicy         string `json:"noStreamPolicy"`         // "synth" | "not_found" | "wait"
	MaskStreamKey          bool   `json:"maskStreamKey"`
	StreamKeyAllowList     string `json:"streamKeyAllowList"` // newline/comma separated; blank = allow all
	ConnectRejectApps      string `json:"connectRejectApps"`  // newline/comma separated

	MaxStreams              int `json:"maxStreams"`
	MaxSubscribersPerStream int `json:"maxSubscribersPerStream"`
	IdleTimeoutSec          int `json:"idleTimeoutSec"`
	PingIntervalSec         int `json:"pingIntervalSec"`

	SynthWidth     int    `json:"synthWidth"`
	SynthHeight    int    `json:"synthHeight"`
	SynthFPS       int    `json:"synthFps"`
	SynthGOP       int    `json:"synthGop"`
	SynthAudioMode string `json:"synthAudioMode"` // "none" | "aac_silence"

	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults listening on TCP 1935 (optional RTMPS 1936).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                    "0.0.0.0",
		Port:                    DefaultPort,
		Transport:               "tcp",
		TLSEnabled:              false,
		TLSPort:                 DefaultTLSPort,
		ChunkSize:               4096,
		WindowAckSize:           2500000,
		PeerBandwidth:           2500000,
		VerifyHandshakeEcho:     false,
		DuplicatePublishPolicy:  DupKickOld,
		NoStreamPolicy:          NoStreamSynth,
		MaskStreamKey:           true,
		MaxStreams:              16,
		MaxSubscribersPerStream: 32,
		IdleTimeoutSec:          0,
		PingIntervalSec:         0,
		SynthWidth:              160,
		SynthHeight:             128,
		SynthFPS:                10,
		SynthGOP:                10,
		SynthAudioMode:          AudioModeNone,
		Governance:              core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	t := strings.ToLower(strings.TrimSpace(c.Transport))
	if t != "tls" {
		t = "tcp"
	}
	c.Transport = t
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
	if c.ChunkSize < 1 || c.ChunkSize > MaxChunkSize {
		c.ChunkSize = 4096
	}
	if c.WindowAckSize == 0 {
		c.WindowAckSize = 2500000
	}
	if c.PeerBandwidth == 0 {
		c.PeerBandwidth = 2500000
	}
	switch strings.ToLower(strings.TrimSpace(c.DuplicatePublishPolicy)) {
	case DupReject:
		c.DuplicatePublishPolicy = DupReject
	default:
		c.DuplicatePublishPolicy = DupKickOld
	}
	switch strings.ToLower(strings.TrimSpace(c.NoStreamPolicy)) {
	case NoStreamNotFound:
		c.NoStreamPolicy = NoStreamNotFound
	case NoStreamWait:
		c.NoStreamPolicy = NoStreamWait
	default:
		c.NoStreamPolicy = NoStreamSynth
	}
	if c.MaxStreams < 1 || c.MaxStreams > 256 {
		c.MaxStreams = 16
	}
	if c.MaxSubscribersPerStream < 1 || c.MaxSubscribersPerStream > 512 {
		c.MaxSubscribersPerStream = 32
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	} else if c.IdleTimeoutSec > 3600 {
		c.IdleTimeoutSec = 3600
	}
	if c.PingIntervalSec < 0 {
		c.PingIntervalSec = 0
	} else if c.PingIntervalSec > 300 {
		c.PingIntervalSec = 300
	}
	if c.SynthWidth < 64 || c.SynthWidth > 640 {
		c.SynthWidth = 160
	}
	c.SynthWidth = (c.SynthWidth / 16) * 16
	if c.SynthHeight < 64 || c.SynthHeight > 480 {
		c.SynthHeight = 128
	}
	c.SynthHeight = (c.SynthHeight / 16) * 16
	if c.SynthFPS < 1 || c.SynthFPS > 30 {
		c.SynthFPS = 10
	}
	if c.SynthGOP < 1 || c.SynthGOP > 60 {
		c.SynthGOP = 10
	}
	if c.SynthAudioMode != AudioModeAACSilence {
		c.SynthAudioMode = AudioModeNone
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func splitListTokens(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, ",", "\n")
	parts := strings.Split(raw, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ClientConfig configures the RTMP 1.0 / RTMPS client simulator (play or publish).
type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Transport          string `json:"transport"` // "tcp" | "tls"
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`

	Mode           string `json:"mode"` // "play" | "publish"
	App            string `json:"app"`
	StreamKey      string `json:"streamKey"`
	ChunkSize      uint32 `json:"chunkSize"`
	BufferLengthMs uint32 `json:"bufferLengthMs"`
	MaskStreamKey  bool   `json:"maskStreamKey"`

	SynthWidth     int    `json:"synthWidth"`
	SynthHeight    int    `json:"synthHeight"`
	SynthFPS       int    `json:"synthFps"`
	SynthGOP       int    `json:"synthGop"`
	SynthAudioMode string `json:"synthAudioMode"` // "none" | "aac_silence"

	ConnectTimeoutMs    int  `json:"connectTimeoutMs"`
	AutoReconnect       bool `json:"autoReconnect"`
	ReconnectIntervalMs int  `json:"reconnectIntervalMs"`
}

// DefaultClientConfig returns defaults for connecting to local RTMP 1935 and playing live/test.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		InsecureSkipVerify:  true,
		Mode:                ModePlay,
		App:                 "live",
		StreamKey:           "test",
		ChunkSize:           4096,
		BufferLengthMs:      1000,
		MaskStreamKey:       true,
		SynthWidth:          160,
		SynthHeight:         128,
		SynthFPS:            10,
		SynthGOP:            10,
		SynthAudioMode:      AudioModeNone,
		ConnectTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	t := strings.ToLower(strings.TrimSpace(c.Transport))
	if t != "tls" {
		t = "tcp"
	}
	c.Transport = t
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == "tls" {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	if strings.ToLower(strings.TrimSpace(c.Mode)) == ModePublish {
		c.Mode = ModePublish
	} else {
		c.Mode = ModePlay
	}
	c.App = strings.Trim(strings.TrimSpace(c.App), "/")
	if c.App == "" {
		c.App = "live"
	}
	c.StreamKey = strings.TrimSpace(c.StreamKey)
	if c.StreamKey == "" {
		c.StreamKey = "test"
	}
	if c.ChunkSize < 1 || c.ChunkSize > MaxChunkSize {
		c.ChunkSize = 4096
	}
	if c.BufferLengthMs == 0 {
		c.BufferLengthMs = 1000
	}
	if c.SynthWidth < 64 || c.SynthWidth > 640 {
		c.SynthWidth = 160
	}
	c.SynthWidth = (c.SynthWidth / 16) * 16
	if c.SynthHeight < 64 || c.SynthHeight > 480 {
		c.SynthHeight = 128
	}
	c.SynthHeight = (c.SynthHeight / 16) * 16
	if c.SynthFPS < 1 || c.SynthFPS > 30 {
		c.SynthFPS = 10
	}
	if c.SynthGOP < 1 || c.SynthGOP > 60 {
		c.SynthGOP = 10
	}
	if c.SynthAudioMode != AudioModeAACSilence {
		c.SynthAudioMode = AudioModeNone
	}
	if c.ConnectTimeoutMs < 200 || c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 5000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// StreamView exposes an active stream entry in server snapshots.
type StreamView struct {
	ID             string `json:"id"`
	Key            string `json:"key"`
	App            string `json:"app"`
	StreamName     string `json:"streamName"`
	Source         string `json:"source"` // "publisher" | "synth" | "waiting"
	PublisherAddr  string `json:"publisherAddr"`
	Subscribers    int    `json:"subscribers"`
	HasAVCSeq      bool   `json:"hasAvcSeq"`
	HasAACSeq      bool   `json:"hasAacSeq"`
	HasMeta        bool   `json:"hasMeta"`
	GOPFrames      int    `json:"gopFrames"`
	VideoPackets   uint64 `json:"videoPackets"`
	AudioPackets   uint64 `json:"audioPackets"`
	Keyframes      uint64 `json:"keyframes"`
	BytesIn        uint64 `json:"bytesIn"`
	Resolution     string `json:"resolution"`
	UptimeSec      int64  `json:"uptimeSec"`
}

// SessionView exposes an active RTMP session in server snapshots.
type SessionView struct {
	ID          string `json:"id"`
	RemoteAddr  string `json:"remoteAddr"`
	TLS         bool   `json:"tls"`
	Role        string `json:"role"` // "handshake" | "idle" | "publisher" | "subscriber"
	StreamKey   string `json:"streamKey"`
	ChunkIn     uint32 `json:"chunkIn"`
	ChunkOut    uint32 `json:"chunkOut"`
	RxFrames    uint64 `json:"rxFrames"`
	TxFrames    uint64 `json:"txFrames"`
	DroppedVid  uint64 `json:"droppedVid"`
	RTTMs       int64  `json:"rttMs"`
	ConnectedAt string `json:"connectedAt"`
}

// ActionRecord records notable client lifecycle and onStatus events.
type ActionRecord struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Event   string `json:"event"`
	Detail  string `json:"detail"`
	IsError bool   `json:"isError,omitempty"`
}
