package gbt28181

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "gbt28181"
	DefaultPort          = 5060
	DefaultRealm         = "3402000000"
	DefaultServerID      = "34020000002000000001"
	DefaultDeviceID      = "34020000001320000001"
	DefaultChannel1ID    = "34020000001310000001"
	DefaultChannel2ID    = "34020000001310000002"
	DefaultPassword      = "12345678"
	ServerConfigFileName = "gbt28181-server.json"
	MaxRecordBytes       = 8 * 1024 * 1024
	MaxAlarms            = 200
)

// ChannelInfo describes a GB/T 28181 Catalog channel item.
type ChannelInfo struct {
	DeviceID     string `json:"deviceId" xml:"DeviceID"`
	ParentID     string `json:"parentId,omitempty" xml:"ParentID,omitempty"`
	Name         string `json:"name" xml:"Name"`
	Manufacturer string `json:"manufacturer" xml:"Manufacturer"`
	Model        string `json:"model" xml:"Model"`
	Owner        string `json:"owner" xml:"Owner"`
	CivilCode    string `json:"civilCode" xml:"CivilCode"`
	Address      string `json:"address" xml:"Address"`
	Parental     int    `json:"parental" xml:"Parental"`
	SafetyWay    int    `json:"safetyWay" xml:"SafetyWay"`
	RegisterWay  int    `json:"registerWay" xml:"RegisterWay"`
	Secrecy      int    `json:"secrecy" xml:"Secrecy"`
	Status       string `json:"status" xml:"Status"`
	Longitude    string `json:"longitude,omitempty" xml:"Longitude,omitempty"`
	Latitude     string `json:"latitude,omitempty" xml:"Latitude,omitempty"`
	UpdatedAt    string `json:"updatedAt,omitempty" xml:"-"`
}

// DefaultChannels returns two default IPC camera channels.
func DefaultChannels(realm string) []ChannelInfo {
	if realm == "" {
		realm = DefaultRealm
	}
	return []ChannelInfo{
		{
			DeviceID:     DefaultChannel1ID,
			ParentID:     DefaultDeviceID,
			Name:         "Camera 1",
			Manufacturer: "ProtoSim",
			Model:        "PS-IPC-28181",
			Owner:        "ProtoSim",
			CivilCode:    realm,
			Address:      "Gate-01",
			Parental:     0,
			SafetyWay:    0,
			RegisterWay:  1,
			Secrecy:      0,
			Status:       "ON",
		},
		{
			DeviceID:     DefaultChannel2ID,
			ParentID:     DefaultDeviceID,
			Name:         "Camera 2",
			Manufacturer: "ProtoSim",
			Model:        "PS-IPC-28181",
			Owner:        "ProtoSim",
			CivilCode:    realm,
			Address:      "Gate-02",
			Parental:     0,
			SafetyWay:    0,
			RegisterWay:  1,
			Secrecy:      0,
			Status:       "ON",
		},
	}
}

// ServerConfig configures the GB/T 28181 platform server.
type ServerConfig struct {
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Transport       string                `json:"transport"` // "both" | "udp" | "tcp"
	ServerID        string                `json:"serverId"`
	Realm           string                `json:"realm"`
	RequireAuth     bool                  `json:"requireAuth"`
	AuthPassword    string                `json:"authPassword"`
	AuthQop         bool                  `json:"authQop"` // include qop="auth" in WWW-Authenticate
	MediaIP         string                `json:"mediaIp"` // advertised IP in INVITE SDP c=/o=
	MediaPortStart  int                   `json:"mediaPortStart"`
	MediaMode       string                `json:"mediaMode"` // "auto" | "udp" | "tcp-passive"
	LogMediaEveryN  int                   `json:"logMediaEveryN"`
	EnableRecording bool                  `json:"enableRecording"`
	Governance      core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns default GB/T 28181 platform server configuration.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "both",
		ServerID:        DefaultServerID,
		Realm:           DefaultRealm,
		RequireAuth:     true,
		AuthPassword:    DefaultPassword,
		AuthQop:         false,
		MediaIP:         "127.0.0.1",
		MediaPortStart:  0, // 0 = ephemeral OS port
		MediaMode:       "auto",
		LogMediaEveryN:  15,
		EnableRecording: true,
		Governance:      core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "udp", "tcp", "both":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "both"
	}
	if strings.TrimSpace(c.ServerID) == "" {
		c.ServerID = DefaultServerID
	}
	if strings.TrimSpace(c.Realm) == "" {
		c.Realm = DefaultRealm
	}
	if strings.TrimSpace(c.MediaIP) == "" || c.MediaIP == "0.0.0.0" {
		c.MediaIP = "127.0.0.1"
	}
	if c.MediaPortStart < 0 || c.MediaPortStart > 65535 {
		c.MediaPortStart = 0
	}
	switch strings.ToLower(strings.TrimSpace(c.MediaMode)) {
	case "udp", "tcp-passive", "tcp-active", "auto":
		c.MediaMode = strings.ToLower(strings.TrimSpace(c.MediaMode))
	default:
		c.MediaMode = "auto"
	}
	if c.LogMediaEveryN <= 0 {
		c.LogMediaEveryN = 15
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the GB/T 28181 IPC/NVR device simulator.
type ClientConfig struct {
	Host                 string        `json:"host"`
	Port                 int           `json:"port"`
	Transport            string        `json:"transport"` // "udp" | "tcp"
	ServerID             string        `json:"serverId"`
	Realm                string        `json:"realm"`
	DeviceID             string        `json:"deviceId"`
	DeviceName           string        `json:"deviceName"`
	Password             string        `json:"password"`
	Manufacturer         string        `json:"manufacturer"`
	Model                string        `json:"model"`
	Firmware             string        `json:"firmware"`
	Expires              int           `json:"expires"`
	KeepaliveIntervalSec int           `json:"keepaliveIntervalSec"`
	CatalogPartSize      int           `json:"catalogPartSize"` // split Catalog response when >0
	AutoRegister         bool          `json:"autoRegister"`
	AutoReconnect        bool          `json:"autoReconnect"`
	ReconnectIntervalMs  int           `json:"reconnectIntervalMs"`
	RequestTimeoutMs     int           `json:"requestTimeoutMs"`
	H264FilePath         string        `json:"h264FilePath"`
	SynthWidth           int           `json:"synthWidth"`
	SynthHeight          int           `json:"synthHeight"`
	SynthFPS             int           `json:"synthFps"`
	SynthGOP             int           `json:"synthGop"`
	RTPPayloadMax        int           `json:"rtpPayloadMax"`
	LogMediaEveryN       int           `json:"logMediaEveryN"`
	Channels             []ChannelInfo `json:"channels"`
}

// DefaultClientConfig returns default simulated GB/T 28181 IPC/NVR config.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                 "127.0.0.1",
		Port:                 DefaultPort,
		Transport:            "udp",
		ServerID:             DefaultServerID,
		Realm:                DefaultRealm,
		DeviceID:             DefaultDeviceID,
		DeviceName:           "ProtoSim-IPC",
		Password:             DefaultPassword,
		Manufacturer:         "ProtoSim",
		Model:                "PS-IPC-28181",
		Firmware:             "V1.0.0",
		Expires:              3600,
		KeepaliveIntervalSec: 30,
		CatalogPartSize:      2,
		AutoRegister:         true,
		AutoReconnect:        true,
		ReconnectIntervalMs:  core.DefaultReconnectIntervalMs,
		RequestTimeoutMs:     5000,
		SynthWidth:           128,
		SynthHeight:          96,
		SynthFPS:             10,
		SynthGOP:             10,
		RTPPayloadMax:        1400,
		LogMediaEveryN:       15,
		Channels:             DefaultChannels(DefaultRealm),
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp", "udp":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "udp"
	}
	if strings.TrimSpace(c.ServerID) == "" {
		c.ServerID = DefaultServerID
	}
	if strings.TrimSpace(c.Realm) == "" {
		c.Realm = DefaultRealm
	}
	if strings.TrimSpace(c.DeviceID) == "" {
		c.DeviceID = DefaultDeviceID
	}
	if strings.TrimSpace(c.DeviceName) == "" {
		c.DeviceName = "ProtoSim-IPC"
	}
	if strings.TrimSpace(c.Manufacturer) == "" {
		c.Manufacturer = "ProtoSim"
	}
	if strings.TrimSpace(c.Model) == "" {
		c.Model = "PS-IPC-28181"
	}
	if strings.TrimSpace(c.Firmware) == "" {
		c.Firmware = "V1.0.0"
	}
	if c.Expires < 0 {
		c.Expires = 3600
	}
	if c.KeepaliveIntervalSec < 0 {
		c.KeepaliveIntervalSec = 0
	}
	if c.CatalogPartSize < 0 {
		c.CatalogPartSize = 0
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 5000
	}
	if c.SynthWidth < 64 {
		c.SynthWidth = 128
	}
	if c.SynthHeight < 64 {
		c.SynthHeight = 96
	}
	if c.SynthFPS < 1 || c.SynthFPS > 30 {
		c.SynthFPS = 10
	}
	if c.SynthGOP < 1 || c.SynthGOP > 60 {
		c.SynthGOP = 10
	}
	if c.RTPPayloadMax < 256 || c.RTPPayloadMax > 1460 {
		c.RTPPayloadMax = 1400
	}
	if c.LogMediaEveryN <= 0 {
		c.LogMediaEveryN = 15
	}
	if len(c.Channels) == 0 {
		c.Channels = DefaultChannels(c.Realm)
	}
}

// DeviceRecord tracks a registered GB/T 28181 device on the platform server.
type DeviceRecord struct {
	DeviceID       string        `json:"deviceId"`
	Realm          string        `json:"realm"`
	RemoteAddr     string        `json:"remoteAddr"`
	Transport      string        `json:"transport"`
	Contact        string        `json:"contact"`
	Expires        int           `json:"expires"`
	Online         bool          `json:"online"`
	Authenticated  bool          `json:"authenticated"`
	DeviceName     string        `json:"deviceName"`
	Manufacturer   string        `json:"manufacturer"`
	Model          string        `json:"model"`
	Firmware       string        `json:"firmware"`
	Status         string        `json:"status"`
	Encode         string        `json:"encode"`
	Record         string        `json:"record"`
	DeviceTime     string        `json:"deviceTime"`
	LastRegisterAt string        `json:"lastRegisterAt"`
	LastKeepalive  string        `json:"lastKeepalive"`
	LastPTZ        string        `json:"lastPtz"`
	ChannelCount   int           `json:"channelCount"`
	Channels       []ChannelInfo `json:"channels"`
}

// AlarmRecord records a MANSCDP Alarm notification received by the server.
type AlarmRecord struct {
	Time             string `json:"time"`
	DeviceID         string `json:"deviceId"`
	AlarmPriority    string `json:"alarmPriority"`
	AlarmMethod      string `json:"alarmMethod"`
	AlarmTime        string `json:"alarmTime"`
	AlarmDescription string `json:"alarmDescription"`
	Peer             string `json:"peer"`
}

// StreamSessionInfo describes an active/completed INVITE Play media session.
type StreamSessionInfo struct {
	CallID       string  `json:"callId"`
	DeviceID     string  `json:"deviceId"`
	ChannelID    string  `json:"channelId"`
	SSRC         string  `json:"ssrc"`
	Mode         string  `json:"mode"` // "udp" | "tcp-passive" | "tcp-active"
	MediaAddr    string  `json:"mediaAddr"`
	State        string  `json:"state"` // "Inviting" | "Streaming" | "Stopped" | "Failed"
	RTPPackets   uint64  `json:"rtpPackets"`
	RTPBytes     uint64  `json:"rtpBytes"`
	PSPacks      uint64  `json:"psPacks"`
	PESPackets   uint64  `json:"pesPackets"`
	H264Frames   uint64  `json:"h264Frames"`
	SPSCount     uint64  `json:"spsCount"`
	PPSCount     uint64  `json:"ppsCount"`
	IDRFrames    uint64  `json:"idrFrames"`
	PFrames      uint64  `json:"pFrames"`
	LossPct      float64 `json:"lossPct"`
	JitterMs     float64 `json:"jitterMs"`
	StartedAt    string  `json:"startedAt"`
	LastPacketAt string  `json:"lastPacketAt"`
	LastError    string  `json:"lastError,omitempty"`
}

// ServerStats aggregates governance and GB/T 28181 business counters.
type ServerStats struct {
	core.ServerGovStats
	DevicesOnline int    `json:"devicesOnline"`
	TotalChannels int    `json:"totalChannels"`
	ActiveStreams int    `json:"activeStreams"`
	AlarmsCount   int    `json:"alarmsCount"`
	AuthChal      uint64 `json:"authChallenges"`
	AuthFailed    uint64 `json:"authFailed"`
	Keepalives    uint64 `json:"keepalives"`
	PTZCommands   uint64 `json:"ptzCommands"`
	RTPPackets    uint64 `json:"rtpPackets"`
	PSPacks       uint64 `json:"psPacks"`
	PESPackets    uint64 `json:"pesPackets"`
	H264Frames    uint64 `json:"h264Frames"`
	RecordedPSB   int    `json:"recordedPsBytes"`
	RecordedH264B int    `json:"recordedH264Bytes"`
}

// ClientStreamInfo describes an active outgoing PS/RTP stream on the device client.
type ClientStreamInfo struct {
	CallID     string `json:"callId"`
	ChannelID  string `json:"channelId"`
	SSRC       string `json:"ssrc"`
	Mode       string `json:"mode"`
	TargetAddr string `json:"targetAddr"`
	Source     string `json:"source"` // "file" | "synth"
	RTPPackets uint64 `json:"rtpPackets"`
	PSPacks    uint64 `json:"psPacks"`
	BytesSent  uint64 `json:"bytesSent"`
	StartedAt  string `json:"startedAt"`
}

// ClientStatus describes the runtime state of the GB/T 28181 device client.
type ClientStatus struct {
	State          string             `json:"state"`
	Connected      bool               `json:"connected"`
	Registered     bool               `json:"registered"`
	RemoteAddr     string             `json:"remoteAddr"`
	Transport      string             `json:"transport"`
	DeviceID       string             `json:"deviceId"`
	LastRegisterAt string             `json:"lastRegisterAt"`
	LastKeepalive  string             `json:"lastKeepalive"`
	LastPTZ        string             `json:"lastPtz"`
	LastError      string             `json:"lastError"`
	H264Source     string             `json:"h264Source"`
	KeepalivesSent uint64             `json:"keepalivesSent"`
	AlarmsSent     uint64             `json:"alarmsSent"`
	PTZReceived    uint64             `json:"ptzReceived"`
	RTPPacketsSent uint64             `json:"rtpPacketsSent"`
	PSPacksSent    uint64             `json:"psPacksSent"`
	ActiveStreams  []ClientStreamInfo `json:"activeStreams"`
}
