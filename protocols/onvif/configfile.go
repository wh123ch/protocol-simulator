package onvif

import (
	"crypto/rand"
	"fmt"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "onvif"
	DefaultPort          = 8080
	DefaultTLSPort       = 8443
	DefaultDiscoveryPort = 3702
	MulticastAddr        = "239.255.255.250:3702"
	ServerConfigFileName = "onvif-server.json"
	CertsDirName         = "onvif-certs"

	TransportHTTP  = "http"
	TransportHTTPS = "https"

	DeviceServicePath = "/onvif/device_service"
	MediaServicePath  = "/onvif/media_service"
	PTZServicePath    = "/onvif/ptz_service"
	EventServicePath  = "/onvif/event_service"
	SnapshotPath      = "/onvif/snapshot"
)

// AuthUser defines a WS-Security UsernameToken credential pair.
type AuthUser struct {
	UserName string `json:"userName"`
	Password string `json:"password"`
}

// ServerConfig configures the ONVIF IPC/NVR simulator server.
type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // "http" | "https" ("tcp"/"tls" normalized)

	// Optional secondary HTTPS listener when Transport == "http".
	TLSEnabled bool   `json:"tlsEnabled"`
	TLSPort    int    `json:"tlsPort"`
	CertFile   string `json:"certFile"`
	KeyFile    string `json:"keyFile"`

	// Optional WS-Discovery UDP 3702 responder.
	EnableDiscovery    bool `json:"enableDiscovery"`
	DiscoveryPort      int  `json:"discoveryPort"`
	DiscoveryMulticast bool `json:"discoveryMulticast"`

	// WS-Security UsernameToken settings.
	AuthEnabled         bool       `json:"authEnabled"`
	AllowUnauthDateTime bool       `json:"allowUnauthDateTime"`
	NonceReplayCheck    bool       `json:"nonceReplayCheck"`
	ClockSkewSec        int        `json:"clockSkewSec"`
	Users               []AuthUser `json:"users"`

	// Device identity & metadata.
	DeviceUUID      string `json:"deviceUuid"`
	DeviceName      string `json:"deviceName"`
	DeviceLocation  string `json:"deviceLocation"`
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	FirmwareVersion string `json:"firmwareVersion"`
	SerialNumber    string `json:"serialNumber"`
	HardwareID      string `json:"hardwareId"`

	// RTSP linkage (matches protocols/rtsp default port 8554).
	RTSPHost         string `json:"rtspHost"`
	RTSPPort         int    `json:"rtspPort"`
	RTSPPath         string `json:"rtspPath"`
	SubRTSPPath      string `json:"subRtspPath"`
	VideoWidth       int    `json:"videoWidth"`
	VideoHeight      int    `json:"videoHeight"`
	VideoFPS         int    `json:"videoFps"`
	VideoBitrateKbps int    `json:"videoBitrateKbps"`

	// Simulated PullPoint motion event generation interval (0 = manual only).
	EventIntervalMs int `json:"eventIntervalMs"`

	Governance core.GovernanceConfig `json:"governance"`
}

func randomDeviceUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "https", "tls":
		return TransportHTTPS
	default:
		return TransportHTTP
	}
}

// DefaultServerConfig returns safe non-privileged defaults.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		Transport:           TransportHTTP,
		TLSEnabled:          false,
		TLSPort:             DefaultTLSPort,
		EnableDiscovery:     false,
		DiscoveryPort:       DefaultDiscoveryPort,
		DiscoveryMulticast:  true,
		AuthEnabled:         false,
		AllowUnauthDateTime: true,
		NonceReplayCheck:    true,
		ClockSkewSec:        300,
		Users:               []AuthUser{{UserName: "admin", Password: "onvif123"}},
		DeviceUUID:          "urn:uuid:50726f74-6f53-496d-8080-000000000001",
		DeviceName:          "ProtoSim-IPC-01",
		DeviceLocation:      "Lab",
		Manufacturer:        "ProtoSim",
		Model:               "IPC-ST-2026",
		FirmwareVersion:     "2.6.12",
		SerialNumber:        "PSIM-ONVIF-0001",
		HardwareID:          "HW-REV-A",
		RTSPHost:            "",
		RTSPPort:            8554,
		RTSPPath:            "/live",
		SubRTSPPath:         "/sub",
		VideoWidth:          1280,
		VideoHeight:         720,
		VideoFPS:            25,
		VideoBitrateKbps:    2048,
		EventIntervalMs:     10000,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = normalizeTransport(c.Transport)
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == TransportHTTPS {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	if c.TLSPort <= 0 || c.TLSPort > 65535 {
		c.TLSPort = DefaultTLSPort
	}
	if c.DiscoveryPort < 0 || c.DiscoveryPort > 65535 {
		c.DiscoveryPort = DefaultDiscoveryPort
	}
	if c.ClockSkewSec < 0 || c.ClockSkewSec > 86400 {
		c.ClockSkewSec = 300
	}
	if c.Users == nil {
		c.Users = []AuthUser{}
	}
	if strings.TrimSpace(c.DeviceUUID) == "" {
		c.DeviceUUID = randomDeviceUUID()
	} else if !strings.HasPrefix(strings.TrimSpace(c.DeviceUUID), "urn:uuid:") {
		c.DeviceUUID = "urn:uuid:" + strings.TrimSpace(c.DeviceUUID)
	}
	if strings.TrimSpace(c.DeviceName) == "" {
		c.DeviceName = "ProtoSim-IPC-01"
	}
	if strings.TrimSpace(c.DeviceLocation) == "" {
		c.DeviceLocation = "Lab"
	}
	if strings.TrimSpace(c.Manufacturer) == "" {
		c.Manufacturer = "ProtoSim"
	}
	if strings.TrimSpace(c.Model) == "" {
		c.Model = "IPC-ST-2026"
	}
	if strings.TrimSpace(c.FirmwareVersion) == "" {
		c.FirmwareVersion = "2.6.12"
	}
	if strings.TrimSpace(c.SerialNumber) == "" {
		c.SerialNumber = "PSIM-ONVIF-0001"
	}
	if strings.TrimSpace(c.HardwareID) == "" {
		c.HardwareID = "HW-REV-A"
	}
	c.RTSPHost = strings.TrimSpace(c.RTSPHost)
	if c.RTSPPort <= 0 || c.RTSPPort > 65535 {
		c.RTSPPort = 8554
	}
	c.RTSPPath = strings.TrimSpace(c.RTSPPath)
	if c.RTSPPath == "" {
		c.RTSPPath = "/live"
	}
	if !strings.HasPrefix(c.RTSPPath, "/") {
		c.RTSPPath = "/" + c.RTSPPath
	}
	c.SubRTSPPath = strings.TrimSpace(c.SubRTSPPath)
	if c.SubRTSPPath == "" {
		c.SubRTSPPath = "/sub"
	}
	if !strings.HasPrefix(c.SubRTSPPath, "/") {
		c.SubRTSPPath = "/" + c.SubRTSPPath
	}
	if c.VideoWidth < 160 || c.VideoWidth > 3840 {
		c.VideoWidth = 1280
	}
	if c.VideoHeight < 120 || c.VideoHeight > 2160 {
		c.VideoHeight = 720
	}
	if c.VideoFPS < 1 || c.VideoFPS > 60 {
		c.VideoFPS = 25
	}
	if c.VideoBitrateKbps < 64 || c.VideoBitrateKbps > 32768 {
		c.VideoBitrateKbps = 2048
	}
	if c.EventIntervalMs < 0 {
		c.EventIntervalMs = 0
	} else if c.EventIntervalMs > 300000 {
		c.EventIntervalMs = 300000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the ONVIF client simulator.
type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Transport          string `json:"transport"` // "http" | "https" ("tcp"/"tls" normalized)
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`

	UserName string `json:"userName"`
	Password string `json:"password"`
	UseWSSE  bool   `json:"useWsse"`

	ProfileToken string `json:"profileToken"`

	DiscoveryHost      string `json:"discoveryHost"`
	DiscoveryPort      int    `json:"discoveryPort"`
	DiscoveryTimeoutMs int    `json:"discoveryTimeoutMs"`
	DiscoveryMulticast bool   `json:"discoveryMulticast"`

	RequestTimeoutMs    int  `json:"requestTimeoutMs"`
	AutoReconnect       bool `json:"autoReconnect"`
	ReconnectIntervalMs int  `json:"reconnectIntervalMs"`
}

// DefaultClientConfig returns defaults targeting local ONVIF server on 127.0.0.1:8080.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           TransportHTTP,
		InsecureSkipVerify:  true,
		UserName:            "admin",
		Password:            "onvif123",
		UseWSSE:             false,
		ProfileToken:        "Profile_1",
		DiscoveryHost:       "239.255.255.250",
		DiscoveryPort:       DefaultDiscoveryPort,
		DiscoveryTimeoutMs:  1500,
		DiscoveryMulticast:  true,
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
	c.Transport = normalizeTransport(c.Transport)
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == TransportHTTPS {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	if strings.TrimSpace(c.ProfileToken) == "" {
		c.ProfileToken = "Profile_1"
	}
	c.DiscoveryHost = strings.TrimSpace(c.DiscoveryHost)
	if c.DiscoveryHost == "" {
		c.DiscoveryHost = "239.255.255.250"
	}
	if c.DiscoveryPort <= 0 || c.DiscoveryPort > 65535 {
		c.DiscoveryPort = DefaultDiscoveryPort
	}
	if c.DiscoveryTimeoutMs < 200 || c.DiscoveryTimeoutMs > 10000 {
		c.DiscoveryTimeoutMs = 1500
	}
	if c.RequestTimeoutMs < 200 || c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 5000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// PTZStateView describes current pan/tilt/zoom position and motion status.
type PTZStateView struct {
	Pan        float64 `json:"pan"`
	Tilt       float64 `json:"tilt"`
	Zoom       float64 `json:"zoom"`
	PanVel     float64 `json:"panVel"`
	TiltVel    float64 `json:"tiltVel"`
	ZoomVel    float64 `json:"zoomVel"`
	MoveStatus string  `json:"moveStatus"` // "IDLE" | "MOVING"
	UtcTime    string  `json:"utcTime"`
}

// PresetView describes a PTZ preset.
type PresetView struct {
	Token string  `json:"token"`
	Name  string  `json:"name"`
	Pan   float64 `json:"pan"`
	Tilt  float64 `json:"tilt"`
	Zoom  float64 `json:"zoom"`
}

// ProfileView describes an ONVIF media profile.
type ProfileView struct {
	Token       string `json:"token"`
	Name        string `json:"name"`
	Encoding    string `json:"encoding"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	FPS         int    `json:"fps"`
	BitrateKbps int    `json:"bitrateKbps"`
	StreamURI   string `json:"streamUri"`
	SnapshotURI string `json:"snapshotUri"`
}

// EventItem describes one PullPoint notification event.
type EventItem struct {
	ID      string `json:"id"`
	UtcTime string `json:"utcTime"`
	Topic   string `json:"topic"`
	Source  string `json:"source"`
	State   bool   `json:"state"`
	Detail  string `json:"detail"`
}

// SubscriptionView describes an active PullPoint subscription on the server.
type SubscriptionView struct {
	ID              string `json:"id"`
	Address         string `json:"address"`
	CreatedAt       string `json:"createdAt"`
	TerminationTime string `json:"terminationTime"`
	Pending         int    `json:"pending"`
	Pulled          uint64 `json:"pulled"`
}

// DeviceInfoView describes GetDeviceInformation results.
type DeviceInfoView struct {
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	FirmwareVersion string `json:"firmwareVersion"`
	SerialNumber    string `json:"serialNumber"`
	HardwareID      string `json:"hardwareId"`
}

// CapabilitiesView holds discovered service XAddrs.
type CapabilitiesView struct {
	DeviceXAddr string `json:"deviceXAddr"`
	MediaXAddr  string `json:"mediaXAddr"`
	PTZXAddr    string `json:"ptzXAddr"`
	EventsXAddr string `json:"eventsXAddr"`
}

// DiscoveredDevice holds one WS-Discovery ProbeMatch result.
type DiscoveredDevice struct {
	UUID            string `json:"uuid"`
	Types           string `json:"types"`
	Scopes          string `json:"scopes"`
	XAddrs          string `json:"xaddrs"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Scheme          string `json:"scheme"`
	MetadataVersion string `json:"metadataVersion"`
	RemoteAddr      string `json:"remoteAddr"`
	DiscoveredAt    string `json:"discoveredAt"`
}

// ActionRecord records notable client lifecycle and operation events.
type ActionRecord struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Event   string `json:"event"`
	Detail  string `json:"detail"`
	IsError bool   `json:"isError,omitempty"`
}
