package jtt1078

import (
	"strings"

	"protosim/core"
)

const (
	TransportTCP  = "tcp"
	TransportUDP  = "udp"
	TransportBoth = "both"
)

// ServerConfig configures the JT/T 1078 stream media server.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"` // "tcp" | "udp" | "both"
	MaxBodyLen       int                   `json:"maxBodyLen"`
	StreamTimeoutSec int                   `json:"streamTimeoutSec"`
	EnableRelay      bool                  `json:"enableRelay"` // echo/relay packets to subscribed TCP peers
	RelayEcho        bool                  `json:"relayEcho"`   // echo received packet back to sender
	LogMediaEveryN   int                   `json:"logMediaEveryN"`
	SynthWidth       int                   `json:"synthWidth"`
	SynthHeight      int                   `json:"synthHeight"`
	SynthFPS         int                   `json:"synthFps"`
	SynthGOP         int                   `json:"synthGop"`
	AudioPT          uint8                 `json:"audioPt"` // 6=G.711A, 7=G.711U
	AudioToneHz      int                   `json:"audioToneHz"`
	Governance       core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults (both TCP & UDP on non-privileged port 10780).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		Transport:        TransportBoth,
		MaxBodyLen:       MaxBodyLen,
		StreamTimeoutSec: 30,
		EnableRelay:      true,
		RelayEcho:        false,
		LogMediaEveryN:   1,
		SynthWidth:       128,
		SynthHeight:      96,
		SynthFPS:         10,
		SynthGOP:         10,
		AudioPT:          PTG711A,
		AudioToneHz:      440,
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
	case TransportTCP:
		c.Transport = TransportTCP
	case TransportUDP:
		c.Transport = TransportUDP
	default:
		c.Transport = TransportBoth
	}
	if c.MaxBodyLen <= 0 || c.MaxBodyLen > MaxBodyLen {
		c.MaxBodyLen = MaxBodyLen
	}
	if c.StreamTimeoutSec <= 0 {
		c.StreamTimeoutSec = 30
	} else if c.StreamTimeoutSec > 600 {
		c.StreamTimeoutSec = 600
	}
	if c.LogMediaEveryN <= 0 {
		c.LogMediaEveryN = 1
	} else if c.LogMediaEveryN > 1000 {
		c.LogMediaEveryN = 1000
	}
	if c.SynthWidth < 64 {
		c.SynthWidth = 128
	} else if c.SynthWidth > 320 {
		c.SynthWidth = 320
	}
	c.SynthWidth = (c.SynthWidth / 16) * 16
	if c.SynthHeight < 64 {
		c.SynthHeight = 96
	} else if c.SynthHeight > 240 {
		c.SynthHeight = 240
	}
	c.SynthHeight = (c.SynthHeight / 16) * 16
	if c.SynthFPS < 1 {
		c.SynthFPS = 10
	} else if c.SynthFPS > 30 {
		c.SynthFPS = 30
	}
	if c.SynthGOP < 1 {
		c.SynthGOP = 10
	} else if c.SynthGOP > 60 {
		c.SynthGOP = 60
	}
	if c.AudioPT != PTG711U {
		c.AudioPT = PTG711A
	}
	if c.AudioToneHz <= 0 {
		c.AudioToneHz = 440
	} else if c.AudioToneHz > 3400 {
		c.AudioToneHz = 3400
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the JT/T 1078 vehicle terminal streaming client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" | "udp"
	SIM                 string `json:"sim"`
	Channel             uint8  `json:"channel"`
	VideoPT             uint8  `json:"videoPt"` // 98=H.264, 99=H.265
	AudioPT             uint8  `json:"audioPt"` // 6=G.711A, 7=G.711U, 19=AAC
	AudioToneHz         int    `json:"audioToneHz"`
	H264FilePath        string `json:"h264FilePath"`
	SynthWidth          int    `json:"synthWidth"`
	SynthHeight         int    `json:"synthHeight"`
	SynthFPS            int    `json:"synthFps"`
	SynthGOP            int    `json:"synthGop"`
	MaxBodyLen          int    `json:"maxBodyLen"`
	AutoPush            bool   `json:"autoPush"`
	PushVideo           bool   `json:"pushVideo"`
	PushAudio           bool   `json:"pushAudio"`
	PushTransparent     bool   `json:"pushTransparent"`
	TransparentHex      string `json:"transparentHex"`
	LogMediaEveryN      int    `json:"logMediaEveryN"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

// DefaultClientConfig returns defaults for the vehicle terminal client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           TransportTCP,
		SIM:                 "013900123456",
		Channel:             1,
		VideoPT:             PTH264,
		AudioPT:             PTG711A,
		AudioToneHz:         440,
		H264FilePath:        "",
		SynthWidth:          128,
		SynthHeight:         96,
		SynthFPS:            10,
		SynthGOP:            10,
		MaxBodyLen:          MaxBodyLen,
		AutoPush:            false,
		PushVideo:           true,
		PushAudio:           true,
		PushTransparent:     false,
		TransparentHex:      "01 02 03 04",
		LogMediaEveryN:      1,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		RequestTimeoutMs:    3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if strings.EqualFold(strings.TrimSpace(c.Transport), TransportUDP) {
		c.Transport = TransportUDP
	} else {
		c.Transport = TransportTCP
	}
	c.SIM = NormalizeSIM(c.SIM)
	if c.Channel == 0 {
		c.Channel = 1
	}
	if c.VideoPT == 0 {
		c.VideoPT = PTH264
	}
	if c.AudioPT == 0 {
		c.AudioPT = PTG711A
	}
	if c.AudioToneHz <= 0 {
		c.AudioToneHz = 440
	} else if c.AudioToneHz > 3400 {
		c.AudioToneHz = 3400
	}
	if c.SynthWidth < 64 {
		c.SynthWidth = 128
	} else if c.SynthWidth > 320 {
		c.SynthWidth = 320
	}
	c.SynthWidth = (c.SynthWidth / 16) * 16
	if c.SynthHeight < 64 {
		c.SynthHeight = 96
	} else if c.SynthHeight > 240 {
		c.SynthHeight = 240
	}
	c.SynthHeight = (c.SynthHeight / 16) * 16
	if c.SynthFPS < 1 {
		c.SynthFPS = 10
	} else if c.SynthFPS > 30 {
		c.SynthFPS = 30
	}
	if c.SynthGOP < 1 {
		c.SynthGOP = 10
	} else if c.SynthGOP > 60 {
		c.SynthGOP = 60
	}
	if c.MaxBodyLen <= 0 || c.MaxBodyLen > MaxBodyLen {
		c.MaxBodyLen = MaxBodyLen
	}
	if c.LogMediaEveryN <= 0 {
		c.LogMediaEveryN = 1
	} else if c.LogMediaEveryN > 1000 {
		c.LogMediaEveryN = 1000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 3000
	} else if c.RequestTimeoutMs > 30000 {
		c.RequestTimeoutMs = 30000
	}
}
