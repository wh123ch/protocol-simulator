package syslog

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the Syslog collector (UDP / TCP / TLS / TCP+UDP).
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	UDPPort             int                   `json:"udpPort"`             // 0 = use Port
	TCPPort             int                   `json:"tcpPort"`             // 0 = use Port
	TLSPort             int                   `json:"tlsPort"`             // default 6514
	Transport           string                `json:"transport"`           // "both" | "udp" | "tcp" | "tls"
	MaxFrameBytes       int                   `json:"maxFrameBytes"`       // default 8192
	OversizePolicy      string                `json:"oversizePolicy"`      // "truncate" | "drop"
	AcceptedTrailers    string                `json:"acceptedTrailers"`    // "auto" | "lf" | "nul" | "crlf"
	StrictFraming       bool                  `json:"strictFraming"`       // close TCP conn on unknown prefix / oversize
	RingBufferSize      int                   `json:"ringBufferSize"`      // recent logs kept in memory
	IdleTimeoutSec      int                   `json:"idleTimeoutSec"`      // 0 = no idle timeout
	CertsDir            string                `json:"certsDir"`            // default host.ConfigDir()/syslog-certs
	ClientAuthMode      string                `json:"clientAuthMode"`      // "none" | "request" | "fingerprint"
	AllowedFingerprints []string              `json:"allowedFingerprints"` // normalized sha-256:... or sha-1:...
	Governance          core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe unprivileged defaults (UDP+TCP 1514, TLS 6514).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		UDPPort:             0,
		TCPPort:             0,
		TLSPort:             DefaultTLSPort,
		Transport:           TransportBoth,
		MaxFrameBytes:       DefaultMaxFrameBytes,
		OversizePolicy:      OversizeTruncate,
		AcceptedTrailers:    TrailerAuto,
		StrictFraming:       false,
		RingBufferSize:      500,
		IdleTimeoutSec:      0,
		ClientAuthMode:      ClientAuthNone,
		AllowedFingerprints: []string{},
		Governance:          core.DefaultGovernanceConfig(),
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
	if c.UDPPort < 0 || c.UDPPort > 65535 {
		c.UDPPort = 0
	}
	if c.TCPPort < 0 || c.TCPPort > 65535 {
		c.TCPPort = 0
	}
	if c.TLSPort <= 0 || c.TLSPort > 65535 {
		c.TLSPort = DefaultTLSPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDP, TransportTCP, TransportTLS, TransportBoth:
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = TransportBoth
	}
	if c.MaxFrameBytes < 480 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	} else if c.MaxFrameBytes > 65536 {
		c.MaxFrameBytes = 65536
	}
	switch strings.ToLower(strings.TrimSpace(c.OversizePolicy)) {
	case OversizeDrop:
		c.OversizePolicy = OversizeDrop
	default:
		c.OversizePolicy = OversizeTruncate
	}
	switch strings.ToLower(strings.TrimSpace(c.AcceptedTrailers)) {
	case TrailerLF, TrailerNUL, TrailerCRLF, TrailerAuto:
		c.AcceptedTrailers = strings.ToLower(strings.TrimSpace(c.AcceptedTrailers))
	default:
		c.AcceptedTrailers = TrailerAuto
	}
	if c.RingBufferSize < 50 {
		c.RingBufferSize = 500
	} else if c.RingBufferSize > 5000 {
		c.RingBufferSize = 5000
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	} else if c.IdleTimeoutSec > 86400 {
		c.IdleTimeoutSec = 86400
	}
	switch strings.ToLower(strings.TrimSpace(c.ClientAuthMode)) {
	case ClientAuthRequest, ClientAuthFingerprint, ClientAuthNone:
		c.ClientAuthMode = strings.ToLower(strings.TrimSpace(c.ClientAuthMode))
	default:
		c.ClientAuthMode = ClientAuthNone
	}
	if c.AllowedFingerprints == nil {
		c.AllowedFingerprints = []string{}
	} else {
		cleaned := make([]string, 0, len(c.AllowedFingerprints))
		for _, fp := range c.AllowedFingerprints {
			if n := normalizeFingerprint(fp); n != "" {
				cleaned = append(cleaned, n)
			}
		}
		c.AllowedFingerprints = cleaned
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) effectiveUDPPort() int {
	if c.UDPPort > 0 {
		return c.UDPPort
	}
	return c.Port
}

func (c ServerConfig) effectiveTCPPort() int {
	if c.TCPPort > 0 {
		return c.TCPPort
	}
	return c.Port
}

// ClientConfig configures the Syslog sender client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "udp" | "tcp" | "tls"
	Framing             string `json:"framing"`   // "octet-counting" | "non-transparent-lf" | "non-transparent-nul" | "non-transparent-crlf"
	Format              string `json:"format"`    // "rfc5424" | "rfc3164" | "raw"
	SkipTLSVerify       bool   `json:"skipTlsVerify"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	WriteTimeoutMs      int    `json:"writeTimeoutMs"`
	QueueMaxSize        int    `json:"queueMaxSize"`
	Hostname            string `json:"hostname"`
	AppName             string `json:"appName"`
	ProcID              string `json:"procId"`
	MsgID               string `json:"msgId"`
	Facility            int    `json:"facility"`
	Severity            int    `json:"severity"`
	IncludeUTF8BOM      bool   `json:"includeUtf8Bom"`
	Tag                 string `json:"tag"`
	PID3164             string `json:"pid3164"`
}

// DefaultClientConfig returns defaults matching the unprivileged server ports.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           TransportTCP,
		Framing:             FramingOctetCount,
		Format:              FormatRFC5424,
		SkipTLSVerify:       true,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:    5000,
		WriteTimeoutMs:      5000,
		QueueMaxSize:        256,
		Hostname:            "protosim-client",
		AppName:             "protosim-app",
		ProcID:              "-",
		MsgID:               "EV01",
		Facility:            16, // local0
		Severity:            6,  // Informational
		IncludeUTF8BOM:      false,
		Tag:                 "protosim",
		PID3164:             "",
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDP, TransportTCP, TransportTLS:
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = TransportTCP
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == TransportTLS {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	c.Framing = NormalizeFraming(c.Transport, c.Framing)
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case FormatRFC3164, FormatRaw, FormatRFC5424:
		c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	default:
		c.Format = FormatRFC5424
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	if c.WriteTimeoutMs < 500 {
		c.WriteTimeoutMs = 5000
	} else if c.WriteTimeoutMs > 60000 {
		c.WriteTimeoutMs = 60000
	}
	if c.QueueMaxSize < 16 {
		c.QueueMaxSize = 256
	} else if c.QueueMaxSize > 4096 {
		c.QueueMaxSize = 4096
	}
	if c.Facility < 0 {
		c.Facility = 0
	} else if c.Facility > 23 {
		c.Facility = 23
	}
	if c.Severity < 0 {
		c.Severity = 0
	} else if c.Severity > 7 {
		c.Severity = 7
	}
}

// LogRecord stores a parsed received syslog message for the collector UI ring buffer.
type LogRecord struct {
	ID           uint64             `json:"id"`
	Time         string             `json:"time"`
	Transport    string             `json:"transport"`
	Framing      string             `json:"framing"`
	RemoteAddr   string             `json:"remoteAddr"`
	Format       string             `json:"format"`
	PRI          int                `json:"pri"`
	HasPRI       bool               `json:"hasPri"`
	Facility     int                `json:"facility"`
	FacilityName string             `json:"facilityName"`
	Severity     int                `json:"severity"`
	SeverityName string             `json:"severityName"`
	Version      int                `json:"version,omitempty"`
	Timestamp    string             `json:"timestamp,omitempty"`
	Hostname     string             `json:"hostname,omitempty"`
	AppName      string             `json:"appName,omitempty"`
	ProcID       string             `json:"procId,omitempty"`
	MsgID        string             `json:"msgId,omitempty"`
	Tag          string             `json:"tag,omitempty"`
	PID3164      string             `json:"pid3164,omitempty"`
	SDElements   []SDElementInfo    `json:"sdElements,omitempty"`
	SDWarnings   []string           `json:"sdWarnings,omitempty"`
	HasUTF8BOM   bool               `json:"hasUtf8Bom"`
	MsgEncoding  string             `json:"msgEncoding"`
	Msg          string             `json:"msg"`
	RawLen       int                `json:"rawLen"`
	Truncated    bool               `json:"truncated"`
	Malformed    bool               `json:"malformed"`
	Errors       []string           `json:"errors,omitempty"`
	Warnings     []string           `json:"warnings,omitempty"`
	FaultNote    string             `json:"faultNote,omitempty"`
	Fields       []core.FieldDetail `json:"fields"`
}

// CertInfo describes the active RFC 5425 server certificate and fingerprints.
type CertInfo struct {
	CertPath          string `json:"certPath"`
	KeyPath           string `json:"keyPath"`
	Subject           string `json:"subject"`
	NotBefore         string `json:"notBefore"`
	NotAfter          string `json:"notAfter"`
	SHA1Fingerprint   string `json:"sha1Fingerprint"`
	SHA256Fingerprint string `json:"sha256Fingerprint"`
}

// ClientQueueItem holds a queued outgoing syslog frame during TCP/TLS disconnect.
type ClientQueueItem struct {
	ID       uint64 `json:"id"`
	Time     string `json:"time"`
	Format   string `json:"format"`
	Severity int    `json:"severity"`
	Facility int    `json:"facility"`
	Preview  string `json:"preview"`
	BytesLen int    `json:"bytesLen"`
	payload  []byte
	framing  string
}
