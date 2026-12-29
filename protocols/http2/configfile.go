package http2

import (
	"strings"

	"protosim/core"
)

// HeaderKV is a JSON-friendly HTTP header key-value pair.
type HeaderKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RouteRule defines a configurable mock HTTP/2 route on the server.
type RouteRule struct {
	ID          string     `json:"id"`
	Enabled     bool       `json:"enabled"`
	Method      string     `json:"method"` // "*", "GET", "POST", "PUT", "DELETE", ...
	Path        string     `json:"path"`   // exact or trailing "*" prefix
	StatusCode  int        `json:"statusCode"`
	ContentType string     `json:"contentType"`
	Body        string     `json:"body"`
	Headers     []HeaderKV `json:"headers"`
	DelayMs     int        `json:"delayMs"`
	Note        string     `json:"note"`
}

// ServerConfig configures the pure-Go binary HTTP/2 server (h2c or TLS h2).
type ServerConfig struct {
	Host                 string                `json:"host"`
	Port                 int                   `json:"port"`
	Transport            string                `json:"transport"` // always "tcp"
	UseTLS               bool                  `json:"useTls"`
	ALPN                 string                `json:"alpn"` // "h2"
	CertDir              string                `json:"certDir"`
	StaticDir            string                `json:"staticDir"`
	MaxConcurrentStreams uint32                `json:"maxConcurrentStreams"`
	InitialWindowSize    uint32                `json:"initialWindowSize"`
	MaxFrameSize         uint32                `json:"maxFrameSize"`
	HeaderTableSize      uint32                `json:"headerTableSize"`
	MaxHeaderListSize    uint32                `json:"maxHeaderListSize"`
	EnableHuffman        bool                  `json:"enableHuffman"`
	Routes               []RouteRule           `json:"routes"`
	Governance           core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                 "0.0.0.0",
		Port:                 DefaultPort,
		Transport:            "tcp",
		UseTLS:               false,
		ALPN:                 ALPNProtocolH2,
		MaxConcurrentStreams: 100,
		InitialWindowSize:    DefaultInitialWindowSize,
		MaxFrameSize:         DefaultMaxFrameSize,
		HeaderTableSize:      DefaultHeaderTableSize,
		MaxHeaderListSize:    65536,
		EnableHuffman:        true,
		Routes: []RouteRule{
			{
				ID:          "rt-welcome",
				Enabled:     true,
				Method:      "GET",
				Path:        "/api/hello",
				StatusCode:  200,
				ContentType: "application/json; charset=utf-8",
				Body:        `{"message":"Hello from ProtoSim HTTP/2","rfc":"RFC 9113 / RFC 7541"}`,
				Headers:     []HeaderKV{{Key: "x-protosim", Value: "http2-custom"}},
				Note:        "示例自定义路由",
			},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "tcp"
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.ALPN = ALPNProtocolH2
	if c.MaxConcurrentStreams == 0 {
		c.MaxConcurrentStreams = 100
	}
	if c.InitialWindowSize == 0 || c.InitialWindowSize > MaxWindowSize {
		c.InitialWindowSize = DefaultInitialWindowSize
	}
	if c.MaxFrameSize < DefaultMaxFrameSize || c.MaxFrameSize > MaxAllowedFrameSize {
		c.MaxFrameSize = DefaultMaxFrameSize
	}
	if c.HeaderTableSize == 0 {
		c.HeaderTableSize = DefaultHeaderTableSize
	}
	if c.MaxHeaderListSize == 0 {
		c.MaxHeaderListSize = 65536
	}
	if c.Routes == nil {
		c.Routes = []RouteRule{}
	}
	for i := range c.Routes {
		if strings.TrimSpace(c.Routes[i].ID) == "" {
			c.Routes[i].ID = "rt-" + strings.TrimSpace(c.Routes[i].Path)
		}
		m := strings.ToUpper(strings.TrimSpace(c.Routes[i].Method))
		if m == "" {
			m = "GET"
		}
		c.Routes[i].Method = m
		p := strings.TrimSpace(c.Routes[i].Path)
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.Routes[i].Path = p
		if c.Routes[i].StatusCode < 100 || c.Routes[i].StatusCode > 599 {
			c.Routes[i].StatusCode = 200
		}
		if strings.TrimSpace(c.Routes[i].ContentType) == "" {
			c.Routes[i].ContentType = "application/json; charset=utf-8"
		}
		if c.Routes[i].Headers == nil {
			c.Routes[i].Headers = []HeaderKV{}
		}
		if c.Routes[i].DelayMs < 0 {
			c.Routes[i].DelayMs = 0
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the pure-Go binary HTTP/2 client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // always "tcp"
	UseTLS              bool   `json:"useTls"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	ALPN                string `json:"alpn"` // "h2"
	Authority           string `json:"authority"`
	UseHuffman          bool   `json:"useHuffman"`
	InitialWindowSize   uint32 `json:"initialWindowSize"`
	MaxFrameSize        uint32 `json:"maxFrameSize"`
	HeaderTableSize     uint32 `json:"headerTableSize"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		UseTLS:              false,
		InsecureSkipVerify:  true,
		ALPN:                ALPNProtocolH2,
		UseHuffman:          true,
		InitialWindowSize:   DefaultInitialWindowSize,
		MaxFrameSize:        DefaultMaxFrameSize,
		HeaderTableSize:     DefaultHeaderTableSize,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "tcp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.ALPN = ALPNProtocolH2
	if c.InitialWindowSize == 0 || c.InitialWindowSize > MaxWindowSize {
		c.InitialWindowSize = DefaultInitialWindowSize
	}
	if c.MaxFrameSize < DefaultMaxFrameSize || c.MaxFrameSize > MaxAllowedFrameSize {
		c.MaxFrameSize = DefaultMaxFrameSize
	}
	if c.HeaderTableSize == 0 {
		c.HeaderTableSize = DefaultHeaderTableSize
	}
	if c.RequestTimeoutMs < 200 {
		c.RequestTimeoutMs = 5000
	} else if c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// StreamRecord describes a tracked HTTP/2 stream for the server UI.
type StreamRecord struct {
	ConnID    string `json:"connId"`
	Peer      string `json:"peer"`
	StreamID  uint32 `json:"streamId"`
	State     string `json:"state"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    string `json:"status"`
	RxBytes   int    `json:"rxBytes"`
	TxBytes   int    `json:"txBytes"`
	Error     string `json:"error"`
	UpdatedAt string `json:"updatedAt"`
}

// StoreItem is a REST mock item for /api/items.
type StoreItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updatedAt"`
}

// RequestSpec represents an HTTP/2 client request.
type RequestSpec struct {
	Method        string     `json:"method"`
	Path          string     `json:"path"`
	Authority     string     `json:"authority"`
	Headers       []HeaderKV `json:"headers"`
	Body          string     `json:"body"`
	BodyBase64    string     `json:"bodyBase64,omitempty"`
	ForceHdrSplit int        `json:"forceHdrSplit,omitempty"` // optional max header fragment size for CONTINUATION testing
}

// ResponseResult represents a decoded HTTP/2 response returned to the client UI/tests.
type ResponseResult struct {
	StreamID   uint32     `json:"streamId"`
	Status     string     `json:"status"`
	Headers    []HeaderKV `json:"headers"`
	Body       string     `json:"body"`
	BodyLen    int        `json:"bodyLen"`
	DataFrames int        `json:"dataFrames"`
	HdrFrames  int        `json:"hdrFrames"`
	DurationMs int64      `json:"durationMs"`
	Error      string     `json:"error,omitempty"`
}
