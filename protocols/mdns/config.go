package mdns

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"protosim/core"
	"protosim/protocols/dns"
)

// ServiceRecord defines an advertised DNS-SD service instance (PTR/SRV/TXT/A/AAAA).
type ServiceRecord struct {
	ID           string   `json:"id"`
	Enabled      bool     `json:"enabled"`
	InstanceName string   `json:"instanceName"` // e.g. "protosim"
	ServiceType  string   `json:"serviceType"`  // e.g. "_http._tcp"
	Domain       string   `json:"domain"`       // e.g. "local."
	Hostname     string   `json:"hostname"`     // e.g. "protosim.local."
	Port         uint16   `json:"port"`
	Priority     uint16   `json:"priority"`
	Weight       uint16   `json:"weight"`
	IPv4         string   `json:"ipv4"`
	IPv6         string   `json:"ipv6"`
	TXT          []string `json:"txt"`
	PtrTTL       uint32   `json:"ptrTTL"`
	SrvTTL       uint32   `json:"srvTTL"`
	TxtTTL       uint32   `json:"txtTTL"`
	HostTTL      uint32   `json:"hostTTL"`
	Note         string   `json:"note"`
}

// ServiceFQDN returns "<serviceType>.<domain>", e.g. "_http._tcp.local.".
func (s ServiceRecord) ServiceFQDN() string {
	st := strings.Trim(strings.TrimSpace(s.ServiceType), ".")
	dom := dns.NormalizeDomainName(s.Domain)
	if dom == "." {
		dom = "local."
	}
	if st == "" {
		return dom
	}
	if strings.HasSuffix(strings.ToLower(st)+".", "."+dom) {
		return dns.NormalizeDomainName(st)
	}
	return dns.NormalizeDomainName(st + "." + dom)
}

// InstanceFQDN returns "<instanceName>.<serviceType>.<domain>", e.g. "protosim._http._tcp.local.".
func (s ServiceRecord) InstanceFQDN() string {
	inst := strings.Trim(strings.TrimSpace(s.InstanceName), ".")
	sf := s.ServiceFQDN()
	if inst == "" {
		return sf
	}
	return inst + "." + sf
}

// HostFQDN returns the normalized target hostname, e.g. "protosim.local.".
func (s ServiceRecord) HostFQDN() string {
	h := strings.TrimSpace(s.Hostname)
	dom := dns.NormalizeDomainName(s.Domain)
	if dom == "." {
		dom = "local."
	}
	if h == "" {
		h = strings.Trim(strings.TrimSpace(s.InstanceName), ".")
		if h == "" {
			h = "host"
		}
	}
	if !strings.Contains(h, ".") {
		h = h + "." + dom
	}
	return dns.NormalizeDomainName(h)
}

// CustomRecord defines an optional standalone mDNS record (A/AAAA/PTR/TXT/SRV).
type CustomRecord struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Name       string `json:"name"`
	Type       string `json:"type"` // A | AAAA | PTR | TXT | SRV
	Value      string `json:"value"`
	TTL        uint32 `json:"ttl"`
	CacheFlush bool   `json:"cacheFlush"`
	Note       string `json:"note"`
}

// ServerConfig configures the mDNS Responder.
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	MulticastEnabled    bool                  `json:"multicastEnabled"`
	MulticastAddr       string                `json:"multicastAddr"`
	MulticastInterface  string                `json:"multicastInterface"`
	AnnounceTarget      string                `json:"announceTarget"`
	AnnounceOnStart     bool                  `json:"announceOnStart"`
	GoodbyeOnStop       bool                  `json:"goodbyeOnStop"`
	AnnounceIntervalSec int                   `json:"announceIntervalSec"`
	KnownAnswerSuppress bool                  `json:"knownAnswerSuppress"`
	CacheFlushUnique    bool                  `json:"cacheFlushUnique"`
	DefaultHostTTL      uint32                `json:"defaultHostTTL"`
	DefaultSharedTTL    uint32                `json:"defaultSharedTTL"`
	Services            []ServiceRecord       `json:"services"`
	CustomRecords       []CustomRecord        `json:"customRecords"`
	Governance          core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the mDNS Browser / Querier.
type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	MulticastEnabled   bool   `json:"multicastEnabled"`
	MulticastAddr      string `json:"multicastAddr"`
	MulticastInterface string `json:"multicastInterface"`
	LocalBindHost      string `json:"localBindHost"`
	TimeoutMs          int    `json:"timeoutMs"`
	DefaultQU          bool   `json:"defaultQU"`
	DefaultQueryName   string `json:"defaultQueryName"`
	DefaultQueryType   string `json:"defaultQueryType"`
	DefaultServiceType string `json:"defaultServiceType"`
}

// DefaultSeedServices returns the three pre-seeded .local. services required by the spec.
func DefaultSeedServices() []ServiceRecord {
	return []ServiceRecord{
		{
			ID:           "svc-http",
			Enabled:      true,
			InstanceName: "protosim",
			ServiceType:  "_http._tcp",
			Domain:       "local.",
			Hostname:     "protosim.local.",
			Port:         8080,
			Priority:     0,
			Weight:       0,
			IPv4:         "192.168.1.100",
			IPv6:         "fe80::100",
			TXT:          []string{"path=/", "proto=protosim", "ver=1.0"},
			PtrTTL:       DefaultSharedTTL,
			SrvTTL:       DefaultHostTTL,
			TxtTTL:       DefaultSharedTTL,
			HostTTL:      DefaultHostTTL,
			Note:         "ProtoSim Web UI",
		},
		{
			ID:           "svc-ipp",
			Enabled:      true,
			InstanceName: "printer",
			ServiceType:  "_ipp._tcp",
			Domain:       "local.",
			Hostname:     "printer.local.",
			Port:         631,
			Priority:     0,
			Weight:       0,
			IPv4:         "192.168.1.101",
			IPv6:         "fe80::101",
			TXT:          []string{"txtvers=1", "ty=ProtoSim LaserJet", "rp=ipp/print", "pdl=application/pdf"},
			PtrTTL:       DefaultSharedTTL,
			SrvTTL:       DefaultHostTTL,
			TxtTTL:       DefaultSharedTTL,
			HostTTL:      DefaultHostTTL,
			Note:         "IPP Network Printer",
		},
		{
			ID:           "svc-modbus",
			Enabled:      true,
			InstanceName: "sensor",
			ServiceType:  "_modbus._tcp",
			Domain:       "local.",
			Hostname:     "sensor.local.",
			Port:         502,
			Priority:     0,
			Weight:       0,
			IPv4:         "192.168.1.102",
			IPv6:         "fe80::102",
			TXT:          []string{"unit=1", "model=TempSensor-M1", "loc=bay-a"},
			PtrTTL:       DefaultSharedTTL,
			SrvTTL:       DefaultHostTTL,
			TxtTTL:       DefaultSharedTTL,
			HostTTL:      DefaultHostTTL,
			Note:         "Modbus Field Sensor",
		},
	}
}

// DefaultServerConfig returns safe defaults tuned for reliable Windows/CI loopback testing.
// Set MulticastEnabled=true to join real LAN 224.0.0.251:5353.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		MulticastEnabled:    false,
		MulticastAddr:       MulticastIPv4,
		MulticastInterface:  "",
		AnnounceTarget:      "",
		AnnounceOnStart:     true,
		GoodbyeOnStop:       true,
		AnnounceIntervalSec: 0,
		KnownAnswerSuppress: true,
		CacheFlushUnique:    true,
		DefaultHostTTL:      DefaultHostTTL,
		DefaultSharedTTL:    DefaultSharedTTL,
		Services:            DefaultSeedServices(),
		CustomRecords:       []CustomRecord{},
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.MulticastAddr = strings.TrimSpace(c.MulticastAddr)
	if c.MulticastAddr == "" {
		c.MulticastAddr = MulticastIPv4
	}
	c.MulticastInterface = strings.TrimSpace(c.MulticastInterface)
	c.AnnounceTarget = strings.TrimSpace(c.AnnounceTarget)
	if c.AnnounceIntervalSec < 0 {
		c.AnnounceIntervalSec = 0
	} else if c.AnnounceIntervalSec > 3600 {
		c.AnnounceIntervalSec = 3600
	}
	if c.DefaultHostTTL == 0 {
		c.DefaultHostTTL = DefaultHostTTL
	}
	if c.DefaultSharedTTL == 0 {
		c.DefaultSharedTTL = DefaultSharedTTL
	}
	if c.Services == nil {
		c.Services = DefaultSeedServices()
	}
	for i := range c.Services {
		if strings.TrimSpace(c.Services[i].ID) == "" {
			c.Services[i].ID = fmt.Sprintf("svc-%d", i+1)
		}
		if s, err := normalizeService(c.Services[i], c.DefaultHostTTL, c.DefaultSharedTTL); err == nil {
			c.Services[i] = s
		}
	}
	if c.CustomRecords == nil {
		c.CustomRecords = []CustomRecord{}
	}
	for i := range c.CustomRecords {
		if strings.TrimSpace(c.CustomRecords[i].ID) == "" {
			c.CustomRecords[i].ID = fmt.Sprintf("rec-%d", i+1)
		}
		if r, err := normalizeCustomRecord(c.CustomRecords[i], c.DefaultHostTTL); err == nil {
			c.CustomRecords[i] = r
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func normalizeService(s ServiceRecord, hostTTL, sharedTTL uint32) (ServiceRecord, error) {
	s.InstanceName = strings.Trim(strings.TrimSpace(s.InstanceName), ".")
	if s.InstanceName == "" {
		return s, errors.New(core.Tr("服务实例名不能为空", "Service instance name cannot be empty"))
	}
	s.ServiceType = strings.Trim(strings.TrimSpace(s.ServiceType), ".")
	if s.ServiceType == "" {
		return s, errors.New(core.Tr("服务类型不能为空（例如 _http._tcp）", "Service type cannot be empty (e.g. _http._tcp)"))
	}
	if strings.TrimSpace(s.Domain) == "" {
		s.Domain = "local."
	} else {
		s.Domain = dns.NormalizeDomainName(s.Domain)
	}
	s.Hostname = s.HostFQDN()
	if s.Port == 0 {
		return s, errors.New(core.Tr("服务端口必须大于 0", "Service port must be greater than 0"))
	}
	s.IPv4 = strings.TrimSpace(s.IPv4)
	if s.IPv4 != "" {
		ip := net.ParseIP(s.IPv4).To4()
		if ip == nil {
			return s, fmt.Errorf(core.Tr("无效的 IPv4 地址: %s", "Invalid IPv4 address: %s"), s.IPv4)
		}
		s.IPv4 = ip.String()
	}
	s.IPv6 = strings.TrimSpace(s.IPv6)
	if s.IPv6 != "" {
		ip := net.ParseIP(s.IPv6)
		if ip == nil || ip.To16() == nil {
			return s, fmt.Errorf(core.Tr("无效的 IPv6 地址: %s", "Invalid IPv6 address: %s"), s.IPv6)
		}
		s.IPv6 = ip.String()
	}
	if s.TXT == nil {
		s.TXT = []string{}
	} else {
		cleaned := make([]string, 0, len(s.TXT))
		for _, item := range s.TXT {
			if t := strings.TrimSpace(item); t != "" {
				cleaned = append(cleaned, t)
			}
		}
		s.TXT = cleaned
	}
	if s.PtrTTL == 0 {
		s.PtrTTL = sharedTTL
	}
	if s.TxtTTL == 0 {
		s.TxtTTL = sharedTTL
	}
	if s.SrvTTL == 0 {
		s.SrvTTL = hostTTL
	}
	if s.HostTTL == 0 {
		s.HostTTL = hostTTL
	}
	return s, nil
}

func normalizeCustomRecord(r CustomRecord, defaultTTL uint32) (CustomRecord, error) {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return r, errors.New(core.Tr("记录域名不能为空", "Record name cannot be empty"))
	}
	r.Name = dns.NormalizeDomainName(r.Name)
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	if r.Type == "" {
		r.Type = "A"
	}
	if _, err := dns.ParseType(r.Type); err != nil {
		return r, err
	}
	r.Value = strings.TrimSpace(r.Value)
	if r.Value == "" {
		return r, errors.New(core.Tr("记录值不能为空", "Record value cannot be empty"))
	}
	switch r.Type {
	case "A":
		ip := net.ParseIP(r.Value).To4()
		if ip == nil {
			return r, fmt.Errorf(core.Tr("A 记录需要有效 IPv4 地址: %s", "A record requires a valid IPv4 address: %s"), r.Value)
		}
		r.Value = ip.String()
	case "AAAA":
		ip := net.ParseIP(r.Value)
		if ip == nil || ip.To16() == nil {
			return r, fmt.Errorf(core.Tr("AAAA 记录需要有效 IPv6 地址: %s", "AAAA record requires a valid IPv6 address: %s"), r.Value)
		}
		r.Value = ip.String()
	case "PTR":
		r.Value = dns.NormalizeDomainName(r.Value)
	}
	if r.TTL == 0 {
		r.TTL = defaultTTL
	}
	return r, nil
}

// DefaultClientConfig returns safe defaults tuned for reliable Windows/CI loopback testing.
// Set MulticastEnabled=true to browse real LAN 224.0.0.251:5353.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:               "127.0.0.1",
		Port:               DefaultPort,
		MulticastEnabled:   false,
		MulticastAddr:      MulticastIPv4,
		MulticastInterface: "",
		LocalBindHost:      "127.0.0.1",
		TimeoutMs:          1500,
		DefaultQU:          false,
		DefaultQueryName:   "protosim.local.",
		DefaultQueryType:   "A",
		DefaultServiceType: "_http._tcp.local.",
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.MulticastAddr = strings.TrimSpace(c.MulticastAddr)
	if c.MulticastAddr == "" {
		c.MulticastAddr = MulticastIPv4
	}
	c.MulticastInterface = strings.TrimSpace(c.MulticastInterface)
	c.LocalBindHost = strings.TrimSpace(c.LocalBindHost)
	if c.LocalBindHost == "" {
		c.LocalBindHost = "127.0.0.1"
	}
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 200
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
	c.DefaultQueryName = strings.TrimSpace(c.DefaultQueryName)
	if c.DefaultQueryName == "" {
		c.DefaultQueryName = "protosim.local."
	}
	c.DefaultQueryType = strings.ToUpper(strings.TrimSpace(c.DefaultQueryType))
	if c.DefaultQueryType == "" {
		c.DefaultQueryType = "A"
	}
	c.DefaultServiceType = strings.TrimSpace(c.DefaultServiceType)
	if c.DefaultServiceType == "" {
		c.DefaultServiceType = "_http._tcp.local."
	}
}
