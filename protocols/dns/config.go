package dns

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

// ZoneConfig defines an authoritative DNS zone and its SOA defaults.
type ZoneConfig struct {
	Origin        string `json:"origin"`
	MName         string `json:"mname"`
	RName         string `json:"rname"`
	Serial        uint32 `json:"serial"`
	Refresh       uint32 `json:"refresh"`
	Retry         uint32 `json:"retry"`
	Expire        uint32 `json:"expire"`
	Minimum       uint32 `json:"minimum"`
	DefaultTTL    uint32 `json:"defaultTTL"`
	NegativeRCode string `json:"negativeRCode"` // "", "NXDOMAIN", "SERVFAIL", "REFUSED", "NOERROR"
}

// DNSRecord defines a single editable resource record in the authoritative store.
type DNSRecord struct {
	ID       string `json:"id"`
	Zone     string `json:"zone"`
	Name     string `json:"name"`
	Type     string `json:"type"`     // A, AAAA, CNAME, NS, SOA, PTR, MX, TXT, SRV
	Class    string `json:"class"`    // IN (default)
	TTL      uint32 `json:"ttl"`      // 0 = zone defaultTTL
	Value    string `json:"value"`    // IP, target domain, TXT content, or SOA summary
	Priority uint16 `json:"priority"` // MX preference / SRV priority
	Weight   uint16 `json:"weight"`   // SRV weight
	Port     uint16 `json:"port"`     // SRV port
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note"`
}

// ServerConfig configures the authoritative DNS server (UDP/TCP + optional DoT).
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`
	Transport          string                `json:"transport"` // "udp" | "tcp" | "both"
	EnableDoT          bool                  `json:"enableDoT"`
	DoTPort            int                   `json:"dotPort"`
	CertFile           string                `json:"certFile"`
	KeyFile            string                `json:"keyFile"`
	DefaultTTL         uint32                `json:"defaultTTL"`
	MaxUDPPayload      uint16                `json:"maxUDPPayload"` // 512..4096
	ForceTruncate      bool                  `json:"forceTruncate"`
	Authoritative      bool                  `json:"authoritative"`
	RecursionAvailable bool                  `json:"recursionAvailable"`
	DefaultRCode       string                `json:"defaultRCode"` // outside-zone fallback: REFUSED | NXDOMAIN | SERVFAIL
	Zones              []ZoneConfig          `json:"zones"`
	Records            []DNSRecord           `json:"records"`
	Governance         core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the DNS client (UDP / TCP / DoT).
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "udp" | "tcp" | "dot"
	TimeoutMs           int    `json:"timeoutMs"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	UseEDNS0            bool   `json:"useEdns0"`
	EDNSPayloadSize     uint16 `json:"ednsPayloadSize"`
	RecursionDesired    bool   `json:"recursionDesired"`
	AutoFallbackTCP     bool   `json:"autoFallbackTcp"`
	PollEnabled         bool   `json:"pollEnabled"`
	PollIntervalMs      int    `json:"pollIntervalMs"`
	DefaultName         string `json:"defaultName"`
	DefaultType         string `json:"defaultType"`
	DefaultClass        string `json:"defaultClass"`
}

// DefaultSeedZones returns realistic example authoritative zones (forward + IPv4/IPv6 reverse).
func DefaultSeedZones() ([]ZoneConfig, []DNSRecord) {
	v6Ptr, _ := FormatReverseIPv6("2001:db8::100")
	zones := []ZoneConfig{
		{
			Origin:     "example.local.",
			MName:      "ns1.example.local.",
			RName:      "admin.example.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
		},
		{
			Origin:     "1.168.192.in-addr.arpa.",
			MName:      "ns1.example.local.",
			RName:      "admin.example.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
		},
		{
			Origin:     "8.b.d.0.1.0.0.2.ip6.arpa.",
			MName:      "ns1.example.local.",
			RName:      "admin.example.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
		},
	}
	records := []DNSRecord{
		{ID: "rr-1", Zone: "example.local.", Name: "example.local.", Type: "NS", Class: "IN", TTL: 3600, Value: "ns1.example.local.", Enabled: true, Note: "Authoritative NS"},
		{ID: "rr-2", Zone: "example.local.", Name: "ns1.example.local.", Type: "A", Class: "IN", TTL: 3600, Value: "192.168.1.10", Enabled: true, Note: "NS IPv4 glue"},
		{ID: "rr-3", Zone: "example.local.", Name: "ns1.example.local.", Type: "AAAA", Class: "IN", TTL: 3600, Value: "2001:db8::10", Enabled: true, Note: "NS IPv6 glue"},
		{ID: "rr-4", Zone: "example.local.", Name: "example.local.", Type: "A", Class: "IN", TTL: 300, Value: "192.168.1.100", Enabled: true, Note: "Primary IPv4"},
		{ID: "rr-5", Zone: "example.local.", Name: "example.local.", Type: "AAAA", Class: "IN", TTL: 300, Value: "2001:db8::100", Enabled: true, Note: "Primary IPv6"},
		{ID: "rr-6", Zone: "example.local.", Name: "www.example.local.", Type: "CNAME", Class: "IN", TTL: 300, Value: "example.local.", Enabled: true, Note: "Web alias"},
		{ID: "rr-7", Zone: "example.local.", Name: "web.example.local.", Type: "A", Class: "IN", TTL: 300, Value: "192.168.1.101", Enabled: true, Note: "Web host"},
		{ID: "rr-8", Zone: "example.local.", Name: "web.example.local.", Type: "AAAA", Class: "IN", TTL: 300, Value: "2001:db8::101", Enabled: true, Note: "Web host IPv6"},
		{ID: "rr-9", Zone: "example.local.", Name: "example.local.", Type: "MX", Class: "IN", TTL: 600, Priority: 10, Value: "mail.example.local.", Enabled: true, Note: "Mail exchanger"},
		{ID: "rr-10", Zone: "example.local.", Name: "mail.example.local.", Type: "A", Class: "IN", TTL: 600, Value: "192.168.1.25", Enabled: true, Note: "Mail server"},
		{ID: "rr-11", Zone: "example.local.", Name: "example.local.", Type: "TXT", Class: "IN", TTL: 300, Value: "v=spf1 mx ~all", Enabled: true, Note: "SPF policy"},
		{ID: "rr-12", Zone: "example.local.", Name: "_sip._tcp.example.local.", Type: "SRV", Class: "IN", TTL: 300, Priority: 10, Weight: 60, Port: 5060, Value: "sip.example.local.", Enabled: true, Note: "SIP service"},
		{ID: "rr-13", Zone: "example.local.", Name: "sip.example.local.", Type: "A", Class: "IN", TTL: 300, Value: "192.168.1.50", Enabled: true, Note: "SIP server"},
		{ID: "rr-14", Zone: "example.local.", Name: "*.app.example.local.", Type: "A", Class: "IN", TTL: 180, Value: "192.168.1.200", Enabled: true, Note: "Wildcard app"},
		{ID: "rr-15", Zone: "1.168.192.in-addr.arpa.", Name: "100.1.168.192.in-addr.arpa.", Type: "PTR", Class: "IN", TTL: 300, Value: "example.local.", Enabled: true, Note: "Reverse IPv4"},
		{ID: "rr-16", Zone: "1.168.192.in-addr.arpa.", Name: "10.1.168.192.in-addr.arpa.", Type: "PTR", Class: "IN", TTL: 300, Value: "ns1.example.local.", Enabled: true, Note: "Reverse NS IPv4"},
		{ID: "rr-17", Zone: "8.b.d.0.1.0.0.2.ip6.arpa.", Name: v6Ptr, Type: "PTR", Class: "IN", TTL: 300, Value: "example.local.", Enabled: true, Note: "Reverse IPv6"},
	}
	return zones, records
}

func DefaultServerConfig() ServerConfig {
	zones, recs := DefaultSeedZones()
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Transport:          "both",
		EnableDoT:          false,
		DoTPort:            DefaultDoTPort,
		DefaultTTL:         DefaultRecordTTL,
		MaxUDPPayload:      MaxUDPPayloadStd,
		ForceTruncate:      false,
		Authoritative:      true,
		RecursionAvailable: false,
		DefaultRCode:       "REFUSED",
		Zones:              zones,
		Records:            recs,
		Governance:         core.DefaultGovernanceConfig(),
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
	case "udp", "tcp", "both":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "both"
	}
	if c.DoTPort <= 0 || c.DoTPort > 65535 {
		c.DoTPort = DefaultDoTPort
	}
	if c.DefaultTTL == 0 {
		c.DefaultTTL = DefaultRecordTTL
	}
	if c.MaxUDPPayload < MaxUDPPayloadStd {
		c.MaxUDPPayload = MaxUDPPayloadStd
	} else if c.MaxUDPPayload > MaxEDNSPayload {
		c.MaxUDPPayload = MaxEDNSPayload
	}
	rc := strings.ToUpper(strings.TrimSpace(c.DefaultRCode))
	switch rc {
	case "REFUSED", "NXDOMAIN", "SERVFAIL":
		c.DefaultRCode = rc
	default:
		c.DefaultRCode = "REFUSED"
	}
	if len(c.Zones) == 0 && len(c.Records) == 0 {
		c.Zones, c.Records = DefaultSeedZones()
	}
	for i := range c.Zones {
		c.Zones[i].Origin = NormalizeDomainName(c.Zones[i].Origin)
		if c.Zones[i].MName == "" {
			c.Zones[i].MName = "ns1." + strings.TrimPrefix(c.Zones[i].Origin, ".")
		} else {
			c.Zones[i].MName = NormalizeDomainName(c.Zones[i].MName)
		}
		if c.Zones[i].RName == "" {
			c.Zones[i].RName = "admin." + strings.TrimPrefix(c.Zones[i].Origin, ".")
		} else {
			c.Zones[i].RName = NormalizeDomainName(c.Zones[i].RName)
		}
		if c.Zones[i].Serial == 0 {
			c.Zones[i].Serial = 2027010101
		}
		if c.Zones[i].Refresh == 0 {
			c.Zones[i].Refresh = 3600
		}
		if c.Zones[i].Retry == 0 {
			c.Zones[i].Retry = 600
		}
		if c.Zones[i].Expire == 0 {
			c.Zones[i].Expire = 604800
		}
		if c.Zones[i].Minimum == 0 {
			c.Zones[i].Minimum = 300
		}
		if c.Zones[i].DefaultTTL == 0 {
			c.Zones[i].DefaultTTL = c.DefaultTTL
		}
		c.Zones[i].NegativeRCode = strings.ToUpper(strings.TrimSpace(c.Zones[i].NegativeRCode))
	}
	for i := range c.Records {
		if strings.TrimSpace(c.Records[i].ID) == "" {
			c.Records[i].ID = fmt.Sprintf("rr-%d", i+1)
		}
		c.Records[i].Name = NormalizeDomainName(c.Records[i].Name)
		c.Records[i].Zone = NormalizeDomainName(c.Records[i].Zone)
		c.Records[i].Type = strings.ToUpper(strings.TrimSpace(c.Records[i].Type))
		if c.Records[i].Type == "" {
			c.Records[i].Type = "A"
		}
		c.Records[i].Class = strings.ToUpper(strings.TrimSpace(c.Records[i].Class))
		if c.Records[i].Class == "" {
			c.Records[i].Class = "IN"
		}
		if c.Records[i].Type == "NS" || c.Records[i].Type == "CNAME" || c.Records[i].Type == "PTR" || c.Records[i].Type == "MX" || c.Records[i].Type == "SRV" {
			c.Records[i].Value = NormalizeDomainName(c.Records[i].Value)
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) usesUDP() bool { return c.Transport == "udp" || c.Transport == "both" }
func (c ServerConfig) usesTCP() bool { return c.Transport == "tcp" || c.Transport == "both" }

func (c ServerConfig) defaultOutsideRCode() uint8 {
	if rc, ok := ParseRCode(c.DefaultRCode); ok {
		return rc
	}
	return RCodeRefused
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "udp",
		TimeoutMs:           3000,
		InsecureSkipVerify:  true,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		UseEDNS0:            true,
		EDNSPayloadSize:     DefaultEDNSPayld,
		RecursionDesired:    true,
		AutoFallbackTCP:     false,
		PollEnabled:         false,
		PollIntervalMs:      3000,
		DefaultName:         "example.local",
		DefaultType:         "A",
		DefaultClass:        "IN",
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "udp", "tcp", "dot":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "udp"
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == "dot" {
			c.Port = DefaultDoTPort
		} else {
			c.Port = DefaultPort
		}
	}
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 200
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.EDNSPayloadSize < MaxUDPPayloadStd {
		c.EDNSPayloadSize = DefaultEDNSPayld
	} else if c.EDNSPayloadSize > MaxEDNSPayload {
		c.EDNSPayloadSize = MaxEDNSPayload
	}
	if c.PollIntervalMs < 200 {
		c.PollIntervalMs = 200
	} else if c.PollIntervalMs > 3600000 {
		c.PollIntervalMs = 3600000
	}
	if strings.TrimSpace(c.DefaultName) == "" {
		c.DefaultName = "example.local"
	}
	if strings.TrimSpace(c.DefaultType) == "" {
		c.DefaultType = "A"
	}
	if strings.TrimSpace(c.DefaultClass) == "" {
		c.DefaultClass = "IN"
	}
}

// ValidateRecord performs lightweight validation on a DNSRecord edited from UI or API.
func ValidateRecord(rec DNSRecord) error {
	t, err := ParseType(rec.Type)
	if err != nil {
		return err
	}
	if t == TypeOPT || t == TypeANY {
		return fmt.Errorf(core.Tr("不允许添加 %s 类型记录", "Cannot add %s record type"), TypeName(t))
	}
	if strings.TrimSpace(rec.Name) == "" {
		return errors.New(core.Tr("记录名称不能为空", "Record name cannot be empty"))
	}
	switch t {
	case TypeA:
		if ip := net.ParseIP(strings.TrimSpace(rec.Value)); ip == nil || ip.To4() == nil {
			return fmt.Errorf(core.Tr("无效的 IPv4 地址: %s", "Invalid IPv4 address: %s"), rec.Value)
		}
	case TypeAAAA:
		if ip := net.ParseIP(strings.TrimSpace(rec.Value)); ip == nil {
			return fmt.Errorf(core.Tr("无效的 IPv6 地址: %s", "Invalid IPv6 address: %s"), rec.Value)
		}
	case TypeNS, TypeCNAME, TypePTR, TypeMX, TypeSRV:
		if strings.TrimSpace(rec.Value) == "" {
			return fmt.Errorf(core.Tr("%s 记录目标域名不能为空", "%s record target cannot be empty"), TypeName(t))
		}
	}
	return nil
}
