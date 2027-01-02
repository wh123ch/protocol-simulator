package rdns

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"protosim/core"
	"protosim/protocols/dns"
)

// ReverseZone defines an authoritative reverse DNS zone (in-addr.arpa. / ip6.arpa. / RFC 2317 child).
type ReverseZone struct {
	Origin        string   `json:"origin"`
	CIDR          string   `json:"cidr"`
	MName         string   `json:"mname"`
	RName         string   `json:"rname"`
	Serial        uint32   `json:"serial"`
	Refresh       uint32   `json:"refresh"`
	Retry         uint32   `json:"retry"`
	Expire        uint32   `json:"expire"`
	Minimum       uint32   `json:"minimum"`
	DefaultTTL    uint32   `json:"defaultTTL"`
	NS            []string `json:"ns"`
	IsClassless   bool     `json:"isClassless"`
	ParentOrigin  string   `json:"parentOrigin"`
	NegativeRCode string   `json:"negativeRCode"`
}

// PTREntry maps an IP address (or classless reverse name) to a canonical PTR hostname.
type PTREntry struct {
	ID          string `json:"id"`
	Zone        string `json:"zone"`
	IP          string `json:"ip"`
	ReverseName string `json:"reverseName"`
	Target      string `json:"target"`
	TTL         uint32 `json:"ttl"`
	Enabled     bool   `json:"enabled"`
	Note        string `json:"note"`
}

// DelegationEntry configures an RFC 2317 classless /25../31 IN-ADDR.ARPA delegation.
type DelegationEntry struct {
	ID           string   `json:"id"`
	CIDR         string   `json:"cidr"`
	ParentOrigin string   `json:"parentOrigin"`
	ChildOrigin  string   `json:"childOrigin"`
	Separator    string   `json:"separator"` // "/" (RFC 2317 §4) or "-" (conservative)
	TargetNS     []string `json:"targetNS"`
	TTL          uint32   `json:"ttl"`
	FollowCNAME  bool     `json:"followCNAME"` // true = co-located RFC 2317 §5.1 (CNAME + PTR)
	Enabled      bool     `json:"enabled"`
	Note         string   `json:"note"`
}

// ForwardEntry stores an embedded A/AAAA record so FCrDNS verification works locally out of the box.
type ForwardEntry struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Type     string `json:"type"` // "A" | "AAAA"
	IP       string `json:"ip"`
	TTL      uint32 `json:"ttl"`
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note"`
}

// ServerConfig configures the standalone rDNS server.
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`
	Transport          string                `json:"transport"` // "udp" | "tcp" | "both"
	DefaultTTL         uint32                `json:"defaultTTL"`
	MaxUDPPayload      uint16                `json:"maxUDPPayload"`
	ForceTruncate      bool                  `json:"forceTruncate"`
	Authoritative      bool                  `json:"authoritative"`
	RecursionAvailable bool                  `json:"recursionAvailable"`
	DefaultRCode       string                `json:"defaultRCode"` // REFUSED | NXDOMAIN | SERVFAIL
	ServeForwardFCrDNS bool                  `json:"serveForwardFCrDNS"`
	Zones              []ReverseZone         `json:"zones"`
	PTRRecords         []PTREntry            `json:"ptrRecords"`
	Delegations        []DelegationEntry     `json:"delegations"`
	ForwardRecords     []ForwardEntry        `json:"forwardRecords"`
	Governance         core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the standalone rDNS client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "udp" | "tcp"
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	UseEDNS0            bool   `json:"useEdns0"`
	EDNSPayloadSize     uint16 `json:"ednsPayloadSize"`
	RecursionDesired    bool   `json:"recursionDesired"`
	AutoFallbackTCP     bool   `json:"autoFallbackTcp"`
	ForwardHost         string `json:"forwardHost"` // optional external forward DNS host for FCrDNS
	ForwardPort         int    `json:"forwardPort"` // optional external forward DNS port (0 = same as Port)
	DefaultIP           string `json:"defaultIP"`
}

// DefaultSeedData returns realistic IPv4/IPv6 reverse zones, RFC 2317 /26 delegation,
// PTR entries, and matching embedded forward records (plus one FCrDNS mismatch demo).
func DefaultSeedData() ([]ReverseZone, []PTREntry, []DelegationEntry, []ForwardEntry) {
	v4Web, _ := dns.FormatReverseIPv4("192.168.1.10")
	v4Mail, _ := dns.FormatReverseIPv4("192.168.1.20")
	v4Mismatch, _ := dns.FormatReverseIPv4("192.168.1.99")
	v4GW, _ := dns.FormatReverseIPv4("10.0.0.1")
	v6App, _ := dns.FormatReverseIPv6("2001:db8::10")

	zones := []ReverseZone{
		{
			Origin:     "1.168.192.in-addr.arpa.",
			CIDR:       "192.168.1.0/24",
			MName:      "ns1.example.local.",
			RName:      "admin.example.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
			NS:         []string{"ns1.example.local."},
		},
		{
			Origin:     "0.0.10.in-addr.arpa.",
			CIDR:       "10.0.0.0/24",
			MName:      "ns1.corp.local.",
			RName:      "admin.corp.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
			NS:         []string{"ns1.corp.local."},
		},
		{
			Origin:     "2.0.192.in-addr.arpa.",
			CIDR:       "192.0.2.0/24",
			MName:      "ns1.example.local.",
			RName:      "admin.example.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
			NS:         []string{"ns1.example.local."},
		},
		{
			Origin:       "128/26.2.0.192.in-addr.arpa.",
			CIDR:         "192.0.2.128/26",
			MName:        "ns1.sub.example.local.",
			RName:        "admin.sub.example.local.",
			Serial:       2027010101,
			Refresh:      3600,
			Retry:        600,
			Expire:       604800,
			Minimum:      300,
			DefaultTTL:   300,
			NS:           []string{"ns1.sub.example.local."},
			IsClassless:  true,
			ParentOrigin: "2.0.192.in-addr.arpa.",
		},
		{
			Origin:     "8.b.d.0.1.0.0.2.ip6.arpa.",
			CIDR:       "2001:db8::/32",
			MName:      "ns1.example.local.",
			RName:      "admin.example.local.",
			Serial:     2027010101,
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			Minimum:    300,
			DefaultTTL: 300,
			NS:         []string{"ns1.example.local."},
		},
	}

	ptrs := []PTREntry{
		{ID: "ptr-1", Zone: "1.168.192.in-addr.arpa.", IP: "192.168.1.10", ReverseName: v4Web, Target: "web.example.local.", TTL: 300, Enabled: true, Note: "Web server"},
		{ID: "ptr-2", Zone: "1.168.192.in-addr.arpa.", IP: "192.168.1.20", ReverseName: v4Mail, Target: "mail.example.local.", TTL: 300, Enabled: true, Note: "Mail server"},
		{ID: "ptr-3", Zone: "0.0.10.in-addr.arpa.", IP: "10.0.0.1", ReverseName: v4GW, Target: "gw.corp.local.", TTL: 300, Enabled: true, Note: "Core gateway"},
		{ID: "ptr-4", Zone: "8.b.d.0.1.0.0.2.ip6.arpa.", IP: "2001:db8::10", ReverseName: v6App, Target: "app6.example.local.", TTL: 300, Enabled: true, Note: "IPv6 app host"},
		{ID: "ptr-5", Zone: "128/26.2.0.192.in-addr.arpa.", IP: "192.0.2.129", ReverseName: "129.128/26.2.0.192.in-addr.arpa.", Target: "host1.sub.example.local.", TTL: 300, Enabled: true, Note: "RFC 2317 /26 demo"},
		{ID: "ptr-6", Zone: "1.168.192.in-addr.arpa.", IP: "192.168.1.99", ReverseName: v4Mismatch, Target: "mismatch.example.local.", TTL: 300, Enabled: true, Note: "FCrDNS mismatch demo"},
	}

	delegations := []DelegationEntry{
		{
			ID:           "del-1",
			CIDR:         "192.0.2.128/26",
			ParentOrigin: "2.0.192.in-addr.arpa.",
			ChildOrigin:  "128/26.2.0.192.in-addr.arpa.",
			Separator:    "/",
			TargetNS:     []string{"ns1.sub.example.local."},
			TTL:          300,
			FollowCNAME:  true,
			Enabled:      true,
			Note:         "RFC 2317 /26 classless demo",
		},
	}

	forwards := []ForwardEntry{
		{ID: "fwd-1", Hostname: "web.example.local.", Type: "A", IP: "192.168.1.10", TTL: 300, Enabled: true, Note: "FCrDNS PASS"},
		{ID: "fwd-2", Hostname: "mail.example.local.", Type: "A", IP: "192.168.1.20", TTL: 300, Enabled: true, Note: "FCrDNS PASS"},
		{ID: "fwd-3", Hostname: "gw.corp.local.", Type: "A", IP: "10.0.0.1", TTL: 300, Enabled: true, Note: "FCrDNS PASS"},
		{ID: "fwd-4", Hostname: "app6.example.local.", Type: "AAAA", IP: "2001:db8::10", TTL: 300, Enabled: true, Note: "FCrDNS PASS (IPv6)"},
		{ID: "fwd-5", Hostname: "host1.sub.example.local.", Type: "A", IP: "192.0.2.129", TTL: 300, Enabled: true, Note: "FCrDNS PASS (RFC 2317)"},
		{ID: "fwd-6", Hostname: "mismatch.example.local.", Type: "A", IP: "192.168.1.250", TTL: 300, Enabled: true, Note: "Intentional mismatch"},
	}

	return zones, ptrs, delegations, forwards
}

func DefaultServerConfig() ServerConfig {
	zones, ptrs, dels, fwds := DefaultSeedData()
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Transport:          "both",
		DefaultTTL:         dns.DefaultRecordTTL,
		MaxUDPPayload:      dns.MaxUDPPayloadStd,
		ForceTruncate:      false,
		Authoritative:      true,
		RecursionAvailable: false,
		DefaultRCode:       "REFUSED",
		ServeForwardFCrDNS: true,
		Zones:              zones,
		PTRRecords:         ptrs,
		Delegations:        dels,
		ForwardRecords:     fwds,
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
	if c.DefaultTTL == 0 {
		c.DefaultTTL = dns.DefaultRecordTTL
	}
	if c.MaxUDPPayload < dns.MaxUDPPayloadStd {
		c.MaxUDPPayload = dns.MaxUDPPayloadStd
	} else if c.MaxUDPPayload > dns.MaxEDNSPayload {
		c.MaxUDPPayload = dns.MaxEDNSPayload
	}
	switch strings.ToUpper(strings.TrimSpace(c.DefaultRCode)) {
	case "REFUSED", "NXDOMAIN", "SERVFAIL":
		c.DefaultRCode = strings.ToUpper(strings.TrimSpace(c.DefaultRCode))
	default:
		c.DefaultRCode = "REFUSED"
	}
	if len(c.Zones) == 0 && len(c.PTRRecords) == 0 && len(c.Delegations) == 0 && len(c.ForwardRecords) == 0 {
		c.Zones, c.PTRRecords, c.Delegations, c.ForwardRecords = DefaultSeedData()
	}
	for i := range c.Zones {
		c.Zones[i] = normalizeZone(c.Zones[i], c.DefaultTTL)
	}
	for i := range c.PTRRecords {
		if strings.TrimSpace(c.PTRRecords[i].ID) == "" {
			c.PTRRecords[i].ID = fmt.Sprintf("ptr-%d", i+1)
		}
		if p, err := normalizePTR(c.PTRRecords[i], c.DefaultTTL); err == nil {
			c.PTRRecords[i] = p
		}
	}
	for i := range c.Delegations {
		if strings.TrimSpace(c.Delegations[i].ID) == "" {
			c.Delegations[i].ID = fmt.Sprintf("del-%d", i+1)
		}
		if d, err := normalizeDelegation(c.Delegations[i], c.DefaultTTL); err == nil {
			c.Delegations[i] = d
		}
	}
	for i := range c.ForwardRecords {
		if strings.TrimSpace(c.ForwardRecords[i].ID) == "" {
			c.ForwardRecords[i].ID = fmt.Sprintf("fwd-%d", i+1)
		}
		if f, err := normalizeForward(c.ForwardRecords[i], c.DefaultTTL); err == nil {
			c.ForwardRecords[i] = f
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) usesUDP() bool { return c.Transport == "udp" || c.Transport == "both" }
func (c ServerConfig) usesTCP() bool { return c.Transport == "tcp" || c.Transport == "both" }

func (c ServerConfig) defaultOutsideRCode() uint8 {
	if rc, ok := dns.ParseRCode(c.DefaultRCode); ok {
		return rc
	}
	return dns.RCodeRefused
}

func normalizeZone(z ReverseZone, defaultTTL uint32) ReverseZone {
	if strings.TrimSpace(z.Origin) == "" && strings.TrimSpace(z.CIDR) != "" {
		if orig, isCls, err := ParseReverseZoneForCIDR(z.CIDR, "/"); err == nil {
			z.Origin = orig
			z.IsClassless = isCls
		}
	}
	z.Origin = dns.NormalizeDomainName(z.Origin)
	if z.MName == "" {
		z.MName = "ns1.example.local."
	} else {
		z.MName = dns.NormalizeDomainName(z.MName)
	}
	if z.RName == "" {
		z.RName = "admin.example.local."
	} else {
		z.RName = dns.NormalizeDomainName(z.RName)
	}
	if z.Serial == 0 {
		z.Serial = 2027010101
	}
	if z.Refresh == 0 {
		z.Refresh = 3600
	}
	if z.Retry == 0 {
		z.Retry = 600
	}
	if z.Expire == 0 {
		z.Expire = 604800
	}
	if z.Minimum == 0 {
		z.Minimum = 300
	}
	if z.DefaultTTL == 0 {
		z.DefaultTTL = defaultTTL
	}
	if len(z.NS) == 0 {
		z.NS = []string{z.MName}
	} else {
		nsList := make([]string, 0, len(z.NS))
		for _, ns := range z.NS {
			if s := strings.TrimSpace(ns); s != "" {
				nsList = append(nsList, dns.NormalizeDomainName(s))
			}
		}
		if len(nsList) == 0 {
			nsList = []string{z.MName}
		}
		z.NS = nsList
	}
	if z.ParentOrigin != "" {
		z.ParentOrigin = dns.NormalizeDomainName(z.ParentOrigin)
	}
	z.NegativeRCode = strings.ToUpper(strings.TrimSpace(z.NegativeRCode))
	return z
}

func normalizePTR(p PTREntry, defaultTTL uint32) (PTREntry, error) {
	p.IP = strings.TrimSpace(p.IP)
	p.ReverseName = strings.TrimSpace(p.ReverseName)
	p.Target = strings.TrimSpace(p.Target)
	if p.Target == "" {
		return p, errors.New(core.Tr("PTR 目标主机名不能为空", "PTR target hostname cannot be empty"))
	}
	p.Target = dns.NormalizeDomainName(p.Target)
	if p.IP == "" && p.ReverseName == "" {
		return p, errors.New(core.Tr("IP 地址与反向域名不能同时为空", "IP address and reverse name cannot both be empty"))
	}
	if p.IP != "" {
		rev, _, err := FormatReverseIP(p.IP)
		if err != nil {
			return p, err
		}
		// Keep explicit RFC 2317 child reverseName if provided and valid; else compute standard name.
		if p.ReverseName == "" {
			p.ReverseName = rev
		} else {
			p.ReverseName = dns.NormalizeDomainName(p.ReverseName)
		}
		ip := net.ParseIP(p.IP)
		if !strings.Contains(p.IP, ":") && ip.To4() != nil {
			p.IP = ip.To4().String()
		} else {
			p.IP = ip.To16().String()
		}
	} else {
		p.ReverseName = dns.NormalizeDomainName(p.ReverseName)
		if parsed, _, _, ok := ParseReverseIP(p.ReverseName); ok {
			p.IP = parsed
		}
	}
	if p.Zone != "" {
		p.Zone = dns.NormalizeDomainName(p.Zone)
	} else if parsed, _, cls, ok := ParseReverseIP(p.ReverseName); ok && cls {
		parts := strings.SplitN(p.ReverseName, ".", 2)
		if len(parts) == 2 {
			p.Zone = parts[1]
		}
	} else if p.IP != "" {
		p.Zone = DefaultZoneOriginForIP(p.IP)
		_ = parsed
	}
	if p.TTL == 0 {
		p.TTL = defaultTTL
	}
	return p, nil
}

func normalizeDelegation(d DelegationEntry, defaultTTL uint32) (DelegationEntry, error) {
	d.CIDR = strings.TrimSpace(d.CIDR)
	d.Separator = normalizeSeparator(d.Separator)
	parent, child, _, err := ComputeDelegationNames(d.CIDR, d.Separator)
	if err != nil {
		return d, err
	}
	d.ParentOrigin = parent
	if strings.TrimSpace(d.ChildOrigin) == "" {
		d.ChildOrigin = child
	} else {
		d.ChildOrigin = dns.NormalizeDomainName(d.ChildOrigin)
	}
	nsList := make([]string, 0, len(d.TargetNS))
	for _, ns := range d.TargetNS {
		if s := strings.TrimSpace(ns); s != "" {
			nsList = append(nsList, dns.NormalizeDomainName(s))
		}
	}
	if len(nsList) == 0 {
		nsList = []string{"ns1.sub.example.local."}
	}
	d.TargetNS = nsList
	if d.TTL == 0 {
		d.TTL = defaultTTL
	}
	return d, nil
}

func normalizeForward(f ForwardEntry, defaultTTL uint32) (ForwardEntry, error) {
	f.Hostname = strings.TrimSpace(f.Hostname)
	if f.Hostname == "" {
		return f, errors.New(core.Tr("正向主机名不能为空", "Forward hostname cannot be empty"))
	}
	f.Hostname = dns.NormalizeDomainName(f.Hostname)
	f.IP = strings.TrimSpace(f.IP)
	ip := net.ParseIP(f.IP)
	if ip == nil {
		return f, fmt.Errorf(core.Tr("无效的正向记录 IP: %s", "Invalid forward record IP: %s"), f.IP)
	}
	f.Type = strings.ToUpper(strings.TrimSpace(f.Type))
	if f.Type == "" {
		if !strings.Contains(f.IP, ":") && ip.To4() != nil {
			f.Type = "A"
		} else {
			f.Type = "AAAA"
		}
	}
	switch f.Type {
	case "A":
		if strings.Contains(f.IP, ":") || ip.To4() == nil {
			return f, fmt.Errorf(core.Tr("A 记录需要 IPv4 地址: %s", "A record requires an IPv4 address: %s"), f.IP)
		}
		f.IP = ip.To4().String()
	case "AAAA":
		f.IP = ip.To16().String()
	default:
		return f, fmt.Errorf(core.Tr("正向记录仅支持 A 或 AAAA，当前为 %s", "Forward record supports only A or AAAA, got %s"), f.Type)
	}
	if f.TTL == 0 {
		f.TTL = defaultTTL
	}
	return f, nil
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "udp",
		TimeoutMs:           3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		UseEDNS0:            true,
		EDNSPayloadSize:     dns.DefaultEDNSPayld,
		RecursionDesired:    true,
		AutoFallbackTCP:     true,
		ForwardHost:         "",
		ForwardPort:         0,
		DefaultIP:           "192.168.1.10",
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "udp", "tcp":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "udp"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 200
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.EDNSPayloadSize < dns.MaxUDPPayloadStd {
		c.EDNSPayloadSize = dns.DefaultEDNSPayld
	} else if c.EDNSPayloadSize > dns.MaxEDNSPayload {
		c.EDNSPayloadSize = dns.MaxEDNSPayload
	}
	c.ForwardHost = strings.TrimSpace(c.ForwardHost)
	if c.ForwardPort < 0 || c.ForwardPort > 65535 {
		c.ForwardPort = 0
	}
	if strings.TrimSpace(c.DefaultIP) == "" {
		c.DefaultIP = "192.168.1.10"
	}
}
