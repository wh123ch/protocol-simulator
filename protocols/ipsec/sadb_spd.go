package ipsec

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// TunnelProfile defines one IPsec tunnel/peer configuration (used by both Server multi-peer & Client multi-tunnel).
type TunnelProfile struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	IKEVersion      string   `json:"ikeVersion"`      // "ikev2" | "ikev1"
	RemoteHost      string   `json:"remoteHost"`      // Client target host (Server: optional peer IP filter, "" = any)
	RemotePort      int      `json:"remotePort"`      // Default 500 (UDP) or 4500 (TCP)
	NATTPort        int      `json:"nattPort"`        // Default 4500
	Transport       string   `json:"transport"`       // "udp" | "tcp" (RFC 9329)
	ForceEncap      bool     `json:"forceEncap"`      // Force NAT-T UDP 4500 encapsulation
	LocalID         string   `json:"localId"`         // FQDN / IP / email
	RemoteID        string   `json:"remoteId"`        // Expected peer ID ("" = accept any matching PSK)
	PSK             string   `json:"psk"`             // Pre-Shared Key (UTF-8 / ASCII; no X.509 certs)
	Mode            string   `json:"mode"`            // "tunnel" | "transport"
	LocalTS         string   `json:"localTs"`         // CIDR or IP, e.g. "10.0.1.0/24"
	RemoteTS        string   `json:"remoteTs"`        // CIDR or IP, e.g. "10.0.2.0/24"
	EncrAlgs        []string `json:"encrAlgs"`        // Priority list, e.g. ["aes256-gcm16","aes128-cbc"]
	PRFAlgs         []string `json:"prfAlgs"`         // Priority list (IKEv2 PRF / IKEv1 Hash)
	IntegAlgs       []string `json:"integAlgs"`       // Priority list (non-AEAD / ESP / AH)
	KEGroups        []string `json:"keGroups"`        // Priority list (DH/ECP/X25519/ML-KEM)
	AddKE1          string   `json:"addke1"`          // Optional RFC 9370 ADDKE1 (e.g. "mlkem768")
	PFSGroup        string   `json:"pfsGroup"`        // Optional PFS DH group for Child SA / Quick Mode ("" = none)
	ESN             bool     `json:"esn"`             // RFC 4303 Extended Sequence Numbers (64-bit)
	IKELifetimeSec  int      `json:"ikeLifetimeSec"`  // Default 3600s
	ChildLifetimeS  int      `json:"childLifetimeSec"` // Default 1200s
	ChildLifetimeKB int64    `json:"childLifetimeKb"` // Default 0 (unlimited)
	DPDIntervalSec  int      `json:"dpdIntervalSec"`  // Default 30s (0 = disable)
	EnableFrag      bool     `json:"enableFrag"`      // RFC 7383 IKEv2 fragmentation
	FragSize        int      `json:"fragSize"`        // Default 576B
	EnableMobike    bool     `json:"enableMobike"`    // RFC 4555 MOBIKE
	EnablePPK       bool     `json:"enablePpk"`       // RFC 8784 PPK
	PPKID           string   `json:"ppkId"`           // PPK_ID_FIXED (compatible with strongSwan)
	PPK             string   `json:"ppk"`             // Post-quantum Preshared Key (>=32B recommended)
	PPKRequired     bool     `json:"ppkRequired"`     // Require PPK
	AutoReconnect   bool     `json:"autoReconnect"`
	ReconnectMs     int      `json:"reconnectIntervalMs"`
	AutoStart       bool     `json:"autoStart"`
	StrongSwanRekey bool     `json:"strongSwanRekey"` // Use old PRF for prf+ during IKE SA rekey (strongSwan keymat_v2.c)
	RequirePuzzle   bool     `json:"requirePuzzle"`   // Server-side RFC 8019 puzzle test switch
	PuzzleDiff      int      `json:"puzzleDifficulty"` // 8..20 bits (default 10 for fast simulator testing)
}

func DefaultTunnelProfile(id, name string) TunnelProfile {
	return TunnelProfile{
		ID:              id,
		Name:            name,
		Enabled:         true,
		IKEVersion:      "ikev2",
		RemoteHost:      "127.0.0.1",
		RemotePort:      DefaultIKEPort,
		NATTPort:        DefaultNATT,
		Transport:       "udp",
		ForceEncap:      false,
		LocalID:         "client@protosim.local",
		RemoteID:        "server@protosim.local",
		PSK:             "ProtoSim-IPsec-PSK-2026!",
		Mode:            "tunnel",
		LocalTS:         "10.10.1.0/24",
		RemoteTS:        "10.10.2.0/24",
		EncrAlgs:        []string{"aes256-gcm16", "aes128-gcm16", "chacha20poly1305", "aes256-cbc", "aes128-cbc"},
		PRFAlgs:         []string{"prf-sha2-256", "prf-sha2-384", "prf-sha2-512", "prf-sha1"},
		IntegAlgs:       []string{"hmac-sha2-256-128", "hmac-sha2-384-192", "hmac-sha1-96", "aes-xcbc-96"},
		KEGroups:        []string{"curve25519", "ecp256", "modp2048"},
		AddKE1:          "",
		PFSGroup:        "ecp256",
		ESN:             true,
		IKELifetimeSec:  3600,
		ChildLifetimeS:  1200,
		ChildLifetimeKB: 0,
		DPDIntervalSec:  30,
		EnableFrag:      true,
		FragSize:        576,
		EnableMobike:    true,
		EnablePPK:       false,
		PPKID:           "ppk-default-1",
		PPK:             "",
		PPKRequired:     false,
		AutoReconnect:   true,
		ReconnectMs:     3000,
		AutoStart:       false,
		StrongSwanRekey: false,
		RequirePuzzle:   false,
		PuzzleDiff:      10,
	}
}

func (p *TunnelProfile) Normalize(defaultID string) {
	if strings.TrimSpace(p.ID) == "" {
		p.ID = defaultID
	}
	if strings.TrimSpace(p.Name) == "" {
		p.Name = p.ID
	}
	v := strings.ToLower(strings.TrimSpace(p.IKEVersion))
	if v != "ikev1" {
		v = "ikev2"
	}
	p.IKEVersion = v
	tr := strings.ToLower(strings.TrimSpace(p.Transport))
	if tr != "tcp" {
		tr = "udp"
	}
	p.Transport = tr
	if p.RemotePort <= 0 || p.RemotePort > 65535 {
		if tr == "tcp" {
			p.RemotePort = DefaultTCPPort
		} else {
			p.RemotePort = DefaultIKEPort
		}
	}
	if p.NATTPort <= 0 || p.NATTPort > 65535 {
		p.NATTPort = DefaultNATT
	}
	m := strings.ToLower(strings.TrimSpace(p.Mode))
	if m != "transport" {
		m = "tunnel"
	}
	p.Mode = m
	if strings.TrimSpace(p.LocalTS) == "" {
		p.LocalTS = "0.0.0.0/0"
	}
	if strings.TrimSpace(p.RemoteTS) == "" {
		p.RemoteTS = "0.0.0.0/0"
	}
	if len(p.EncrAlgs) == 0 {
		if v == "ikev1" {
			p.EncrAlgs = []string{"aes256-cbc", "aes128-cbc"}
		} else {
			p.EncrAlgs = []string{"aes256-gcm16", "aes128-cbc"}
		}
	}
	if len(p.PRFAlgs) == 0 {
		p.PRFAlgs = []string{"prf-sha2-256", "prf-sha1"}
	}
	if len(p.IntegAlgs) == 0 {
		p.IntegAlgs = []string{"hmac-sha2-256-128", "hmac-sha1-96"}
	}
	if len(p.KEGroups) == 0 {
		p.KEGroups = []string{"modp2048", "ecp256"}
	}
	if p.IKELifetimeSec < 30 {
		p.IKELifetimeSec = 3600
	}
	if p.ChildLifetimeS < 15 {
		p.ChildLifetimeS = 1200
	}
	if p.DPDIntervalSec < 0 {
		p.DPDIntervalSec = 0
	}
	if p.FragSize < 256 {
		p.FragSize = 576
	}
	if p.ReconnectMs < 500 {
		p.ReconnectMs = 3000
	} else if p.ReconnectMs > 60000 {
		p.ReconnectMs = 60000
	}
	if p.PuzzleDiff < 0 {
		p.PuzzleDiff = 0
	} else if p.PuzzleDiff > 22 {
		p.PuzzleDiff = 22
	}
}

// ChildSA represents one pair of inbound/outbound ESP (or AH) Security Associations (RFC 4301 §4.4.2).
type ChildSA struct {
	ID          string
	ProfileID   string
	Proto       byte   // ProtoESP (3) or ProtoAH (2)
	Mode        string // "tunnel" | "transport"
	InSPI       uint32
	OutSPI      uint32
	Encr        EncrSpec
	Integ       IntegSpec
	ESN         bool
	LocalTS     []V2TrafficSelector
	RemoteTS    []V2TrafficSelector
	EncKeyIn    []byte
	IntKeyIn    []byte
	EncKeyOut   []byte
	IntKeyOut   []byte
	OutSeq      uint64
	InReplay    *ReplayWindow
	TxPackets   uint64
	RxPackets   uint64
	TxBytes     uint64
	RxBytes     uint64
	ReplayDrops uint64
	CreatedAt   time.Time
	ExpiresAt   time.Time
	MaxBytes    int64
}

type ChildSAView struct {
	ID          string `json:"id"`
	ProfileID   string `json:"profileId"`
	Proto       string `json:"proto"`
	Mode        string `json:"mode"`
	InSPI       string `json:"inSpi"`
	OutSPI      string `json:"outSpi"`
	Cipher      string `json:"cipher"`
	Integ       string `json:"integ"`
	ESN         bool   `json:"esn"`
	LocalTS     string `json:"localTs"`
	RemoteTS    string `json:"remoteTs"`
	TxPackets   uint64 `json:"txPackets"`
	RxPackets   uint64 `json:"rxPackets"`
	ReplayDrops uint64 `json:"replayDrops"`
	ExpiresAt   string `json:"expiresAt"`
}

func (c *ChildSA) View() ChildSAView {
	proto := "ESP"
	if c.Proto == ProtoAH {
		proto = "AH"
	}
	return ChildSAView{
		ID:          c.ID,
		ProfileID:   c.ProfileID,
		Proto:       proto,
		Mode:        c.Mode,
		InSPI:       fmt.Sprintf("0x%08X", c.InSPI),
		OutSPI:      fmt.Sprintf("0x%08X", c.OutSPI),
		Cipher:      c.Encr.Name,
		Integ:       c.Integ.Name,
		ESN:         c.ESN,
		LocalTS:     FormatTSList(c.LocalTS),
		RemoteTS:    FormatTSList(c.RemoteTS),
		TxPackets:   c.TxPackets,
		RxPackets:   c.RxPackets,
		ReplayDrops: c.ReplayDrops,
		ExpiresAt:   c.ExpiresAt.Format("15:04:05"),
	}
}

type IKESAView struct {
	ID            string        `json:"id"`
	ProfileID     string        `json:"profileId"`
	ProfileName   string        `json:"profileName"`
	IKEVersion    string        `json:"ikeVersion"`
	State         string        `json:"state"`
	PeerAddr      string        `json:"peerAddr"`
	Transport     string        `json:"transport"`
	SPIi          string        `json:"spii"`
	SPIr          string        `json:"spir"`
	LocalID       string        `json:"localId"`
	RemoteID      string        `json:"remoteId"`
	Encr          string        `json:"encr"`
	PRF           string        `json:"prf"`
	Integ         string        `json:"integ"`
	KEGroup       string        `json:"keGroup"`
	AddKE1        string        `json:"addke1"`
	NATDetected   bool          `json:"natDetected"`
	Using4500     bool          `json:"using4500"`
	FragEnabled   bool          `json:"fragEnabled"`
	MobikeEnabled bool          `json:"mobikeEnabled"`
	PPKActive     bool          `json:"ppkActive"`
	LastError     string        `json:"lastError"`
	EstablishedAt string        `json:"establishedAt"`
	ExpiresAt     string        `json:"expiresAt"`
	Children      []ChildSAView `json:"children"`
}

// SADB tracks allocated SPIs and prevents collision / reserved SPI=0..255 (RFC 4303 §2.1).
type SADB struct {
	mu   sync.Mutex
	used map[uint32]bool
}

func NewSADB() *SADB { return &SADB{used: make(map[uint32]bool)} }

func (db *SADB) AllocSPI() uint32 {
	db.mu.Lock()
	defer db.mu.Unlock()
	for {
		var b [4]byte
		_, _ = rand.Read(b[:])
		v := binary.BigEndian.Uint32(b[:])
		if v < 256 || db.used[v] {
			continue
		}
		db.used[v] = true
		return v
	}
}

func (db *SADB) ReleaseSPI(spi uint32) {
	db.mu.Lock()
	delete(db.used, spi)
	db.mu.Unlock()
}

func AllocIKESPI() [8]byte {
	var spi [8]byte
	for {
		_, _ = rand.Read(spi[:])
		if spi != ([8]byte{}) {
			return spi
		}
	}
}

func RandBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// --- Traffic Selector Parsing & Narrowing (RFC 7296 §2.9) ---

func ParseCIDRToV2TS(cidrOrIP string) V2TrafficSelector {
	s := strings.TrimSpace(cidrOrIP)
	if s == "" || s == "any" {
		s = "0.0.0.0/0"
	}
	if _, ipnet, err := net.ParseCIDR(s); err == nil {
		if v4 := ipnet.IP.To4(); v4 != nil {
			start, end := subnetToRange4(v4, net.IP(ipnet.Mask).To4())
			return V2TrafficSelector{Type: TSIPv4Range, IPProto: 0, StartPort: 0, EndPort: 65535, StartAddr: start, EndAddr: end}
		}
		start, end := subnetToRange16(ipnet.IP.To16(), ipnet.Mask)
		return V2TrafficSelector{Type: TSIPv6Range, IPProto: 0, StartPort: 0, EndPort: 65535, StartAddr: start, EndAddr: end}
	}
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return V2TrafficSelector{Type: TSIPv4Range, IPProto: 0, StartPort: 0, EndPort: 65535, StartAddr: v4, EndAddr: v4}
		}
		v6 := ip.To16()
		return V2TrafficSelector{Type: TSIPv6Range, IPProto: 0, StartPort: 0, EndPort: 65535, StartAddr: v6, EndAddr: v6}
	}
	return V2TrafficSelector{Type: TSIPv4Range, IPProto: 0, StartPort: 0, EndPort: 65535, StartAddr: net.IPv4(0, 0, 0, 0).To4(), EndAddr: net.IPv4(255, 255, 255, 255).To4()}
}

func FormatTSList(list []V2TrafficSelector) string {
	if len(list) == 0 {
		return "—"
	}
	var parts []string
	for _, ts := range list {
		if ts.StartAddr.Equal(ts.EndAddr) {
			parts = append(parts, ts.StartAddr.String())
		} else {
			parts = append(parts, fmt.Sprintf("%s-%s", ts.StartAddr, ts.EndAddr))
		}
	}
	return strings.Join(parts, ",")
}

func NarrowTS(req, policy []V2TrafficSelector) []V2TrafficSelector {
	var out []V2TrafficSelector
	for _, a := range req {
		for _, b := range policy {
			if a.Type != b.Type {
				continue
			}
			proto := a.IPProto
			if a.IPProto != b.IPProto {
				if a.IPProto == 0 {
					proto = b.IPProto
				} else if b.IPProto == 0 {
					proto = a.IPProto
				} else {
					continue
				}
			}
			sp := maxU16(a.StartPort, b.StartPort)
			ep := minU16(a.EndPort, b.EndPort)
			if sp > ep {
				continue
			}
			sa := maxIP(a.StartAddr, b.StartAddr)
			ea := minIP(a.EndAddr, b.EndAddr)
			if cmpIP(sa, ea) > 0 {
				continue
			}
			out = append(out, V2TrafficSelector{Type: a.Type, IPProto: proto, StartPort: sp, EndPort: ep, StartAddr: sa, EndAddr: ea})
		}
	}
	return out
}

func cmpIP(a, b net.IP) int {
	aa, bb := a.To4(), b.To4()
	if aa == nil || bb == nil {
		aa, bb = a.To16(), b.To16()
	}
	for i := range aa {
		if aa[i] < bb[i] {
			return -1
		}
		if aa[i] > bb[i] {
			return 1
		}
	}
	return 0
}
func maxIP(a, b net.IP) net.IP {
	if cmpIP(a, b) >= 0 {
		return a
	}
	return b
}
func minIP(a, b net.IP) net.IP {
	if cmpIP(a, b) <= 0 {
		return a
	}
	return b
}
func maxU16(a, b uint16) uint16 {
	if a >= b {
		return a
	}
	return b
}
func minU16(a, b uint16) uint16 {
	if a <= b {
		return a
	}
	return b
}
