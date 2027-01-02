package mdns

import "protosim/core"

const (
	ProtocolID           = "mdns"
	DefaultPort          = 5353
	MulticastIPv4        = "224.0.0.251"
	MulticastIPv6        = "ff02::fb"
	ServerConfigFileName = "mdns-server.json"

	// MetaServicesQuery is the RFC 6763 §9 DNS-SD service type enumeration meta-query name.
	MetaServicesQuery = "_services._dns-sd._udp.local."

	// ClassTopBit is bit 15 (0x8000) of QCLASS/RRCLASS:
	// - In Question section (RFC 6762 §5.4 / §18.12): QU (Unicast Response Preferred)
	// - In Resource Record section (RFC 6762 §10.2 / §18.13): Cache-Flush
	ClassTopBit uint16 = 0x8000
	ClassMask   uint16 = 0x7FFF

	// Recommended RR TTLs from RFC 6762 §10.
	DefaultHostTTL   uint32 = 120  // A, AAAA, SRV, reverse PTR
	DefaultSharedTTL uint32 = 4500 // 75 minutes for DNS-SD PTR / TXT
	LegacyMaxTTL     uint32 = 10   // RFC 6762 §6.7 legacy unicast responses

	// MaxUDPPayload is the MTU-friendly mDNS UDP packet size limit.
	MaxUDPPayload = 1472
	// ReadBufferSize accommodates link-local jumbo mDNS packets (up to 9000B).
	ReadBufferSize = 9000
)

// HasTopBit reports whether the 0x8000 bit (QU or Cache-Flush) is set on a class word.
func HasTopBit(class uint16) bool {
	return (class & ClassTopBit) != 0
}

// BaseClass strips the QU / Cache-Flush bit (0x8000) and returns the 15-bit DNS class.
func BaseClass(class uint16) uint16 {
	return class & ClassMask
}

// WithTopBit returns class with bit 15 (0x8000) set or cleared.
func WithTopBit(class uint16, set bool) uint16 {
	base := class & ClassMask
	if base == 0 {
		base = 1 // IN
	}
	if set {
		return base | ClassTopBit
	}
	return base
}

func replyModeLabel(mode string) string {
	switch mode {
	case "QU":
		return core.Tr("QU 单播", "QU unicast")
	case "QM":
		return core.Tr("QM 组播", "QM multicast")
	case "QM-loopback":
		return core.Tr("QM (回环单播)", "QM (loopback unicast)")
	case "LEGACY":
		return core.Tr("Legacy 单播(§6.7)", "Legacy unicast (§6.7)")
	case "ANNOUNCE":
		return core.Tr("主动通告", "Announce")
	case "GOODBYE":
		return core.Tr("告别包(TTL=0)", "Goodbye (TTL=0)")
	default:
		return mode
	}
}
