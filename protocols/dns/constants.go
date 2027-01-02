package dns

import (
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "dns"
	DefaultPort          = 53
	DefaultDoTPort       = 853
	ServerConfigFileName = "dns-server.json"
	CertsDirName         = "dns-certs"

	HeaderSize        = 12
	MaxUDPPayloadStd  = 512
	MaxEDNSPayload    = 4096
	MaxTCPPayload     = 65535
	MaxLabelLen       = 63
	MaxNameWireLen    = 255
	MaxPointerJumps   = 32
	MaxCNAMEChain     = 8
	DefaultEDNSPayld  = 1232
	DefaultRecordTTL  = 300
)

// DNS Opcodes (RFC 1035 §4.1.1).
const (
	OpcodeQuery  uint8 = 0
	OpcodeIQuery uint8 = 1
	OpcodeStatus uint8 = 2
)

// DNS Response Codes (RFC 1035 §4.1.1 & RFC 6891).
const (
	RCodeNoError  uint8 = 0
	RCodeFormErr  uint8 = 1
	RCodeServFail uint8 = 2
	RCodeNXDomain uint8 = 3
	RCodeNotImp   uint8 = 4
	RCodeRefused  uint8 = 5
)

// DNS Classes (RFC 1035 §3.2.4).
const (
	ClassIN  uint16 = 1
	ClassCH  uint16 = 3
	ClassHS  uint16 = 4
	ClassANY uint16 = 255
)

// DNS Resource Record Types (RFC 1035, RFC 3596, RFC 2782, RFC 6891).
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeOPT   uint16 = 41
	TypeANY   uint16 = 255
)

// TypeName returns the mnemonic name of a DNS RR type.
func TypeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeOPT:
		return "OPT"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// ParseType parses a DNS RR type mnemonic or numeric string.
func ParseType(s string) (uint16, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "A":
		return TypeA, nil
	case "NS":
		return TypeNS, nil
	case "CNAME":
		return TypeCNAME, nil
	case "SOA":
		return TypeSOA, nil
	case "PTR":
		return TypePTR, nil
	case "MX":
		return TypeMX, nil
	case "TXT":
		return TypeTXT, nil
	case "AAAA":
		return TypeAAAA, nil
	case "SRV":
		return TypeSRV, nil
	case "OPT":
		return TypeOPT, nil
	case "ANY", "*":
		return TypeANY, nil
	}
	if strings.HasPrefix(u, "TYPE") {
		u = strings.TrimPrefix(u, "TYPE")
	}
	v, err := strconv.ParseUint(u, 10, 16)
	if err != nil || v == 0 {
		return 0, fmt.Errorf(core.Tr("未知 DNS 记录类型: %s", "Unknown DNS record type: %s"), s)
	}
	return uint16(v), nil
}

// ClassName returns the mnemonic name of a DNS class.
func ClassName(c uint16) string {
	switch c {
	case ClassIN:
		return "IN"
	case ClassCH:
		return "CH"
	case ClassHS:
		return "HS"
	case ClassANY:
		return "ANY"
	default:
		return fmt.Sprintf("CLASS%d", c)
	}
}

// ParseClass parses a DNS class mnemonic or numeric string.
func ParseClass(s string) (uint16, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "", "IN":
		return ClassIN, nil
	case "CH":
		return ClassCH, nil
	case "HS":
		return ClassHS, nil
	case "ANY", "*":
		return ClassANY, nil
	}
	v, err := strconv.ParseUint(u, 10, 16)
	if err != nil || v == 0 {
		return 0, fmt.Errorf(core.Tr("未知 DNS 类别: %s", "Unknown DNS class: %s"), s)
	}
	return uint16(v), nil
}

// OpcodeName returns the DNS opcode mnemonic.
func OpcodeName(op uint8) string {
	switch op {
	case OpcodeQuery:
		return "QUERY"
	case OpcodeIQuery:
		return "IQUERY"
	case OpcodeStatus:
		return "STATUS"
	default:
		return fmt.Sprintf("OP%d", op)
	}
}

// RCodeName returns the short mnemonic name of a DNS RCODE.
func RCodeName(rc uint8) string {
	switch rc {
	case RCodeNoError:
		return "NOERROR"
	case RCodeFormErr:
		return "FORMERR"
	case RCodeServFail:
		return "SERVFAIL"
	case RCodeNXDomain:
		return "NXDOMAIN"
	case RCodeNotImp:
		return "NOTIMP"
	case RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rc)
	}
}

// RCodeText returns a readable bilingual explanation including numeric code.
func RCodeText(rc uint8) string {
	switch rc {
	case RCodeNoError:
		return core.Tr("0 NOERROR (无错误)", "0 NOERROR (No error)")
	case RCodeFormErr:
		return core.Tr("1 FORMERR (格式错误)", "1 FORMERR (Format error)")
	case RCodeServFail:
		return core.Tr("2 SERVFAIL (服务器故障)", "2 SERVFAIL (Server failure)")
	case RCodeNXDomain:
		return core.Tr("3 NXDOMAIN (域名不存在)", "3 NXDOMAIN (Non-existent domain)")
	case RCodeNotImp:
		return core.Tr("4 NOTIMP (未实现)", "4 NOTIMP (Not implemented)")
	case RCodeRefused:
		return core.Tr("5 REFUSED (拒绝请求)", "5 REFUSED (Query refused)")
	default:
		return fmt.Sprintf(core.Tr("%d 未知 RCODE", "%d Unknown RCODE"), rc)
	}
}

// ParseRCode parses a numeric or mnemonic DNS RCODE.
func ParseRCode(s string) (uint8, bool) {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "0", "NOERROR", "OK":
		return RCodeNoError, true
	case "1", "FORMERR":
		return RCodeFormErr, true
	case "2", "SERVFAIL":
		return RCodeServFail, true
	case "3", "NXDOMAIN", "NAMEERROR":
		return RCodeNXDomain, true
	case "4", "NOTIMP":
		return RCodeNotImp, true
	case "5", "REFUSED":
		return RCodeRefused, true
	}
	if strings.HasPrefix(u, "0X") {
		if v, err := strconv.ParseUint(u[2:], 16, 8); err == nil {
			return uint8(v) & 0x0F, true
		}
	}
	if v, err := strconv.ParseUint(u, 10, 8); err == nil {
		return uint8(v) & 0x0F, true
	}
	return 0, false
}
