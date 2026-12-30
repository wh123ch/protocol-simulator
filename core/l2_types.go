package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Common industrial Ethernet EtherTypes and multicast MAC addresses.
const (
	EtherTypeIPv4     uint16 = 0x0800
	EtherTypeARP      uint16 = 0x0806
	EtherTypeVLAN     uint16 = 0x8100
	EtherTypePROFINET uint16 = 0x8892
	EtherTypeEtherCAT uint16 = 0x88A4
	EtherTypeLLDP     uint16 = 0x88CC
)

var (
	// Standard PROFINET multicast MACs (IEC 61158-6-10 / packet-pn-dcp.c / packet-pn-ptcp.c).
	PNMCastIdentify = [6]byte{0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00}
	PNMCastHello    = [6]byte{0x01, 0x0E, 0xCF, 0x00, 0x00, 0x01}
	PNMCastPTCPSync = [6]byte{0x01, 0x0E, 0xCF, 0x00, 0x00, 0x02}
	PNMCastNearest  = [6]byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E}
	BroadcastMAC    = [6]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
)

// NpcapInfo describes the runtime availability and version of Npcap/libpcap.
type NpcapInfo struct {
	Available bool   `json:"available"`
	Version   string `json:"version"`
	DLLPath   string `json:"dllPath"`
	Error     string `json:"error,omitempty"`
}

// NetworkAdapter describes an L2 capture/injection interface returned by Npcap.
type NetworkAdapter struct {
	Name        string   `json:"name"`        // e.g. \Device\NPF_{GUID}
	Description string   `json:"description"` // e.g. Realtek PCIe GbE Family Controller
	Friendly    string   `json:"friendly"`    // e.g. 以太网
	MAC         string   `json:"mac"`         // e.g. AA:BB:CC:DD:EE:FF
	IPv4        []string `json:"ipv4"`
	IsLoopback  bool     `json:"isLoopback"`
	IsUp        bool     `json:"isUp"`
}

// L2Handle represents an opened Npcap/libpcap Layer-2 socket.
type L2Handle interface {
	ReadPacket() ([]byte, error) // Returns nil, nil on timeout; io.EOF when closed.
	SendPacket(frame []byte) error
	SetFilter(bpf string) error
	Close() error
	AdapterName() string
}

// EthFrame represents a decoded Ethernet II frame (optionally stripping 1 VLAN 802.1Q tag).
type EthFrame struct {
	Dst       [6]byte
	Src       [6]byte
	HasVLAN   bool
	VLANPrio  uint8
	VLANID    uint16
	EtherType uint16
	Payload   []byte
}

// EncodeEthFrame builds an Ethernet II frame padded to at least 60 bytes (excluding 4B FCS).
func EncodeEthFrame(dst, src [6]byte, etherType uint16, payload []byte) []byte {
	total := 14 + len(payload)
	if total < 60 {
		total = 60
	}
	out := make([]byte, total)
	copy(out[0:6], dst[:])
	copy(out[6:12], src[:])
	binary.BigEndian.PutUint16(out[12:14], etherType)
	copy(out[14:], payload)
	return out
}

// EncodeEthVLANFrame builds an 802.1Q tagged Ethernet frame (used by PROFINET RT/RTA).
func EncodeEthVLANFrame(dst, src [6]byte, prio uint8, vlanID uint16, etherType uint16, payload []byte) []byte {
	total := 18 + len(payload)
	if total < 60 {
		total = 60
	}
	out := make([]byte, total)
	copy(out[0:6], dst[:])
	copy(out[6:12], src[:])
	binary.BigEndian.PutUint16(out[12:14], EtherTypeVLAN)
	tci := (uint16(prio&0x07) << 13) | (vlanID & 0x0FFF)
	binary.BigEndian.PutUint16(out[14:16], tci)
	binary.BigEndian.PutUint16(out[16:18], etherType)
	copy(out[18:], payload)
	return out
}

// DecodeEthFrame parses an Ethernet II frame (and unwraps a single 802.1Q VLAN header if present).
func DecodeEthFrame(raw []byte) (EthFrame, error) {
	if len(raw) < 14 {
		return EthFrame{}, errors.New(Tr("以太网帧长度不足 14 字节", "Ethernet frame shorter than 14 bytes"))
	}
	var f EthFrame
	copy(f.Dst[:], raw[0:6])
	copy(f.Src[:], raw[6:12])
	et := binary.BigEndian.Uint16(raw[12:14])
	off := 14
	if et == EtherTypeVLAN {
		if len(raw) < 18 {
			return EthFrame{}, errors.New(Tr("802.1Q VLAN 帧头不完整", "Incomplete 802.1Q VLAN header"))
		}
		tci := binary.BigEndian.Uint16(raw[14:16])
		f.HasVLAN = true
		f.VLANPrio = uint8((tci >> 13) & 0x07)
		f.VLANID = tci & 0x0FFF
		et = binary.BigEndian.Uint16(raw[16:18])
		off = 18
	}
	f.EtherType = et
	f.Payload = raw[off:]
	return f, nil
}

// FormatMAC renders a 6-byte MAC address as uppercase colon-separated hex.
func FormatMAC(mac [6]byte) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

// ParseMAC parses a MAC string like "AA:BB:CC:DD:EE:FF" or "aa-bb-cc-dd-ee-ff".
func ParseMAC(s string) ([6]byte, error) {
	var out [6]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, errors.New(Tr("MAC 地址为空", "MAC address is empty"))
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return out, fmt.Errorf(Tr("无效 MAC 地址: %q", "Invalid MAC address: %q"), s)
	}
	copy(out[:], hw)
	return out, nil
}

// BuildEthIPv4UDPFrame builds a complete Layer-2 Ethernet + IPv4 + UDP frame
// with RFC 1071 IPv4 header checksum and RFC 768 UDP checksum (used for DHCP L2 unicast OFFER/ACK).
func BuildEthIPv4UDPFrame(dstMAC, srcMAC [6]byte, srcIP, dstIP net.IP, srcPort, dstPort uint16, udpPayload []byte) ([]byte, error) {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	if s4 == nil || d4 == nil {
		return nil, errors.New(Tr("仅支持 IPv4 地址封装", "Only IPv4 address encapsulation is supported"))
	}
	udpLen := 8 + len(udpPayload)
	ipLen := 20 + udpLen
	pkt := make([]byte, ipLen)

	// IPv4 header (20 bytes)
	pkt[0] = 0x45 // Version 4, IHL 5
	pkt[1] = 0x10 // DSCP/TOS low delay (standard DHCP server hint)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0x0000)
	binary.BigEndian.PutUint16(pkt[6:8], 0x0000)
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], s4)
	copy(pkt[16:20], d4)
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[0:20]))

	// UDP header (8 bytes) + payload
	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], udpPayload)
	cs := udpChecksum(s4, d4, udp)
	if cs == 0 {
		cs = 0xFFFF // RFC 768: transmitted checksum 0 means no checksum
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)

	return EncodeEthFrame(dstMAC, srcMAC, EtherTypeIPv4, pkt), nil
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(srcIP, dstIP []byte, udpSegment []byte) uint16 {
	pseudo := make([]byte, 12+len(udpSegment))
	copy(pseudo[0:4], srcIP)
	copy(pseudo[4:8], dstIP)
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udpSegment)))
	copy(pseudo[12:], udpSegment)
	return inetChecksum(pseudo)
}
