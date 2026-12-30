package profinetio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

// PROFINET L2 FrameID constants (packet-pn.h:19-22, packet-pn-rt.c, packet-pn-ptcp.c).
const (
	FrameIDPTCPSyncFU  uint16 = 0x0020
	FrameIDPTCPSync    uint16 = 0x0080
	FrameIDDCPHello    uint16 = 0xFEFC
	FrameIDDCPGetSet   uint16 = 0xFEFD
	FrameIDDCPIdentReq uint16 = 0xFEFE
	FrameIDDCPIdentRes uint16 = 0xFEFF
	FrameIDPTCPAnn     uint16 = 0xFF00
	FrameIDPTCPFollow  uint16 = 0xFF20
	FrameIDPTCPDelay   uint16 = 0xFF40
)

// DCP ServiceID & ServiceType (packet-pn-dcp.c:155-180).
const (
	DCPSvcGet      byte = 0x03
	DCPSvcSet      byte = 0x04
	DCPSvcIdentify byte = 0x05
	DCPSvcHello    byte = 0x06

	DCPSvcTypeReq    byte = 0x00
	DCPSvcTypeResOK  byte = 0x01
	DCPSvcTypeResUns byte = 0x05

	DCPOptIP      byte = 0x01
	DCPSubIPMAC   byte = 0x01
	DCPSubIPParam byte = 0x02

	DCPOptDevice     byte = 0x02
	DCPSubDevType    byte = 0x01
	DCPSubDevName    byte = 0x02
	DCPSubDevID      byte = 0x03
	DCPSubDevRole    byte = 0x04
	DCPSubDevOptions byte = 0x05
	DCPSubDevAlias   byte = 0x06

	DCPOptControl   byte = 0x05
	DCPSubCtrlStart byte = 0x01
	DCPSubCtrlEnd   byte = 0x02
	DCPSubCtrlSig   byte = 0x03
	DCPSubCtrlResp  byte = 0x04
	DCPSubCtrlReset byte = 0x05

	DCPOptAll byte = 0xFF
	DCPSubAll byte = 0xFF
)

// DCPBlock represents one TLV block inside a PN-DCP frame (4B BE header + value + even padding).
type DCPBlock struct {
	Option    byte
	Suboption byte
	Data      []byte
}

// DCPFrame represents a complete PN-DCP PDU (2B FrameID + 10B header + blocks).
type DCPFrame struct {
	FrameID       uint16
	ServiceID     byte
	ServiceType   byte
	Xid           uint32
	ResponseDelay uint16
	Blocks        []DCPBlock
}

// DCPDeviceInfo summarizes a discovered PROFINET IO device.
type DCPDeviceInfo struct {
	MAC         string `json:"mac"`
	StationName string `json:"stationName"`
	StationType string `json:"stationType"`
	VendorID    string `json:"vendorId"`
	DeviceID    string `json:"deviceId"`
	IP          string `json:"ip"`
	Mask        string `json:"mask"`
	Gateway     string `json:"gateway"`
}

func EncodeDCPFrame(f DCPFrame) []byte {
	var body []byte
	for _, blk := range f.Blocks {
		hdr := make([]byte, 4)
		hdr[0] = blk.Option
		hdr[1] = blk.Suboption
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(blk.Data)))
		body = append(body, hdr...)
		body = append(body, blk.Data...)
		if len(blk.Data)%2 == 1 {
			body = append(body, 0x00) // even-byte alignment per packet-pn-dcp.c
		}
	}
	out := make([]byte, 12+len(body))
	binary.BigEndian.PutUint16(out[0:2], f.FrameID)
	out[2] = f.ServiceID
	out[3] = f.ServiceType
	binary.BigEndian.PutUint32(out[4:8], f.Xid)
	binary.BigEndian.PutUint16(out[8:10], f.ResponseDelay)
	binary.BigEndian.PutUint16(out[10:12], uint16(len(body)))
	copy(out[12:], body)
	return out
}

func DecodeDCPFrame(payload []byte) (DCPFrame, error) {
	if len(payload) < 12 {
		return DCPFrame{}, errors.New(core.Tr("PN-DCP 帧长度不足 12 字节", "PN-DCP frame shorter than 12 bytes"))
	}
	f := DCPFrame{
		FrameID:       binary.BigEndian.Uint16(payload[0:2]),
		ServiceID:     payload[2],
		ServiceType:   payload[3],
		Xid:           binary.BigEndian.Uint32(payload[4:8]),
		ResponseDelay: binary.BigEndian.Uint16(payload[8:10]),
	}
	dataLen := int(binary.BigEndian.Uint16(payload[10:12]))
	if 12+dataLen > len(payload) {
		return f, fmt.Errorf(core.Tr("PN-DCP 数据长度越界: 声明 %d, 可用 %d", "PN-DCP data length out of bounds: declared %d, available %d"), dataLen, len(payload)-12)
	}
	off := 12
	end := 12 + dataLen
	for off+4 <= end {
		opt := payload[off]
		sub := payload[off+1]
		blen := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		off += 4
		if off+blen > end {
			break
		}
		f.Blocks = append(f.Blocks, DCPBlock{
			Option:    opt,
			Suboption: sub,
			Data:      append([]byte(nil), payload[off:off+blen]...),
		})
		off += blen
		if blen%2 == 1 && off < end {
			off++ // skip padding byte
		}
	}
	return f, nil
}

// BuildDCPIdentifyReq constructs a standard Identify All or NameOfStation request.
func BuildDCPIdentifyReq(xid uint32, stationName string) DCPFrame {
	var blk DCPBlock
	if strings.TrimSpace(stationName) == "" {
		blk = DCPBlock{Option: DCPOptAll, Suboption: DCPSubAll}
	} else {
		blk = DCPBlock{Option: DCPOptDevice, Suboption: DCPSubDevName, Data: []byte(strings.TrimSpace(stationName))}
	}
	return DCPFrame{
		FrameID:       FrameIDDCPIdentReq,
		ServiceID:     DCPSvcIdentify,
		ServiceType:   DCPSvcTypeReq,
		Xid:           xid,
		ResponseDelay: 1,
		Blocks:        []DCPBlock{blk},
	}
}

// BuildDCPDeviceBlocks encodes the standard Identify/Hello response blocks for this IO Device.
func BuildDCPDeviceBlocks(cfg ServerConfig, withBlockInfo bool) []DCPBlock {
	pre := func(info uint16, data []byte) []byte {
		if !withBlockInfo {
			return data
		}
		out := make([]byte, 2+len(data))
		binary.BigEndian.PutUint16(out[0:2], info)
		copy(out[2:], data)
		return out
	}
	devID := make([]byte, 4)
	binary.BigEndian.PutUint16(devID[0:2], cfg.VendorID)
	binary.BigEndian.PutUint16(devID[2:4], cfg.DeviceID)

	ipB := make([]byte, 12)
	if ip := net.ParseIP(cfg.L2IP).To4(); ip != nil {
		copy(ipB[0:4], ip)
	}
	if mask := net.ParseIP(cfg.L2Mask).To4(); mask != nil {
		copy(ipB[4:8], mask)
	}
	if gw := net.ParseIP(cfg.L2GW).To4(); gw != nil {
		copy(ipB[8:12], gw)
	}
	return []DCPBlock{
		{Option: DCPOptDevice, Suboption: DCPSubDevOptions, Data: pre(0x0000, []byte{0x01, 0x02, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x02, 0x04, 0x05, 0x03, 0x05, 0x05})},
		{Option: DCPOptDevice, Suboption: DCPSubDevType, Data: pre(0x0000, []byte("ProtoSim-PNIO"))},
		{Option: DCPOptDevice, Suboption: DCPSubDevName, Data: pre(0x0000, []byte(cfg.StationName))},
		{Option: DCPOptDevice, Suboption: DCPSubDevID, Data: pre(0x0000, devID)},
		{Option: DCPOptDevice, Suboption: DCPSubDevRole, Data: pre(0x0000, []byte{0x01, 0x00})}, // IO-Device
		{Option: DCPOptIP, Suboption: DCPSubIPParam, Data: pre(0x0001, ipB)},
	}
}

func ParseDCPDeviceInfo(srcMAC [6]byte, f DCPFrame) DCPDeviceInfo {
	info := DCPDeviceInfo{MAC: core.FormatMAC(srcMAC)}
	for _, b := range f.Blocks {
		d := b.Data
		if f.ServiceID == DCPSvcIdentify && len(d) >= 2 {
			d = d[2:] // skip 2B BlockInfo
		}
		switch {
		case b.Option == DCPOptDevice && b.Suboption == DCPSubDevName:
			info.StationName = string(d)
		case b.Option == DCPOptDevice && b.Suboption == DCPSubDevType:
			info.StationType = string(d)
		case b.Option == DCPOptDevice && b.Suboption == DCPSubDevID && len(d) >= 4:
			info.VendorID = fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(d[0:2]))
			info.DeviceID = fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(d[2:4]))
		case b.Option == DCPOptIP && b.Suboption == DCPSubIPParam && len(d) >= 12:
			info.IP = net.IPv4(d[0], d[1], d[2], d[3]).String()
			info.Mask = net.IPv4(d[4], d[5], d[6], d[7]).String()
			info.Gateway = net.IPv4(d[8], d[9], d[10], d[11]).String()
		}
	}
	return info
}

// PTCPTLV represents one PTCP TLV block (Type 7b | Len 9b).
type PTCPTLV struct {
	Type  byte
	Value []byte
}

// EncodePTCPAnnounce constructs a basic PTCP Announce frame (FrameID 0xFF00, 20B fixed hdr + Subdomain TLV).
// Note: Hardware nanosecond PTP timestamping is not available on standard Windows NICs.
func EncodePTCPAnnounce(seqID uint16, subdomainUUID [16]byte) []byte {
	out := make([]byte, 2+20+2+16+2)
	binary.BigEndian.PutUint16(out[0:2], FrameIDPTCPAnn)
	binary.BigEndian.PutUint16(out[2+12:2+14], seqID)
	// TLV Type=0x01 (Subdomain), Len=16 -> (1<<9)|16
	binary.BigEndian.PutUint16(out[22:24], (0x01<<9)|16)
	copy(out[24:40], subdomainUUID[:])
	// TLV End (0x0000)
	return out
}

func DescribeDCPL2Fields(eth core.EthFrame, f DCPFrame) []core.FieldDetail {
	svcName := map[byte]string{DCPSvcGet: "GET", DCPSvcSet: "SET", DCPSvcIdentify: "IDENTIFY", DCPSvcHello: "HELLO"}[f.ServiceID]
	typeName := map[byte]string{DCPSvcTypeReq: "Request", DCPSvcTypeResOK: "Response OK", DCPSvcTypeResUns: "Unsupported"}[f.ServiceType]
	fields := []core.FieldDetail{
		{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(eth.Src), core.FormatMAC(eth.Dst)), Value: fmt.Sprintf("EtherType=0x%04X VLAN=%v", eth.EtherType, eth.HasVLAN)},
		{Name: "PN-DCP FrameID", Raw: fmt.Sprintf("0x%04X", f.FrameID), Value: fmt.Sprintf("%s / %s", svcName, typeName)},
		{Name: "Xid / Delay", Raw: fmt.Sprintf("0x%08X", f.Xid), Value: fmt.Sprintf("RespDelay=%d", f.ResponseDelay)},
	}
	for i, b := range f.Blocks {
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("DCP Block[%d] (%02X/%02X)", i, b.Option, b.Suboption),
			Raw:   formatHex(b.Data),
			Value: dcpBlockDesc(b, f.ServiceID == DCPSvcIdentify && f.ServiceType == DCPSvcTypeResOK),
		})
	}
	return fields
}

func dcpBlockDesc(b DCPBlock, hasInfo bool) string {
	d := b.Data
	if hasInfo && len(d) >= 2 {
		d = d[2:]
	}
	switch {
	case b.Option == DCPOptAll && b.Suboption == DCPSubAll:
		return "ALL Selector"
	case b.Option == DCPOptDevice && b.Suboption == DCPSubDevName:
		return "NameOfStation=" + string(d)
	case b.Option == DCPOptDevice && b.Suboption == DCPSubDevType:
		return "TypeOfStation=" + string(d)
	case b.Option == DCPOptDevice && b.Suboption == DCPSubDevID && len(d) >= 4:
		return fmt.Sprintf("Vendor=0x%04X Device=0x%04X", binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4]))
	case b.Option == DCPOptIP && b.Suboption == DCPSubIPParam && len(d) >= 12:
		return fmt.Sprintf("IP=%d.%d.%d.%d Mask=%d.%d.%d.%d GW=%d.%d.%d.%d", d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11])
	case b.Option == DCPOptControl && b.Suboption == DCPSubCtrlSig:
		return "Signal (LED Flash)"
	case b.Option == DCPOptControl && b.Suboption == DCPSubCtrlResp && len(d) >= 3:
		return fmt.Sprintf("ControlResp Opt=%02X Sub=%02X Err=%02X", d[0], d[1], d[2])
	case b.Option == DCPOptControl && b.Suboption == DCPSubCtrlReset:
		return "ResetToFactory"
	default:
		return fmt.Sprintf("%d B", len(d))
	}
}

func DescribePTCPL2Fields(eth core.EthFrame, payload []byte) []core.FieldDetail {
	fid := uint16(0)
	if len(payload) >= 2 {
		fid = binary.BigEndian.Uint16(payload[0:2])
	}
	seq := uint16(0)
	if len(payload) >= 16 {
		seq = binary.BigEndian.Uint16(payload[14:16])
	}
	return []core.FieldDetail{
		{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(eth.Src), core.FormatMAC(eth.Dst)), Value: "EtherType=0x8892"},
		{Name: "PN-PTCP FrameID", Raw: fmt.Sprintf("0x%04X", fid), Value: fmt.Sprintf(core.Tr("SeqID=%d (软件模式无硬件 ns 时间戳)", "SeqID=%d (software mode, no HW ns timestamp)"), seq)},
	}
}
