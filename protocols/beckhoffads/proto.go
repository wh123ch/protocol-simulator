package beckhoffads

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "beckhoff-ads"
	DefaultPort          = 48898
	DefaultAMSPort       = 851
	DefaultLocalNetID    = "127.0.0.1.1.1"
	DefaultClientNetID   = "127.0.0.1.1.2"
	DefaultClientPort    = 32905
	ServerConfigFileName = "beckhoff-ads-server.json"

	AMSTCPHeaderLen = 6
	AMSHeaderLen    = 32
	MaxAMSFrameLen  = 16 * 1024 * 1024

	// Windows FILETIME epoch delta: seconds between 1601-01-01 and 1970-01-01.
	fileTimeEpochDeltaSec = 11644473600
)

// ADS Command IDs (AoEHeader::cmdId).
const (
	CmdInvalid                uint16 = 0
	CmdReadDeviceInfo         uint16 = 1
	CmdRead                   uint16 = 2
	CmdWrite                  uint16 = 3
	CmdReadState              uint16 = 4
	CmdWriteControl           uint16 = 5
	CmdAddDeviceNotification  uint16 = 6
	CmdDelDeviceNotification  uint16 = 7
	CmdDeviceNotification     uint16 = 8
	CmdReadWrite              uint16 = 9
)

// AMS StateFlags bitmask.
const (
	FlagResponse       uint16 = 0x0001
	FlagNoReturn       uint16 = 0x0002
	FlagADSCmd         uint16 = 0x0004
	FlagSysCmd         uint16 = 0x0008
	FlagHighPrio       uint16 = 0x0010
	FlagTimestampAdded uint16 = 0x0020
	FlagUDP            uint16 = 0x0040
	FlagInitCmd        uint16 = 0x0080
	FlagBroadcast      uint16 = 0x8000

	StateFlagsRequest  uint16 = FlagADSCmd
	StateFlagsResponse uint16 = FlagADSCmd | FlagResponse
)

// Standard TwinCAT ADS IndexGroups.
const (
	GrpMBytes          uint32 = 0x4020 // %M byte area
	GrpMBits           uint32 = 0x4021 // %MX standard bit area
	GrpMXCompat        uint32 = 0x4040 // %MX compatibility alias (bit area in simulator)
	GrpSymTab          uint32 = 0xF000
	GrpSymName         uint32 = 0xF001
	GrpSymVal          uint32 = 0xF002
	GrpSymHndByName    uint32 = 0xF003
	GrpSymValByName    uint32 = 0xF004
	GrpSymValByHnd     uint32 = 0xF005
	GrpSymReleaseHnd   uint32 = 0xF006
	GrpSymInfoByName   uint32 = 0xF007
	GrpSymVersion      uint32 = 0xF008
	GrpSymInfoByNameEx uint32 = 0xF009
	GrpSymUpload       uint32 = 0xF00B
	GrpSymUploadInfo   uint32 = 0xF00C
	GrpIOImageRWIB     uint32 = 0xF020 // %I input bytes
	GrpIOImageRWIX     uint32 = 0xF021 // %IX input bit
	GrpIOImageRISize   uint32 = 0xF025
	GrpIOImageRWOB     uint32 = 0xF030 // %Q output bytes
	GrpIOImageRWOX     uint32 = 0xF031 // %QX output bit
	GrpIOImageROSize   uint32 = 0xF035
	GrpSumUpRead       uint32 = 0xF080
	GrpSumUpWrite      uint32 = 0xF081
	GrpSumUpReadWrite  uint32 = 0xF082
	GrpSumUpReadEx     uint32 = 0xF083
	GrpSumUpReadEx2    uint32 = 0xF084
	GrpDeviceData      uint32 = 0xF100

	OffsDevDataAdsState uint32 = 0x0000
	OffsDevDataDevState uint32 = 0x0002
)

// ADSTRANSMODE constants.
const (
	TransNoTrans      uint32 = 0
	TransClientCycle  uint32 = 1
	TransClientOnCha  uint32 = 2
	TransServerCycle  uint32 = 3
	TransServerOnCha  uint32 = 4
	TransServerCycle2 uint32 = 5
	TransServerOnCha2 uint32 = 6
	TransClient1Req   uint32 = 10
)

// ADSSTATE constants.
const (
	ADSStateInvalid      uint16 = 0
	ADSStateIdle         uint16 = 1
	ADSStateReset        uint16 = 2
	ADSStateInit         uint16 = 3
	ADSStateStart        uint16 = 4
	ADSStateRun          uint16 = 5
	ADSStateStop         uint16 = 6
	ADSStateSaveCfg      uint16 = 7
	ADSStateLoadCfg      uint16 = 8
	ADSStatePowerFailure uint16 = 9
	ADSStatePowerGood    uint16 = 10
	ADSStateError        uint16 = 11
	ADSStateShutdown     uint16 = 12
	ADSStateSuspend      uint16 = 13
	ADSStateResume       uint16 = 14
	ADSStateConfig       uint16 = 15
	ADSStateReconfig     uint16 = 16
	ADSStateStopping     uint16 = 17
	ADSStateIncompatible uint16 = 18
	ADSStateException    uint16 = 19
)

// ADST_* data type codes (from AdsLib/SymbolAccess.cpp).
const (
	ADSTInt    uint32 = 0x02 // INT (int16)
	ADSTDInt   uint32 = 0x03 // DINT (int32)
	ADSTReal   uint32 = 0x04 // REAL (float32)
	ADSTLReal  uint32 = 0x05 // LREAL (float64)
	ADSTByte   uint32 = 0x11 // BYTE (uint8)
	ADSTWord   uint32 = 0x12 // WORD / UINT (uint16)
	ADSTDWord  uint32 = 0x13 // DWORD / UDINT (uint32)
	ADSTLWord  uint32 = 0x15 // LWORD / ULINT (uint64)
	ADSTString uint32 = 0x1E // STRING
	ADSTBool   uint32 = 0x21 // BOOL (uint8)
)

// Symbol flags (from AdsDef.h).
const (
	SymFlagPersistent uint32 = 1 << 0
	SymFlagBitValue   uint32 = 1 << 1
	SymFlagReadOnly   uint32 = 1 << 5
)

// ADS / AMS error codes (from AdsDef.h and packet-ams.c).
const (
	ErrNoError                uint32 = 0x0000
	ErrTargetPortNotFound     uint32 = 0x0006
	ErrTargetMachineNotFound  uint32 = 0x0007
	ErrUnknownCmdID           uint32 = 0x0008
	ErrInvalidAMSLength       uint32 = 0x000E
	ErrInvalidAMSNetID        uint32 = 0x000F
	ErrPortAlreadyInUse       uint32 = 0x0506
	ErrPortNotRegistered      uint32 = 0x0507
	ErrDeviceError            uint32 = 0x0700
	ErrDeviceSrvNotSupp       uint32 = 0x0701
	ErrDeviceInvalidGrp       uint32 = 0x0702
	ErrDeviceInvalidOffset    uint32 = 0x0703
	ErrDeviceInvalidAccess    uint32 = 0x0704
	ErrDeviceInvalidSize      uint32 = 0x0705
	ErrDeviceInvalidData      uint32 = 0x0706
	ErrDeviceNotReady         uint32 = 0x0707
	ErrDeviceBusy             uint32 = 0x0708
	ErrDeviceInvalidParm      uint32 = 0x070B
	ErrDeviceNotFound         uint32 = 0x070C
	ErrDeviceSymbolNotFound   uint32 = 0x0710
	ErrDeviceSymbolVerInvalid uint32 = 0x0711
	ErrDeviceInvalidState     uint32 = 0x0712
	ErrDeviceTransNotSupp     uint32 = 0x0713
	ErrDeviceNotifyHndInvalid uint32 = 0x0714
	ErrDeviceNoMoreHdls       uint32 = 0x0716
	ErrDeviceTimeout          uint32 = 0x0719
	ErrClientSyncTimeout      uint32 = 0x0745
	ErrClientSyncResInvalid   uint32 = 0x0754
)

// NetID represents a 6-byte AMS NetId.
type NetID [6]byte

// ParseNetID parses a dotted 6-byte AMS NetId (e.g. "127.0.0.1.1.1").
func ParseNetID(s string) (NetID, error) {
	var out NetID
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 6 {
		return out, fmt.Errorf(core.Tr("无效的 AMS NetId: %q（需 6 段点分十进制）", "Invalid AMS NetId: %q (expected 6 dot-separated octets)"), s)
	}
	for i, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || v < 0 || v > 255 {
			return out, fmt.Errorf(core.Tr("AMS NetId 第 %d 段无效: %q", "Invalid AMS NetId octet %d: %q"), i+1, p)
		}
		out[i] = byte(v)
	}
	return out, nil
}

// MustParseNetID parses a NetId or returns a zero NetId if invalid.
func MustParseNetID(s string, fallback NetID) NetID {
	id, err := ParseNetID(s)
	if err != nil {
		return fallback
	}
	return id
}

func (n NetID) String() string {
	return fmt.Sprintf("%d.%d.%d.%d.%d.%d", n[0], n[1], n[2], n[3], n[4], n[5])
}

func (n NetID) IsZero() bool {
	return n == NetID{}
}

// AMSHeader represents the 32-byte AMS/AoE header following the 6-byte AMS/TCP header.
type AMSHeader struct {
	TargetNetID NetID
	TargetPort  uint16
	SourceNetID NetID
	SourcePort  uint16
	CommandID   uint16
	StateFlags  uint16
	Length      uint32
	ErrorCode   uint32
	InvokeID    uint32
}

// EncodeAMSTCPFrame packs a 6-byte AMS/TCP header, 32-byte AMS header, and ADS payload.
func EncodeAMSTCPFrame(hdr AMSHeader, payload []byte) []byte {
	hdr.Length = uint32(len(payload))
	amsLen := uint32(AMSHeaderLen + len(payload))
	frame := make([]byte, AMSTCPHeaderLen+int(amsLen))
	// AMS/TCP Header: 2B reserved (0x0000) + 4B LE length
	binary.LittleEndian.PutUint16(frame[0:2], 0)
	binary.LittleEndian.PutUint32(frame[2:6], amsLen)
	// AMS Header: 32B
	off := AMSTCPHeaderLen
	copy(frame[off:off+6], hdr.TargetNetID[:])
	binary.LittleEndian.PutUint16(frame[off+6:off+8], hdr.TargetPort)
	copy(frame[off+8:off+14], hdr.SourceNetID[:])
	binary.LittleEndian.PutUint16(frame[off+14:off+16], hdr.SourcePort)
	binary.LittleEndian.PutUint16(frame[off+16:off+18], hdr.CommandID)
	binary.LittleEndian.PutUint16(frame[off+18:off+20], hdr.StateFlags)
	binary.LittleEndian.PutUint32(frame[off+20:off+24], hdr.Length)
	binary.LittleEndian.PutUint32(frame[off+24:off+28], hdr.ErrorCode)
	binary.LittleEndian.PutUint32(frame[off+28:off+32], hdr.InvokeID)
	copy(frame[off+AMSHeaderLen:], payload)
	return frame
}

// ParseAMSTCPFrame validates and splits a complete AMS/TCP frame.
func ParseAMSTCPFrame(frame []byte) (AMSHeader, []byte, error) {
	var hdr AMSHeader
	if len(frame) < AMSTCPHeaderLen+AMSHeaderLen {
		return hdr, nil, fmt.Errorf(core.Tr("AMS/TCP 帧过短: %d B（至少 %d B）", "AMS/TCP frame too short: %d B (min %d B)"), len(frame), AMSTCPHeaderLen+AMSHeaderLen)
	}
	amsLen := binary.LittleEndian.Uint32(frame[2:6])
	if amsLen < AMSHeaderLen {
		return hdr, nil, fmt.Errorf(core.Tr("AMS/TCP 长度字段过小: %d", "AMS/TCP length field too small: %d"), amsLen)
	}
	if int(AMSTCPHeaderLen+amsLen) > len(frame) {
		return hdr, nil, fmt.Errorf(core.Tr("AMS/TCP 帧不完整: 声明 %d B，实际 %d B", "AMS/TCP frame incomplete: declared %d B, got %d B"), AMSTCPHeaderLen+amsLen, len(frame))
	}
	off := AMSTCPHeaderLen
	copy(hdr.TargetNetID[:], frame[off:off+6])
	hdr.TargetPort = binary.LittleEndian.Uint16(frame[off+6 : off+8])
	copy(hdr.SourceNetID[:], frame[off+8:off+14])
	hdr.SourcePort = binary.LittleEndian.Uint16(frame[off+14 : off+16])
	hdr.CommandID = binary.LittleEndian.Uint16(frame[off+16 : off+18])
	hdr.StateFlags = binary.LittleEndian.Uint16(frame[off+18 : off+20])
	hdr.Length = binary.LittleEndian.Uint32(frame[off+20 : off+24])
	hdr.ErrorCode = binary.LittleEndian.Uint32(frame[off+24 : off+28])
	hdr.InvokeID = binary.LittleEndian.Uint32(frame[off+28 : off+32])
	payloadStart := off + AMSHeaderLen
	payloadEnd := AMSTCPHeaderLen + int(amsLen)
	if hdr.Length != uint32(payloadEnd-payloadStart) {
		return hdr, nil, fmt.Errorf(core.Tr("AMS cbData (%d) 与 AMS/TCP 载荷长度 (%d) 不一致", "AMS cbData (%d) mismatches AMS/TCP payload length (%d)"), hdr.Length, payloadEnd-payloadStart)
	}
	return hdr, frame[payloadStart:payloadEnd], nil
}

// ReadAMSTCPFrame reads one complete AMS/TCP frame from a TCP stream.
func ReadAMSTCPFrame(r io.Reader) ([]byte, error) {
	var tcpHdr [AMSTCPHeaderLen]byte
	if _, err := io.ReadFull(r, tcpHdr[:]); err != nil {
		return nil, err
	}
	amsLen := binary.LittleEndian.Uint32(tcpHdr[2:6])
	if amsLen < AMSHeaderLen || amsLen > MaxAMSFrameLen {
		return nil, fmt.Errorf(core.Tr("非法 AMS/TCP 帧长度: %d", "Invalid AMS/TCP frame length: %d"), amsLen)
	}
	frame := make([]byte, AMSTCPHeaderLen+int(amsLen))
	copy(frame[:AMSTCPHeaderLen], tcpHdr[:])
	if _, err := io.ReadFull(r, frame[AMSTCPHeaderLen:]); err != nil {
		return nil, err
	}
	return frame, nil
}

// DeviceInfo represents ADS ReadDeviceInfo (Cmd 1) response fields.
type DeviceInfo struct {
	Result       uint32 `json:"result"`
	MajorVersion uint8  `json:"majorVersion"`
	MinorVersion uint8  `json:"minorVersion"`
	Build        uint16 `json:"build"`
	DeviceName   string `json:"deviceName"`
}

func EncodeReadDeviceInfoResp(info DeviceInfo) []byte {
	buf := make([]byte, 24)
	binary.LittleEndian.PutUint32(buf[0:4], info.Result)
	buf[4] = info.MajorVersion
	buf[5] = info.MinorVersion
	binary.LittleEndian.PutUint16(buf[6:8], info.Build)
	name := info.DeviceName
	if len(name) > 15 {
		name = name[:15]
	}
	copy(buf[8:24], name)
	return buf
}

func DecodeReadDeviceInfoResp(payload []byte) (DeviceInfo, error) {
	if len(payload) < 24 {
		return DeviceInfo{}, errors.New(core.Tr("ReadDeviceInfo 响应载荷不足 24 字节", "ReadDeviceInfo response payload shorter than 24 bytes"))
	}
	rawName := payload[8:24]
	name := strings.TrimRight(string(rawName), "\x00 ")
	return DeviceInfo{
		Result:       binary.LittleEndian.Uint32(payload[0:4]),
		MajorVersion: payload[4],
		MinorVersion: payload[5],
		Build:        binary.LittleEndian.Uint16(payload[6:8]),
		DeviceName:   name,
	}, nil
}

func EncodeReadReq(indexGroup, indexOffset, length uint32) []byte {
	buf := make([]byte, 12)
	binary.LittleEndian.PutUint32(buf[0:4], indexGroup)
	binary.LittleEndian.PutUint32(buf[4:8], indexOffset)
	binary.LittleEndian.PutUint32(buf[8:12], length)
	return buf
}

func EncodeReadResp(result uint32, data []byte) []byte {
	buf := make([]byte, 8+len(data))
	binary.LittleEndian.PutUint32(buf[0:4], result)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(data)))
	copy(buf[8:], data)
	return buf
}

func DecodeDataResp(payload []byte) (uint32, []byte, error) {
	if len(payload) < 8 {
		return 0, nil, errors.New(core.Tr("ADS 数据响应载荷不足 8 字节", "ADS data response payload shorter than 8 bytes"))
	}
	res := binary.LittleEndian.Uint32(payload[0:4])
	n := binary.LittleEndian.Uint32(payload[4:8])
	if int(8+n) > len(payload) {
		return res, nil, fmt.Errorf(core.Tr("ADS 数据响应长度越界: 声明 %d B，实际 %d B", "ADS data response length out of bounds: declared %d B, got %d B"), n, len(payload)-8)
	}
	out := make([]byte, n)
	copy(out, payload[8:8+n])
	return res, out, nil
}

func EncodeWriteReq(indexGroup, indexOffset uint32, data []byte) []byte {
	buf := make([]byte, 12+len(data))
	binary.LittleEndian.PutUint32(buf[0:4], indexGroup)
	binary.LittleEndian.PutUint32(buf[4:8], indexOffset)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(len(data)))
	copy(buf[12:], data)
	return buf
}

func EncodeResultResp(result uint32) []byte {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], result)
	return buf[:]
}

func DecodeResultResp(payload []byte) (uint32, error) {
	if len(payload) < 4 {
		return 0, errors.New(core.Tr("ADS 结果响应载荷不足 4 字节", "ADS result response payload shorter than 4 bytes"))
	}
	return binary.LittleEndian.Uint32(payload[0:4]), nil
}

func EncodeReadStateResp(result uint32, adsState, deviceState uint16) []byte {
	var buf [8]byte
	binary.LittleEndian.PutUint32(buf[0:4], result)
	binary.LittleEndian.PutUint16(buf[4:6], adsState)
	binary.LittleEndian.PutUint16(buf[6:8], deviceState)
	return buf[:]
}

func DecodeReadStateResp(payload []byte) (uint32, uint16, uint16, error) {
	if len(payload) < 8 {
		return 0, 0, 0, errors.New(core.Tr("ReadState 响应载荷不足 8 字节", "ReadState response payload shorter than 8 bytes"))
	}
	return binary.LittleEndian.Uint32(payload[0:4]),
		binary.LittleEndian.Uint16(payload[4:6]),
		binary.LittleEndian.Uint16(payload[6:8]),
		nil
}

func EncodeWriteControlReq(adsState, deviceState uint16, data []byte) []byte {
	buf := make([]byte, 8+len(data))
	binary.LittleEndian.PutUint16(buf[0:2], adsState)
	binary.LittleEndian.PutUint16(buf[2:4], deviceState)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(data)))
	copy(buf[8:], data)
	return buf
}

func EncodeAddNotificationReq(indexGroup, indexOffset, length, transMode, maxDelay100ns, cycleTime100ns uint32) []byte {
	buf := make([]byte, 40)
	binary.LittleEndian.PutUint32(buf[0:4], indexGroup)
	binary.LittleEndian.PutUint32(buf[4:8], indexOffset)
	binary.LittleEndian.PutUint32(buf[8:12], length)
	binary.LittleEndian.PutUint32(buf[12:16], transMode)
	binary.LittleEndian.PutUint32(buf[16:20], maxDelay100ns)
	binary.LittleEndian.PutUint32(buf[20:24], cycleTime100ns)
	// bytes 24..39 reserved (0)
	return buf
}

func EncodeAddNotificationResp(result, handle uint32) []byte {
	var buf [8]byte
	binary.LittleEndian.PutUint32(buf[0:4], result)
	binary.LittleEndian.PutUint32(buf[4:8], handle)
	return buf[:]
}

func DecodeAddNotificationResp(payload []byte) (uint32, uint32, error) {
	if len(payload) < 8 {
		return 0, 0, errors.New(core.Tr("AddDeviceNotification 响应载荷不足 8 字节", "AddDeviceNotification response payload shorter than 8 bytes"))
	}
	return binary.LittleEndian.Uint32(payload[0:4]), binary.LittleEndian.Uint32(payload[4:8]), nil
}

func EncodeDelNotificationReq(handle uint32) []byte {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], handle)
	return buf[:]
}

func EncodeReadWriteReq(indexGroup, indexOffset, readLen uint32, writeData []byte) []byte {
	buf := make([]byte, 16+len(writeData))
	binary.LittleEndian.PutUint32(buf[0:4], indexGroup)
	binary.LittleEndian.PutUint32(buf[4:8], indexOffset)
	binary.LittleEndian.PutUint32(buf[8:12], readLen)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(writeData)))
	copy(buf[16:], writeData)
	return buf
}

// NotificationSample is one handle/value pair inside a DeviceNotification stamp.
type NotificationSample struct {
	Handle uint32
	Data   []byte
}

// NotificationStamp groups samples under a single Windows FILETIME timestamp.
type NotificationStamp struct {
	Timestamp uint64
	Samples   []NotificationSample
}

// EncodeDeviceNotification encodes a Cmd 8 payload.
// Per Beckhoff NotificationDispatcher.cpp, the leading Length field equals
// (totalPayloadLen - 4), i.e., it excludes its own 4 bytes.
func EncodeDeviceNotification(stamps []NotificationStamp) []byte {
	innerLen := 4 // stamps count
	for _, st := range stamps {
		innerLen += 12 // timestamp(8) + sampleCount(4)
		for _, sm := range st.Samples {
			innerLen += 8 + len(sm.Data) // handle(4) + size(4) + data
		}
	}
	buf := make([]byte, 4+innerLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(innerLen))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(stamps)))
	off := 8
	for _, st := range stamps {
		binary.LittleEndian.PutUint64(buf[off:off+8], st.Timestamp)
		binary.LittleEndian.PutUint32(buf[off+8:off+12], uint32(len(st.Samples)))
		off += 12
		for _, sm := range st.Samples {
			binary.LittleEndian.PutUint32(buf[off:off+4], sm.Handle)
			binary.LittleEndian.PutUint32(buf[off+4:off+8], uint32(len(sm.Data)))
			off += 8
			copy(buf[off:off+len(sm.Data)], sm.Data)
			off += len(sm.Data)
		}
	}
	return buf
}

// DecodeDeviceNotification parses a Cmd 8 payload.
func DecodeDeviceNotification(payload []byte) ([]NotificationStamp, error) {
	if len(payload) < 8 {
		return nil, errors.New(core.Tr("DeviceNotification 载荷不足 8 字节", "DeviceNotification payload shorter than 8 bytes"))
	}
	declaredLen := binary.LittleEndian.Uint32(payload[0:4])
	if int(declaredLen) > len(payload)-4 {
		return nil, fmt.Errorf(core.Tr("DeviceNotification 长度越界: 声明 %d B，可用 %d B", "DeviceNotification length out of bounds: declared %d B, available %d B"), declaredLen, len(payload)-4)
	}
	end := 4 + int(declaredLen)
	stampCnt := binary.LittleEndian.Uint32(payload[4:8])
	off := 8
	stamps := make([]NotificationStamp, 0, min(int(stampCnt), 64))
	for i := uint32(0); i < stampCnt; i++ {
		if off+12 > end {
			return nil, errors.New(core.Tr("DeviceNotification Stamp 头截断", "DeviceNotification stamp header truncated"))
		}
		ts := binary.LittleEndian.Uint64(payload[off : off+8])
		sampleCnt := binary.LittleEndian.Uint32(payload[off+8 : off+12])
		off += 12
		samples := make([]NotificationSample, 0, min(int(sampleCnt), 64))
		for j := uint32(0); j < sampleCnt; j++ {
			if off+8 > end {
				return nil, errors.New(core.Tr("DeviceNotification Sample 头截断", "DeviceNotification sample header truncated"))
			}
			h := binary.LittleEndian.Uint32(payload[off : off+4])
			sz := binary.LittleEndian.Uint32(payload[off+4 : off+8])
			off += 8
			if off+int(sz) > end {
				return nil, errors.New(core.Tr("DeviceNotification Sample 数据截断", "DeviceNotification sample data truncated"))
			}
			data := make([]byte, sz)
			copy(data, payload[off:off+int(sz)])
			off += int(sz)
			samples = append(samples, NotificationSample{Handle: h, Data: data})
		}
		stamps = append(stamps, NotificationStamp{Timestamp: ts, Samples: samples})
	}
	return stamps, nil
}

// FileTimeNow returns the current UTC time in Windows FILETIME units (100ns since 1601-01-01).
func FileTimeNow() uint64 {
	now := time.Now().UTC()
	sec := now.Unix() + fileTimeEpochDeltaSec
	return uint64(sec)*10_000_000 + uint64(now.Nanosecond()/100)
}

// FileTimeToTime converts a Windows FILETIME value to UTC time.
func FileTimeToTime(ft uint64) time.Time {
	sec := int64(ft/10_000_000) - fileTimeEpochDeltaSec
	nsec := int64((ft % 10_000_000) * 100)
	return time.Unix(sec, nsec).UTC()
}

// NormalizeDataType canonicalizes PLC data type names.
func NormalizeDataType(dt string) string {
	s := strings.ToUpper(strings.TrimSpace(dt))
	switch {
	case s == "BOOL" || s == "BOOLEAN":
		return "BOOL"
	case s == "BYTE" || s == "USINT" || s == "UINT8" || s == "SINT":
		return "BYTE"
	case s == "INT" || s == "INT16":
		return "INT"
	case s == "UINT" || s == "WORD" || s == "UINT16":
		return "UINT"
	case s == "DINT" || s == "INT32":
		return "DINT"
	case s == "UDINT" || s == "DWORD" || s == "UINT32":
		return "UDINT"
	case s == "ULINT" || s == "LWORD" || s == "UINT64":
		return "ULINT"
	case s == "REAL" || s == "FLOAT" || s == "FLOAT32":
		return "REAL"
	case s == "LREAL" || s == "DOUBLE" || s == "FLOAT64":
		return "LREAL"
	case strings.HasPrefix(s, "STRING"):
		return "STRING"
	case s == "HEX" || s == "BYTES" || s == "RAW":
		return "HEX"
	default:
		return "HEX"
	}
}

func DataTypeCode(dt string) uint32 {
	switch NormalizeDataType(dt) {
	case "BOOL":
		return ADSTBool
	case "BYTE":
		return ADSTByte
	case "INT":
		return ADSTInt
	case "UINT":
		return ADSTWord
	case "DINT":
		return ADSTDInt
	case "UDINT":
		return ADSTDWord
	case "ULINT":
		return ADSTLWord
	case "REAL":
		return ADSTReal
	case "LREAL":
		return ADSTLReal
	case "STRING":
		return ADSTString
	default:
		return ADSTByte
	}
}

func DataTypeSize(dt string) uint32 {
	switch NormalizeDataType(dt) {
	case "BOOL", "BYTE":
		return 1
	case "INT", "UINT":
		return 2
	case "DINT", "UDINT", "REAL":
		return 4
	case "ULINT", "LREAL":
		return 8
	case "STRING":
		return 32
	default:
		return 4
	}
}

// EncodeTypedValue encodes a string value into little-endian ADS wire bytes.
func EncodeTypedValue(dt, value string, size uint32) ([]byte, error) {
	t := NormalizeDataType(dt)
	s := strings.TrimSpace(value)
	switch t {
	case "BOOL":
		var b byte
		switch strings.ToLower(s) {
		case "1", "true", "on", "yes":
			b = 1
		case "0", "false", "off", "no", "":
			b = 0
		default:
			return nil, fmt.Errorf(core.Tr("无效的 BOOL 值: %q", "Invalid BOOL value: %q"), value)
		}
		return []byte{b}, nil
	case "BYTE":
		v, err := strconv.ParseUint(s, 0, 8)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 BYTE 值: %q", "Invalid BYTE value: %q"), value)
		}
		return []byte{byte(v)}, nil
	case "INT":
		v, err := strconv.ParseInt(s, 0, 16)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 INT 值: %q", "Invalid INT value: %q"), value)
		}
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(int16(v)))
		return b[:], nil
	case "UINT":
		v, err := strconv.ParseUint(s, 0, 16)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 UINT/WORD 值: %q", "Invalid UINT/WORD value: %q"), value)
		}
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(v))
		return b[:], nil
	case "DINT":
		v, err := strconv.ParseInt(s, 0, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 DINT 值: %q", "Invalid DINT value: %q"), value)
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(int32(v)))
		return b[:], nil
	case "UDINT":
		v, err := strconv.ParseUint(s, 0, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 UDINT/DWORD 值: %q", "Invalid UDINT/DWORD value: %q"), value)
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		return b[:], nil
	case "ULINT":
		v, err := strconv.ParseUint(s, 0, 64)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 ULINT/LWORD 值: %q", "Invalid ULINT/LWORD value: %q"), value)
		}
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return b[:], nil
	case "REAL":
		v, err := strconv.ParseFloat(s, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 REAL 值: %q", "Invalid REAL value: %q"), value)
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(v)))
		return b[:], nil
	case "LREAL":
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效的 LREAL 值: %q", "Invalid LREAL value: %q"), value)
		}
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(v))
		return b[:], nil
	case "STRING":
		n := size
		if n == 0 {
			n = uint32(len(value) + 1)
			if n < 32 {
				n = 32
			}
		}
		buf := make([]byte, n)
		copy(buf, value)
		if n > 0 && len(value) >= int(n) {
			buf[n-1] = 0
		}
		return buf, nil
	default:
		raw, err := core.ParseHexString(s)
		if err != nil {
			return nil, err
		}
		if size > 0 && len(raw) < int(size) {
			padded := make([]byte, size)
			copy(padded, raw)
			return padded, nil
		}
		return raw, nil
	}
}

// DecodeTypedValue renders raw ADS bytes according to the requested data type.
func DecodeTypedValue(dt string, raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	switch NormalizeDataType(dt) {
	case "BOOL":
		if raw[0] != 0 {
			return "true"
		}
		return "false"
	case "BYTE":
		return strconv.FormatUint(uint64(raw[0]), 10)
	case "INT":
		if len(raw) >= 2 {
			return strconv.FormatInt(int64(int16(binary.LittleEndian.Uint16(raw[:2]))), 10)
		}
	case "UINT":
		if len(raw) >= 2 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint16(raw[:2])), 10)
		}
	case "DINT":
		if len(raw) >= 4 {
			return strconv.FormatInt(int64(int32(binary.LittleEndian.Uint32(raw[:4]))), 10)
		}
	case "UDINT":
		if len(raw) >= 4 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw[:4])), 10)
		}
	case "ULINT":
		if len(raw) >= 8 {
			return strconv.FormatUint(binary.LittleEndian.Uint64(raw[:8]), 10)
		}
	case "REAL":
		if len(raw) >= 4 {
			return strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[:4]))), 'f', -1, 32)
		}
	case "LREAL":
		if len(raw) >= 8 {
			return strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(raw[:8])), 'f', -1, 64)
		}
	case "STRING":
		if idx := strings.IndexByte(string(raw), 0); idx >= 0 {
			return string(raw[:idx])
		}
		return string(raw)
	}
	return core.FormatHexBytes(raw)
}

// ParseFloatValue converts raw ADS bytes to float64 for simulation rules.
func ParseFloatValue(dt string, raw []byte) float64 {
	if len(raw) == 0 {
		return 0
	}
	switch NormalizeDataType(dt) {
	case "BOOL":
		if raw[0] != 0 {
			return 1
		}
		return 0
	case "BYTE":
		return float64(raw[0])
	case "INT":
		if len(raw) >= 2 {
			return float64(int16(binary.LittleEndian.Uint16(raw[:2])))
		}
	case "UINT":
		if len(raw) >= 2 {
			return float64(binary.LittleEndian.Uint16(raw[:2]))
		}
	case "DINT":
		if len(raw) >= 4 {
			return float64(int32(binary.LittleEndian.Uint32(raw[:4])))
		}
	case "UDINT":
		if len(raw) >= 4 {
			return float64(binary.LittleEndian.Uint32(raw[:4]))
		}
	case "ULINT":
		if len(raw) >= 8 {
			return float64(binary.LittleEndian.Uint64(raw[:8]))
		}
	case "REAL":
		if len(raw) >= 4 {
			return float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[:4])))
		}
	case "LREAL":
		if len(raw) >= 8 {
			return math.Float64frombits(binary.LittleEndian.Uint64(raw[:8]))
		}
	}
	return 0
}

// EncodeFloatValue writes float64 into little-endian bytes for a given PLC data type.
func EncodeFloatValue(dt string, val float64, size uint32) []byte {
	switch NormalizeDataType(dt) {
	case "BOOL":
		if val >= 0.5 {
			return []byte{1}
		}
		return []byte{0}
	case "BYTE":
		return []byte{byte(val)}
	case "INT":
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(int16(math.Round(val))))
		return b[:]
	case "UINT":
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(math.Round(val)))
		return b[:]
	case "DINT":
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(int32(math.Round(val))))
		return b[:]
	case "UDINT":
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(math.Round(val)))
		return b[:]
	case "ULINT":
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(math.Round(val)))
		return b[:]
	case "REAL":
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(val)))
		return b[:]
	case "LREAL":
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(val))
		return b[:]
	case "STRING":
		s := fmt.Sprintf("%.2f", val)
		b, _ := EncodeTypedValue("STRING", s, size)
		return b
	default:
		if size == 0 {
			size = 4
		}
		buf := make([]byte, size)
		if size >= 4 {
			binary.LittleEndian.PutUint32(buf[:4], math.Float32bits(float32(val)))
		}
		return buf
	}
}

func CmdName(cmd uint16) string {
	switch cmd {
	case CmdInvalid:
		return "INVALID"
	case CmdReadDeviceInfo:
		return "ReadDeviceInfo"
	case CmdRead:
		return "Read"
	case CmdWrite:
		return "Write"
	case CmdReadState:
		return "ReadState"
	case CmdWriteControl:
		return "WriteControl"
	case CmdAddDeviceNotification:
		return "AddDeviceNotification"
	case CmdDelDeviceNotification:
		return "DeleteDeviceNotification"
	case CmdDeviceNotification:
		return "DeviceNotification"
	case CmdReadWrite:
		return "ReadWrite"
	default:
		return fmt.Sprintf("CMD_%d", cmd)
	}
}

func CmdOpKey(cmd uint16) string {
	switch cmd {
	case CmdReadDeviceInfo:
		return "READ_DEVICE_INFO"
	case CmdRead:
		return "READ"
	case CmdWrite:
		return "WRITE"
	case CmdReadState:
		return "READ_STATE"
	case CmdWriteControl:
		return "WRITE_CONTROL"
	case CmdAddDeviceNotification:
		return "ADD_NOTIFICATION"
	case CmdDelDeviceNotification:
		return "DEL_NOTIFICATION"
	case CmdDeviceNotification:
		return "DEVICE_NOTIFICATION"
	case CmdReadWrite:
		return "READ_WRITE"
	default:
		return fmt.Sprintf("CMD_%d", cmd)
	}
}

func StateName(st uint16) string {
	switch st {
	case ADSStateInvalid:
		return "INVALID"
	case ADSStateIdle:
		return "IDLE"
	case ADSStateReset:
		return "RESET"
	case ADSStateInit:
		return "INIT"
	case ADSStateStart:
		return "START"
	case ADSStateRun:
		return "RUN"
	case ADSStateStop:
		return "STOP"
	case ADSStateSaveCfg:
		return "SAVECFG"
	case ADSStateLoadCfg:
		return "LOADCFG"
	case ADSStatePowerFailure:
		return "POWERFAILURE"
	case ADSStatePowerGood:
		return "POWERGOOD"
	case ADSStateError:
		return "ERROR"
	case ADSStateShutdown:
		return "SHUTDOWN"
	case ADSStateSuspend:
		return "SUSPEND"
	case ADSStateResume:
		return "RESUME"
	case ADSStateConfig:
		return "CONFIG"
	case ADSStateReconfig:
		return "RECONFIG"
	case ADSStateStopping:
		return "STOPPING"
	case ADSStateIncompatible:
		return "INCOMPATIBLE"
	case ADSStateException:
		return "EXCEPTION"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", st)
	}
}

func ParseADSState(s string) (uint16, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "RUN":
		return ADSStateRun, nil
	case "STOP":
		return ADSStateStop, nil
	case "CONFIG":
		return ADSStateConfig, nil
	case "RESET":
		return ADSStateReset, nil
	case "IDLE":
		return ADSStateIdle, nil
	case "START":
		return ADSStateStart, nil
	case "RECONFIG":
		return ADSStateReconfig, nil
	case "INIT":
		return ADSStateInit, nil
	case "ERROR":
		return ADSStateError, nil
	}
	v, err := strconv.ParseUint(u, 0, 16)
	if err != nil {
		return 0, fmt.Errorf(core.Tr("无效的 ADS 状态: %q", "Invalid ADS state: %q"), s)
	}
	return uint16(v), nil
}

func TransModeName(mode uint32) string {
	switch mode {
	case TransNoTrans:
		return "NOTRANS"
	case TransClientCycle:
		return "CLIENTCYCLE"
	case TransClientOnCha:
		return "CLIENTONCHA"
	case TransServerCycle:
		return "SERVERCYCLE"
	case TransServerOnCha:
		return "SERVERONCHA"
	case TransServerCycle2:
		return "SERVERCYCLE2"
	case TransServerOnCha2:
		return "SERVERONCHA2"
	case TransClient1Req:
		return "CLIENT1REQ"
	default:
		return fmt.Sprintf("MODE(%d)", mode)
	}
}

func IndexGroupName(grp uint32) string {
	switch grp {
	case GrpMBytes:
		return "%M (MB)"
	case GrpMBits:
		return "%MX (M Bit)"
	case GrpMXCompat:
		return "%MX (0x4040)"
	case GrpSymHndByName:
		return "SYM_HNDBYNAME"
	case GrpSymValByName:
		return "SYM_VALBYNAME"
	case GrpSymValByHnd:
		return "SYM_VALBYHND"
	case GrpSymReleaseHnd:
		return "SYM_RELEASEHND"
	case GrpSymInfoByName:
		return "SYM_INFOBYNAME"
	case GrpSymInfoByNameEx:
		return "SYM_INFOBYNAMEEX"
	case GrpSymUpload:
		return "SYM_UPLOAD"
	case GrpSymUploadInfo:
		return "SYM_UPLOADINFO"
	case GrpIOImageRWIB:
		return "%I (IB)"
	case GrpIOImageRWIX:
		return "%IX (I Bit)"
	case GrpIOImageRISize:
		return "IOIMAGE_RISIZE"
	case GrpIOImageRWOB:
		return "%Q (OB)"
	case GrpIOImageRWOX:
		return "%QX (Q Bit)"
	case GrpIOImageROSize:
		return "IOIMAGE_ROSIZE"
	case GrpSumUpRead:
		return "SUMUP_READ"
	case GrpSumUpWrite:
		return "SUMUP_WRITE"
	case GrpSumUpReadWrite:
		return "SUMUP_READWRITE"
	case GrpSumUpReadEx:
		return "SUMUP_READEX"
	case GrpSumUpReadEx2:
		return "SUMUP_READEX2"
	case GrpDeviceData:
		return "DEVICE_DATA"
	default:
		return fmt.Sprintf("0x%04X", grp)
	}
}

func ErrorCodeName(code uint32) string {
	switch code {
	case ErrNoError:
		return "NO_ERROR"
	case ErrTargetPortNotFound:
		return "GLOBALERR_TARGET_PORT"
	case ErrTargetMachineNotFound:
		return "GLOBALERR_MISSING_ROUTE"
	case ErrUnknownCmdID:
		return "ERR_UNKNOWNCMDID"
	case ErrInvalidAMSLength:
		return "ERR_INVALIDAMSLENGTH"
	case ErrInvalidAMSNetID:
		return "ERR_INVALIDAMSNETID"
	case ErrPortAlreadyInUse:
		return "ROUTERERR_PORTALREADYINUSE"
	case ErrPortNotRegistered:
		return "ROUTERERR_NOTREGISTERED"
	case ErrDeviceError:
		return "ADSERR_DEVICE_ERROR"
	case ErrDeviceSrvNotSupp:
		return "ADSERR_DEVICE_SRVNOTSUPP"
	case ErrDeviceInvalidGrp:
		return "ADSERR_DEVICE_INVALIDGRP"
	case ErrDeviceInvalidOffset:
		return "ADSERR_DEVICE_INVALIDOFFSET"
	case ErrDeviceInvalidAccess:
		return "ADSERR_DEVICE_INVALIDACCESS"
	case ErrDeviceInvalidSize:
		return "ADSERR_DEVICE_INVALIDSIZE"
	case ErrDeviceInvalidData:
		return "ADSERR_DEVICE_INVALIDDATA"
	case ErrDeviceNotReady:
		return "ADSERR_DEVICE_NOTREADY"
	case ErrDeviceBusy:
		return "ADSERR_DEVICE_BUSY"
	case ErrDeviceInvalidParm:
		return "ADSERR_DEVICE_INVALIDPARM"
	case ErrDeviceNotFound:
		return "ADSERR_DEVICE_NOTFOUND"
	case ErrDeviceSymbolNotFound:
		return "ADSERR_DEVICE_SYMBOLNOTFOUND"
	case ErrDeviceSymbolVerInvalid:
		return "ADSERR_DEVICE_SYMBOLVERSIONINVALID"
	case ErrDeviceInvalidState:
		return "ADSERR_DEVICE_INVALIDSTATE"
	case ErrDeviceTransNotSupp:
		return "ADSERR_DEVICE_TRANSMODENOTSUPP"
	case ErrDeviceNotifyHndInvalid:
		return "ADSERR_DEVICE_NOTIFYHNDINVALID"
	case ErrDeviceNoMoreHdls:
		return "ADSERR_DEVICE_NOMOREHDLS"
	case ErrDeviceTimeout:
		return "ADSERR_DEVICE_TIMEOUT"
	case ErrClientSyncTimeout:
		return "ADSERR_CLIENT_SYNCTIMEOUT"
	case ErrClientSyncResInvalid:
		return "ADSERR_CLIENT_SYNCRESINVALID"
	default:
		return fmt.Sprintf("0x%04X", code)
	}
}

func ParseUint32Auto(s string) (uint32, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func formatASCIIOrHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	trimmed := strings.TrimRight(string(b), "\x00")
	printable := len(trimmed) > 0
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] > 0x7E {
			printable = false
			break
		}
	}
	if printable {
		return trimmed
	}
	if len(b) > 32 {
		return strings.ToUpper(hex.EncodeToString(b[:32])) + "..."
	}
	return core.FormatHexBytes(b)
}
