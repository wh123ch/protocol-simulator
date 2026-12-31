package rdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// MCS channel and identifier constants (ITU-T T.125 / MS-RDPBCGR).
const (
	MCSOriginatorID       uint16 = 1002 // 0x03EA
	MCSGlobalChannelID    uint16 = 1003 // 0x03EB (I/O channel)
	MCSUserIDOffset       uint16 = 1001
	MCSBaseStaticChanID   uint16 = 1004
	MCSMaxStaticChannels         = 31
	MCSNodeIDServer       uint16 = 0x79F3
)

// DomainMCSPDU choice numbers (high 6 bits).
const (
	MCSPDU_ErectDomainRequest          byte = 1
	MCSPDU_DisconnectProviderUltimatum byte = 8
	MCSPDU_AttachUserRequest           byte = 10
	MCSPDU_AttachUserConfirm           byte = 11
	MCSPDU_ChannelJoinRequest          byte = 14
	MCSPDU_ChannelJoinConfirm          byte = 15
	MCSPDU_SendDataRequest             byte = 25
	MCSPDU_SendDataIndication          byte = 26
)

// DisconnectProviderUltimatum reasons (ITU-T T.125).
const (
	MCSReasonDomainDisconnected byte = 0
	MCSReasonProviderInitiated  byte = 2
	MCSReasonUserRequested      byte = 3
)

// GCC User Data Block types (TS_UD_HEADER.type, MS-RDPBCGR 2.2.1.3 / 2.2.1.4).
const (
	TagCSCore           uint16 = 0xC001
	TagCSSecurity       uint16 = 0xC002
	TagCSNet            uint16 = 0xC003
	TagCSCluster        uint16 = 0xC004
	TagCSMonitor        uint16 = 0xC005
	TagCSMCSMsgChannel  uint16 = 0xC006
	TagCSMonitorEx      uint16 = 0xC008
	TagCSMultitransport uint16 = 0xC00A

	TagSCCore           uint16 = 0x0C01
	TagSCSecurity       uint16 = 0x0C02
	TagSCNet            uint16 = 0x0C03
	TagSCMCSMsgChannel  uint16 = 0x0C04
	TagSCMultitransport uint16 = 0x0C08
)

// GCC color depths & flags.
const (
	RNSUDColor4BPP     uint16 = 0xCA00
	RNSUDColor8BPP     uint16 = 0xCA01
	RNSUDColor16BPP555 uint16 = 0xCA02
	RNSUDColor16BPP565 uint16 = 0xCA03
	RNSUDColor24BPP    uint16 = 0xCA04

	RNSUD24BPPSupport uint16 = 0x0001
	RNSUD16BPPSupport uint16 = 0x0002
	RNSUD15BPPSupport uint16 = 0x0004
	RNSUD32BPPSupport uint16 = 0x0008

	EarlyCapCS_ErrInfo          uint16 = 0x0001
	EarlyCapCS_Want32BPP        uint16 = 0x0002
	EarlyCapCS_MonitorLayout    uint16 = 0x0040
	EarlyCapCS_DynvcGfx         uint16 = 0x0100
	EarlyCapCS_SkipChannelJoin  uint16 = 0x0800
	EarlyCapSC_SkipChannelJoin  uint32 = 0x00000008

	RDPVersion5Plus uint32 = 0x00080004

	ConnTypeLAN uint8 = 0x06

	ChanOptInitialized  uint32 = 0x80000000
	ChanOptEncryptRDP   uint32 = 0x40000000
	ChanOptEncryptSC    uint32 = 0x20000000
	ChanOptEncryptCS    uint32 = 0x10000000
	ChanOptPriHigh      uint32 = 0x08000000
	ChanOptPriMed       uint32 = 0x04000000
	ChanOptPriLow       uint32 = 0x02000000
	ChanOptCompressRDP  uint32 = 0x00800000
	ChanOptCompress     uint32 = 0x00400000
	ChanOptShowProtocol uint32 = 0x00200000
)

var (
	t124OID  = []byte{0, 0, 20, 124, 0, 1}
	h221CS   = []byte{'D', 'u', 'c', 'a'}
	h221SC   = []byte{'M', 'c', 'D', 'n'}
)

// DomainParams represents T.125 MCS DomainParameters.
type DomainParams struct {
	MaxChannelIDs   uint32 `json:"maxChannelIds"`
	MaxUserIDs      uint32 `json:"maxUserIds"`
	MaxTokenIDs     uint32 `json:"maxTokenIds"`
	NumPriorities   uint32 `json:"numPriorities"`
	MinThroughput   uint32 `json:"minThroughput"`
	MaxHeight       uint32 `json:"maxHeight"`
	MaxMCSPDUsize   uint32 `json:"maxMcspduSize"`
	ProtocolVersion uint32 `json:"protocolVersion"`
}

func defaultTargetDomainParams() DomainParams {
	return DomainParams{34, 2, 0, 1, 0, 1, 65535, 2}
}

func defaultMinDomainParams() DomainParams {
	return DomainParams{1, 1, 1, 1, 0, 1, 1056, 2}
}

func defaultMaxDomainParams() DomainParams {
	return DomainParams{65535, 64535, 65535, 1, 0, 1, 65535, 2}
}

func defaultServerDomainParams() DomainParams {
	return DomainParams{34, 3, 0, 1, 0, 1, 65528, 2}
}

// ChannelDef represents a static virtual channel definition from CS_NET.
type ChannelDef struct {
	Name      string `json:"name"`
	Options   uint32 `json:"options"`
	ChannelID uint16 `json:"channelId,omitempty"`
}

// GCCClientData holds parsed Client GCC Conference Create data blocks.
type GCCClientData struct {
	Version                uint32
	DesktopWidth           uint16
	DesktopHeight          uint16
	ColorDepth             uint16
	SASSequence            uint16
	KeyboardLayout         uint32
	ClientBuild            uint32
	ClientName             string
	KeyboardType           uint32
	KeyboardSubType        uint32
	KeyboardFunctionKey    uint32
	PostBeta2ColorDepth    uint16
	ClientProductID        uint16
	SerialNumber           uint32
	HighColorDepth         uint16
	SupportedColorDepths   uint16
	EarlyCapabilityFlags   uint16
	ConnectionType         uint8
	HasServerSelectedProto bool
	ServerSelectedProtocol uint32
	DesktopScaleFactor     uint32
	DeviceScaleFactor      uint32
	EncryptionMethods      uint32
	ExtEncryptionMethods   uint32
	Channels               []ChannelDef
	HasMCSMsgChannel       bool
	BlockTypes             []uint16
}

// GCCServerData holds parsed/encoded Server GCC Conference Create data blocks.
type GCCServerData struct {
	Version                  uint32       `json:"version"`
	ClientRequestedProtocols uint32       `json:"clientRequestedProtocols"`
	EarlyCapabilityFlags     uint32       `json:"earlyCapabilityFlags"`
	EncryptionMethod         uint32       `json:"encryptionMethod"`
	EncryptionLevel          uint32       `json:"encryptionLevel"`
	ServerRandomLen          uint32       `json:"serverRandomLen,omitempty"`
	ServerCertLen            uint32       `json:"serverCertLen,omitempty"`
	MCSChannelID             uint16       `json:"mcsChannelId"`
	ChannelIDs               []uint16     `json:"channelIds"`
	Channels                 []ChannelDef `json:"channels,omitempty"`
	MsgChannelID             uint16       `json:"msgChannelId,omitempty"`
	BlockTypes               []uint16     `json:"blockTypes,omitempty"`
}

// MCSConnectInitial holds a decoded MCS Connect-Initial + GCC payload.
type MCSConnectInitial struct {
	CallingDomainSelector []byte
	CalledDomainSelector  []byte
	UpwardFlag            bool
	TargetParams          DomainParams
	MinParams             DomainParams
	MaxParams             DomainParams
	GCC                   *GCCClientData
	RawUserData           []byte
}

// MCSConnectResponse holds a decoded MCS Connect-Response + GCC payload.
type MCSConnectResponse struct {
	Result          byte
	CalledConnectID uint32
	DomainParams    DomainParams
	GCC             *GCCServerData
	RawUserData     []byte
}

// --- ASN.1 BER helpers ---

func berWriteLen(buf *bytes.Buffer, n int) {
	switch {
	case n < 0x80:
		buf.WriteByte(byte(n))
	case n < 0x100:
		buf.WriteByte(0x81)
		buf.WriteByte(byte(n))
	default:
		buf.WriteByte(0x82)
		buf.WriteByte(byte(n >> 8))
		buf.WriteByte(byte(n))
	}
}

func berReadLen(data []byte, off int) (int, int, error) {
	if off >= len(data) {
		return 0, off, errors.New(core.Tr("BER 长度越界", "BER length truncated"))
	}
	b := data[off]
	off++
	if b&0x80 == 0 {
		return int(b), off, nil
	}
	numBytes := int(b & 0x7F)
	if numBytes == 0 || numBytes > 4 || off+numBytes > len(data) {
		return 0, off, errors.New(core.Tr("BER 长格式长度无效", "Invalid BER long-form length"))
	}
	n := 0
	for i := 0; i < numBytes; i++ {
		n = (n << 8) | int(data[off+i])
	}
	return n, off + numBytes, nil
}

func berWriteInt(buf *bytes.Buffer, v uint32) {
	buf.WriteByte(0x02) // INTEGER
	var tmp [5]byte
	switch {
	case v <= 0x7F:
		buf.WriteByte(1)
		buf.WriteByte(byte(v))
	case v <= 0x7FFF:
		buf.WriteByte(2)
		tmp[0], tmp[1] = byte(v>>8), byte(v)
		buf.Write(tmp[:2])
	case v <= 0x7FFFFF:
		buf.WriteByte(3)
		tmp[0], tmp[1], tmp[2] = byte(v>>16), byte(v>>8), byte(v)
		buf.Write(tmp[:3])
	case v <= 0x7FFFFFFF:
		buf.WriteByte(4)
		binary.BigEndian.PutUint32(tmp[:4], v)
		buf.Write(tmp[:4])
	default:
		buf.WriteByte(5)
		tmp[0] = 0x00
		binary.BigEndian.PutUint32(tmp[1:5], v)
		buf.Write(tmp[:5])
	}
}

func berReadInt(data []byte, off int) (uint32, int, error) {
	if off >= len(data) || data[off] != 0x02 {
		return 0, off, errors.New(core.Tr("期望 BER INTEGER (0x02)", "Expected BER INTEGER (0x02)"))
	}
	l, next, err := berReadLen(data, off+1)
	if err != nil || next+l > len(data) || l == 0 || l > 5 {
		return 0, off, errors.New(core.Tr("BER INTEGER 长度无效", "Invalid BER INTEGER length"))
	}
	var v uint32
	for i := 0; i < l; i++ {
		v = (v << 8) | uint32(data[next+i])
	}
	return v, next + l, nil
}

func berWriteOctetString(buf *bytes.Buffer, b []byte) {
	buf.WriteByte(0x04)
	berWriteLen(buf, len(b))
	buf.Write(b)
}

func berReadOctetString(data []byte, off int) ([]byte, int, error) {
	if off >= len(data) || data[off] != 0x04 {
		return nil, off, errors.New(core.Tr("期望 BER OCTET STRING (0x04)", "Expected BER OCTET STRING (0x04)"))
	}
	l, next, err := berReadLen(data, off+1)
	if err != nil || next+l > len(data) {
		return nil, off, errors.New(core.Tr("BER OCTET STRING 越界", "BER OCTET STRING truncated"))
	}
	out := make([]byte, l)
	copy(out, data[next:next+l])
	return out, next + l, nil
}

func berWriteDomainParams(buf *bytes.Buffer, p DomainParams) {
	var seq bytes.Buffer
	berWriteInt(&seq, p.MaxChannelIDs)
	berWriteInt(&seq, p.MaxUserIDs)
	berWriteInt(&seq, p.MaxTokenIDs)
	berWriteInt(&seq, p.NumPriorities)
	berWriteInt(&seq, p.MinThroughput)
	berWriteInt(&seq, p.MaxHeight)
	berWriteInt(&seq, p.MaxMCSPDUsize)
	berWriteInt(&seq, p.ProtocolVersion)
	buf.WriteByte(0x30)
	berWriteLen(buf, seq.Len())
	buf.Write(seq.Bytes())
}

func berReadDomainParams(data []byte, off int) (DomainParams, int, error) {
	var p DomainParams
	if off >= len(data) || data[off] != 0x30 {
		return p, off, errors.New(core.Tr("期望 BER DomainParameters SEQUENCE (0x30)", "Expected BER DomainParameters SEQUENCE (0x30)"))
	}
	l, cur, err := berReadLen(data, off+1)
	if err != nil || cur+l > len(data) {
		return p, off, errors.New(core.Tr("BER DomainParameters 越界", "BER DomainParameters truncated"))
	}
	end := cur + l
	vals := []*uint32{
		&p.MaxChannelIDs, &p.MaxUserIDs, &p.MaxTokenIDs, &p.NumPriorities,
		&p.MinThroughput, &p.MaxHeight, &p.MaxMCSPDUsize, &p.ProtocolVersion,
	}
	for _, dst := range vals {
		v, next, err := berReadInt(data[:end], cur)
		if err != nil {
			return p, off, err
		}
		*dst = v
		cur = next
	}
	return p, end, nil
}

// --- ALIGNED PER helpers ---

func perWriteLen(buf *bytes.Buffer, n uint16) {
	if n < 0x80 {
		buf.WriteByte(byte(n))
		return
	}
	buf.WriteByte(byte(0x80 | (n >> 8)))
	buf.WriteByte(byte(n & 0xFF))
}

func perWriteLen2(buf *bytes.Buffer, n uint16) {
	buf.WriteByte(byte(0x80 | (n >> 8)))
	buf.WriteByte(byte(n & 0xFF))
}

func perReadLen(data []byte, off int) (uint16, int, error) {
	if off >= len(data) {
		return 0, off, errors.New(core.Tr("PER 长度越界", "PER length truncated"))
	}
	b := data[off]
	off++
	if b&0x80 == 0 {
		return uint16(b), off, nil
	}
	if off >= len(data) {
		return 0, off, errors.New(core.Tr("PER 双字节长度越界", "PER 2-byte length truncated"))
	}
	n := (uint16(b&0x3F) << 8) | uint16(data[off])
	return n, off + 1, nil
}

// --- GCC Conference Create Request / Response ---

// EncodeCSCore builds a full 234-byte CS_CORE block (offset 212 = serverSelectedProtocol).
func EncodeCSCore(d GCCClientData) []byte {
	var b [234]byte
	binary.LittleEndian.PutUint16(b[0:2], TagCSCore)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(b)))
	ver := d.Version
	if ver == 0 {
		ver = RDPVersion5Plus
	}
	binary.LittleEndian.PutUint32(b[4:8], ver)
	w, h := d.DesktopWidth, d.DesktopHeight
	if w == 0 {
		w = 800
	}
	if h == 0 {
		h = 600
	}
	binary.LittleEndian.PutUint16(b[8:10], w)
	binary.LittleEndian.PutUint16(b[10:12], h)
	cd := d.ColorDepth
	if cd == 0 {
		cd = RNSUDColor16BPP565
	}
	binary.LittleEndian.PutUint16(b[12:14], cd)
	sas := d.SASSequence
	if sas == 0 {
		sas = 0xAA03
	}
	binary.LittleEndian.PutUint16(b[14:16], sas)
	kb := d.KeyboardLayout
	if kb == 0 {
		kb = 0x00000409
	}
	binary.LittleEndian.PutUint32(b[16:20], kb)
	build := d.ClientBuild
	if build == 0 {
		build = 19045
	}
	binary.LittleEndian.PutUint32(b[20:24], build)
	name := d.ClientName
	if name == "" {
		name = "PROTOSIM"
	}
	writeUTF16Fixed(b[24:56], name)
	kt := d.KeyboardType
	if kt == 0 {
		kt = 4
	}
	binary.LittleEndian.PutUint32(b[56:60], kt)
	binary.LittleEndian.PutUint32(b[60:64], d.KeyboardSubType)
	fk := d.KeyboardFunctionKey
	if fk == 0 {
		fk = 12
	}
	binary.LittleEndian.PutUint32(b[64:68], fk)
	// b[68:132] imeFileName (64B zeros)

	pb2 := d.PostBeta2ColorDepth
	if pb2 == 0 {
		pb2 = RNSUDColor24BPP
	}
	binary.LittleEndian.PutUint16(b[132:134], pb2)
	pid := d.ClientProductID
	if pid == 0 {
		pid = 1
	}
	binary.LittleEndian.PutUint16(b[134:136], pid)
	binary.LittleEndian.PutUint32(b[136:140], d.SerialNumber)
	hcd := d.HighColorDepth
	if hcd == 0 {
		hcd = 24
	}
	binary.LittleEndian.PutUint16(b[140:142], hcd)
	scd := d.SupportedColorDepths
	if scd == 0 {
		scd = RNSUD24BPPSupport | RNSUD16BPPSupport | RNSUD15BPPSupport | RNSUD32BPPSupport
	}
	binary.LittleEndian.PutUint16(b[142:144], scd)
	ecf := d.EarlyCapabilityFlags
	if ecf == 0 {
		ecf = EarlyCapCS_ErrInfo | EarlyCapCS_Want32BPP
	}
	binary.LittleEndian.PutUint16(b[144:146], ecf)
	// b[146:210] clientDigProductId (64B zeros)
	ct := d.ConnectionType
	if ct == 0 {
		ct = ConnTypeLAN
	}
	b[210] = ct
	b[211] = 0x00
	// CRITICAL: offset 212 MUST equal Stage 1 selectedProtocol!
	binary.LittleEndian.PutUint32(b[212:216], d.ServerSelectedProtocol)
	// b[216:224] physical width/height (0), b[224:226] orientation (0)
	dsf := d.DesktopScaleFactor
	if dsf == 0 {
		dsf = 100
	}
	binary.LittleEndian.PutUint32(b[226:230], dsf)
	devSF := d.DeviceScaleFactor
	if devSF == 0 {
		devSF = 100
	}
	binary.LittleEndian.PutUint32(b[230:234], devSF)
	return b[:]
}

// EncodeGCCConferenceCreateRequest encodes GCC Conference Create Request containing CS_CORE, CS_SECURITY, CS_CLUSTER, and optional CS_NET.
func EncodeGCCConferenceCreateRequest(d GCCClientData) []byte {
	var ud bytes.Buffer
	ud.Write(EncodeCSCore(d))

	// CS_SECURITY (12B)
	var sec [12]byte
	binary.LittleEndian.PutUint16(sec[0:2], TagCSSecurity)
	binary.LittleEndian.PutUint16(sec[2:4], 12)
	binary.LittleEndian.PutUint32(sec[4:8], d.EncryptionMethods)
	binary.LittleEndian.PutUint32(sec[8:12], d.ExtEncryptionMethods)
	ud.Write(sec[:])

	// CS_CLUSTER (12B)
	var cluster [12]byte
	binary.LittleEndian.PutUint16(cluster[0:2], TagCSCluster)
	binary.LittleEndian.PutUint16(cluster[2:4], 12)
	binary.LittleEndian.PutUint32(cluster[4:8], 0x0000000D) // REDIRECTION_SUPPORTED|VERSION4
	ud.Write(cluster[:])

	// CS_NET (8 + 12*N)
	if len(d.Channels) > 0 {
		n := len(d.Channels)
		if n > MCSMaxStaticChannels {
			n = MCSMaxStaticChannels
		}
		blockLen := uint16(8 + 12*n)
		var hdr [8]byte
		binary.LittleEndian.PutUint16(hdr[0:2], TagCSNet)
		binary.LittleEndian.PutUint16(hdr[2:4], blockLen)
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(n))
		ud.Write(hdr[:])
		for i := 0; i < n; i++ {
			var def [12]byte
			name := strings.TrimSpace(d.Channels[i].Name)
			if len(name) > 7 {
				name = name[:7]
			}
			copy(def[0:7], name)
			def[7] = 0x00
			opts := d.Channels[i].Options
			if opts == 0 {
				opts = ChanOptInitialized | ChanOptEncryptRDP
			}
			binary.LittleEndian.PutUint32(def[8:12], opts)
			ud.Write(def[:])
		}
	}

	var out bytes.Buffer
	out.WriteByte(0x00) // choice: object(0)
	out.WriteByte(0x05) // OID length (first two arcs packed: 0*40+0=0)
	out.Write([]byte{0x00, 0x14, 0x7C, 0x00, 0x01})
	perWriteLen(&out, uint16(ud.Len()+14))
	out.WriteByte(0x00) // conferenceCreateRequest
	out.WriteByte(0x08) // selection: userData present
	out.Write([]byte{0x00, 0x10}) // NumericString "1" (len=1 => 0x00, '1'-'0'=1 << 4 = 0x10)
	out.WriteByte(0x00) // padding
	out.WriteByte(0x01) // number of UserData sets
	out.WriteByte(0xC0) // UserData::value present + h221NonStandard
	out.Write(h221CS)
	perWriteLen(&out, uint16(ud.Len()))
	out.Write(ud.Bytes())
	return out.Bytes()
}

// ParseGCCConferenceCreateRequest decodes a GCC Conference Create Request and client data blocks.
func ParseGCCConferenceCreateRequest(data []byte) (*GCCClientData, error) {
	if len(data) < 20 {
		return nil, errors.New(core.Tr("GCC 请求载荷过短", "GCC request payload too short"))
	}
	cur := 0
	// choice (0x00) + OID (0x05 00 14 7c 00 01)
	if data[cur] != 0x00 || !bytes.Equal(data[cur+1:cur+7], []byte{0x05, 0x00, 0x14, 0x7C, 0x00, 0x01}) {
		return nil, errors.New(core.Tr("GCC T.124 OID 不匹配", "GCC T.124 OID mismatch"))
	}
	cur += 7
	// connectPDU length (ignored beyond advancing offset)
	_, cur, err := perReadLen(data, cur)
	if err != nil {
		return nil, err
	}
	if cur+10 > len(data) {
		return nil, errors.New(core.Tr("GCC ConferenceCreateRequest 头部越界", "GCC ConferenceCreateRequest header truncated"))
	}
	// choice(0), selection(0x08), numericString("1": 0x00 0x10), pad(0x00), numSets(1), choice(0xC0)
	cur += 2 // choice + selection
	// NumericString: length = data[cur]+1 (PER constrained 1..255). FreeRDP sends 0x00 0x10.
	nsLen := int(data[cur]) + 1
	cur++
	nsBytes := (nsLen + 1) / 2
	if cur+nsBytes+3 > len(data) {
		return nil, errors.New(core.Tr("GCC NumericString 越界", "GCC NumericString truncated"))
	}
	cur += nsBytes
	cur++ // padding 1B
	numSets := data[cur]
	cur++
	if numSets != 1 {
		return nil, fmt.Errorf(core.Tr("不支持的 GCC UserData 集合数: %d", "Unsupported GCC UserData set count: %d"), numSets)
	}
	if data[cur] != 0xC0 {
		return nil, fmt.Errorf(core.Tr("GCC UserData choice 无效: 0x%02X", "Invalid GCC UserData choice: 0x%02X"), data[cur])
	}
	cur++
	if cur+4 > len(data) || !bytes.Equal(data[cur:cur+4], h221CS) {
		return nil, errors.New(core.Tr("GCC 客户端 H.221 key 不是 Duca", "GCC client H.221 key is not Duca"))
	}
	cur += 4
	udLen, cur, err := perReadLen(data, cur)
	if err != nil {
		return nil, err
	}
	if cur+int(udLen) > len(data) {
		return nil, fmt.Errorf(core.Tr("GCC 客户端数据块长度越界: %d (剩余 %d)", "GCC client data blocks truncated: need %d, have %d"), udLen, len(data)-cur)
	}
	return parseGCCClientBlocks(data[cur : cur+int(udLen)])
}

func parseGCCClientBlocks(blocks []byte) (*GCCClientData, error) {
	out := &GCCClientData{}
	off := 0
	for off+4 <= len(blocks) {
		btype := binary.LittleEndian.Uint16(blocks[off : off+2])
		blen := int(binary.LittleEndian.Uint16(blocks[off+2 : off+4]))
		if blen < 4 || off+blen > len(blocks) {
			return nil, fmt.Errorf(core.Tr("GCC 客户端块 0x%04X 长度越界: %d", "GCC client block 0x%04X length invalid: %d"), btype, blen)
		}
		blk := blocks[off : off+blen]
		out.BlockTypes = append(out.BlockTypes, btype)
		switch btype {
		case TagCSCore:
			if blen < 132 {
				return nil, fmt.Errorf(core.Tr("CS_CORE 过短: %dB (至少 132B)", "CS_CORE too short: %dB (min 132B)"), blen)
			}
			out.Version = binary.LittleEndian.Uint32(blk[4:8])
			out.DesktopWidth = binary.LittleEndian.Uint16(blk[8:10])
			out.DesktopHeight = binary.LittleEndian.Uint16(blk[10:12])
			out.ColorDepth = binary.LittleEndian.Uint16(blk[12:14])
			out.SASSequence = binary.LittleEndian.Uint16(blk[14:16])
			out.KeyboardLayout = binary.LittleEndian.Uint32(blk[16:20])
			out.ClientBuild = binary.LittleEndian.Uint32(blk[20:24])
			out.ClientName = readUTF16Fixed(blk[24:56])
			out.KeyboardType = binary.LittleEndian.Uint32(blk[56:60])
			out.KeyboardSubType = binary.LittleEndian.Uint32(blk[60:64])
			out.KeyboardFunctionKey = binary.LittleEndian.Uint32(blk[64:68])
			if blen >= 134 {
				out.PostBeta2ColorDepth = binary.LittleEndian.Uint16(blk[132:134])
			}
			if blen >= 136 {
				out.ClientProductID = binary.LittleEndian.Uint16(blk[134:136])
			}
			if blen >= 140 {
				out.SerialNumber = binary.LittleEndian.Uint32(blk[136:140])
			}
			if blen >= 142 {
				out.HighColorDepth = binary.LittleEndian.Uint16(blk[140:142])
			}
			if blen >= 144 {
				out.SupportedColorDepths = binary.LittleEndian.Uint16(blk[142:144])
			}
			if blen >= 146 {
				out.EarlyCapabilityFlags = binary.LittleEndian.Uint16(blk[144:146])
			}
			if blen >= 211 {
				out.ConnectionType = blk[210]
			}
			if blen >= 216 {
				out.HasServerSelectedProto = true
				out.ServerSelectedProtocol = binary.LittleEndian.Uint32(blk[212:216])
			}
			if blen >= 230 {
				out.DesktopScaleFactor = binary.LittleEndian.Uint32(blk[226:230])
			}
			if blen >= 234 {
				out.DeviceScaleFactor = binary.LittleEndian.Uint32(blk[230:234])
			}
		case TagCSSecurity:
			if blen >= 12 {
				out.EncryptionMethods = binary.LittleEndian.Uint32(blk[4:8])
				out.ExtEncryptionMethods = binary.LittleEndian.Uint32(blk[8:12])
			}
		case TagCSNet:
			if blen >= 8 {
				cnt := int(binary.LittleEndian.Uint32(blk[4:8]))
				if cnt > MCSMaxStaticChannels {
					cnt = MCSMaxStaticChannels
				}
				for i := 0; i < cnt && 8+12*(i+1) <= blen; i++ {
					entry := blk[8+12*i : 8+12*(i+1)]
					name := strings.TrimRight(string(entry[0:8]), "\x00")
					opts := binary.LittleEndian.Uint32(entry[8:12])
					out.Channels = append(out.Channels, ChannelDef{Name: name, Options: opts})
				}
			}
		case TagCSMCSMsgChannel:
			out.HasMCSMsgChannel = true
		}
		off += blen
	}
	return out, nil
}

// EncodeSCNet builds TS_UD_SC_NET (0x0C03).
// CRITICAL: when channelCount is odd and !omitOddPadding, appends 2 bytes of 0x0000.
func EncodeSCNet(mcsChannelID uint16, channelIDs []uint16, omitOddPadding bool) []byte {
	cnt := len(channelIDs)
	pad := 0
	if cnt%2 == 1 && !omitOddPadding {
		pad = 2
	}
	totalLen := 8 + cnt*2 + pad
	buf := make([]byte, totalLen)
	binary.LittleEndian.PutUint16(buf[0:2], TagSCNet)
	binary.LittleEndian.PutUint16(buf[2:4], uint16(totalLen))
	binary.LittleEndian.PutUint16(buf[4:6], mcsChannelID)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(cnt))
	for i, id := range channelIDs {
		binary.LittleEndian.PutUint16(buf[8+i*2:10+i*2], id)
	}
	// trailing pad bytes are already zero
	return buf
}

// EncodeGCCConferenceCreateResponse encodes GCC Conference Create Response with SC_CORE, 12B SC_SECURITY (TLS mode), and SC_NET.
func EncodeGCCConferenceCreateResponse(d GCCServerData, omitOddPadding bool) []byte {
	var ud bytes.Buffer

	// SC_CORE (16B)
	var coreBlk [16]byte
	binary.LittleEndian.PutUint16(coreBlk[0:2], TagSCCore)
	binary.LittleEndian.PutUint16(coreBlk[2:4], 16)
	ver := d.Version
	if ver == 0 {
		ver = RDPVersion5Plus
	}
	binary.LittleEndian.PutUint32(coreBlk[4:8], ver)
	binary.LittleEndian.PutUint32(coreBlk[8:12], d.ClientRequestedProtocols)
	binary.LittleEndian.PutUint32(coreBlk[12:16], d.EarlyCapabilityFlags)
	ud.Write(coreBlk[:])

	// SC_SECURITY (12B strictly for TLS mode — no serverRandom / serverCertificate!)
	var secBlk [12]byte
	binary.LittleEndian.PutUint16(secBlk[0:2], TagSCSecurity)
	binary.LittleEndian.PutUint16(secBlk[2:4], 12)
	binary.LittleEndian.PutUint32(secBlk[4:8], 0) // ENCRYPTION_METHOD_NONE
	binary.LittleEndian.PutUint32(secBlk[8:12], 0) // ENCRYPTION_LEVEL_NONE
	ud.Write(secBlk[:])

	// SC_NET
	mcsCh := d.MCSChannelID
	if mcsCh == 0 {
		mcsCh = MCSGlobalChannelID
	}
	ud.Write(EncodeSCNet(mcsCh, d.ChannelIDs, omitOddPadding))

	if d.MsgChannelID != 0 {
		var msgBlk [6]byte
		binary.LittleEndian.PutUint16(msgBlk[0:2], TagSCMCSMsgChannel)
		binary.LittleEndian.PutUint16(msgBlk[2:4], 6)
		binary.LittleEndian.PutUint16(msgBlk[4:6], d.MsgChannelID)
		ud.Write(msgBlk[:])
	}

	var out bytes.Buffer
	out.WriteByte(0x00) // choice
	out.WriteByte(0x05) // OID len
	out.Write([]byte{0x00, 0x14, 0x7C, 0x00, 0x01})
	perWriteLen(&out, 0x2A) // FreeRDP hardcoded value; client MUST ignore
	out.WriteByte(0x14)     // conferenceCreateResponse
	var node [2]byte
	binary.BigEndian.PutUint16(node[:], MCSNodeIDServer-MCSUserIDOffset)
	out.Write(node[:])
	out.Write([]byte{0x01, 0x01}) // tag integer length=1, value=1
	out.WriteByte(0x00)           // result = rt-successful
	out.WriteByte(0x01)           // number of UserData sets
	out.WriteByte(0xC0)           // UserData::value present + h221NonStandard
	out.Write(h221SC)
	perWriteLen(&out, uint16(ud.Len()))
	out.Write(ud.Bytes())
	return out.Bytes()
}

// ParseGCCConferenceCreateResponse decodes a GCC Conference Create Response and server data blocks.
func ParseGCCConferenceCreateResponse(data []byte) (*GCCServerData, error) {
	if len(data) < 20 {
		return nil, errors.New(core.Tr("GCC 响应载荷过短", "GCC response payload too short"))
	}
	cur := 0
	if data[cur] != 0x00 || !bytes.Equal(data[cur+1:cur+7], []byte{0x05, 0x00, 0x14, 0x7C, 0x00, 0x01}) {
		return nil, errors.New(core.Tr("GCC 响应 T.124 OID 不匹配", "GCC response T.124 OID mismatch"))
	}
	cur += 7
	// connectPDU length MUST be ignored by client per MS-RDPBCGR
	_, cur, err := perReadLen(data, cur)
	if err != nil {
		return nil, err
	}
	// choice(1) + nodeID(2) + tag(PER integer: len 1B + bytes) + result(1) + numSets(1) + choice(1) + "McDn"(4)
	if cur+3 >= len(data) {
		return nil, errors.New(core.Tr("GCC 响应头部越界", "GCC response header truncated"))
	}
	cur += 3 // choice(0x14) + nodeID(2B)
	tagLen := int(data[cur])
	cur++
	if cur+tagLen+7 > len(data) {
		return nil, errors.New(core.Tr("GCC 响应 tag/result 越界", "GCC response tag/result truncated"))
	}
	cur += tagLen // tag value
	cur++         // result
	cur++         // numSets
	cur++         // choice 0xC0
	if !bytes.Equal(data[cur:cur+4], h221SC) {
		return nil, errors.New(core.Tr("GCC 服务端 H.221 key 不是 McDn", "GCC server H.221 key is not McDn"))
	}
	cur += 4
	udLen, cur, err := perReadLen(data, cur)
	if err != nil {
		return nil, err
	}
	if cur+int(udLen) > len(data) {
		return nil, fmt.Errorf(core.Tr("GCC 服务端数据块越界: 需 %dB 实有 %dB", "GCC server data blocks truncated: need %dB, have %dB"), udLen, len(data)-cur)
	}
	return parseGCCServerBlocks(data[cur : cur+int(udLen)])
}

func parseGCCServerBlocks(blocks []byte) (*GCCServerData, error) {
	out := &GCCServerData{}
	off := 0
	for off+4 <= len(blocks) {
		btype := binary.LittleEndian.Uint16(blocks[off : off+2])
		blen := int(binary.LittleEndian.Uint16(blocks[off+2 : off+4]))
		if blen < 4 || off+blen > len(blocks) {
			return nil, fmt.Errorf(core.Tr("GCC 服务端块 0x%04X 长度越界: %d", "GCC server block 0x%04X length invalid: %d"), btype, blen)
		}
		blk := blocks[off : off+blen]
		out.BlockTypes = append(out.BlockTypes, btype)
		switch btype {
		case TagSCCore:
			if blen >= 8 {
				out.Version = binary.LittleEndian.Uint32(blk[4:8])
			}
			if blen >= 12 {
				out.ClientRequestedProtocols = binary.LittleEndian.Uint32(blk[8:12])
			}
			if blen >= 16 {
				out.EarlyCapabilityFlags = binary.LittleEndian.Uint32(blk[12:16])
			}
		case TagSCSecurity:
			if blen >= 12 {
				out.EncryptionMethod = binary.LittleEndian.Uint32(blk[4:8])
				out.EncryptionLevel = binary.LittleEndian.Uint32(blk[8:12])
			}
			if blen >= 20 {
				out.ServerRandomLen = binary.LittleEndian.Uint32(blk[12:16])
				out.ServerCertLen = binary.LittleEndian.Uint32(blk[16:20])
			}
		case TagSCNet:
			if blen >= 8 {
				out.MCSChannelID = binary.LittleEndian.Uint16(blk[4:6])
				cnt := int(binary.LittleEndian.Uint16(blk[6:8]))
				expected := 8 + cnt*2
				if cnt%2 == 1 {
					expected += 2
				}
				if blen < 8+cnt*2 {
					return nil, fmt.Errorf(core.Tr("SC_NET 通道数组越界: cnt=%d len=%d", "SC_NET channel array truncated: cnt=%d len=%d"), cnt, blen)
				}
				_ = expected
				for i := 0; i < cnt; i++ {
					out.ChannelIDs = append(out.ChannelIDs, binary.LittleEndian.Uint16(blk[8+i*2:10+i*2]))
				}
			}
		case TagSCMCSMsgChannel:
			if blen >= 6 {
				out.MsgChannelID = binary.LittleEndian.Uint16(blk[4:6])
			}
		}
		off += blen
	}
	return out, nil
}

// --- MCS Connect-Initial / Connect-Response (ASN.1 BER) ---

// EncodeMCSConnectInitial wraps a GCC request inside T.125 MCS Connect-Initial (0x7F 0x65) + X.224 DT + TPKT.
func EncodeMCSConnectInitial(gccReq []byte) []byte {
	var body bytes.Buffer
	berWriteOctetString(&body, []byte{0x01})
	berWriteOctetString(&body, []byte{0x01})
	body.Write([]byte{0x01, 0x01, 0xFF}) // upwardFlag = TRUE
	berWriteDomainParams(&body, defaultTargetDomainParams())
	berWriteDomainParams(&body, defaultMinDomainParams())
	berWriteDomainParams(&body, defaultMaxDomainParams())
	berWriteOctetString(&body, gccReq)

	var mcs bytes.Buffer
	mcs.Write([]byte{0x7F, 0x65})
	berWriteLen(&mcs, body.Len())
	mcs.Write(body.Bytes())
	return WrapTPKTData(mcs.Bytes())
}

// ParseMCSConnectInitial decodes a TPKT-wrapped MCS Connect-Initial + GCC request.
func ParseMCSConnectInitial(frame []byte) (*MCSConnectInitial, error) {
	mcs, err := UnwrapTPKTData(frame)
	if err != nil {
		return nil, err
	}
	if len(mcs) < 4 || mcs[0] != 0x7F || mcs[1] != 0x65 {
		return nil, errors.New(core.Tr("期望 MCS Connect-Initial (0x7F65)", "Expected MCS Connect-Initial (0x7F65)"))
	}
	l, cur, err := berReadLen(mcs, 2)
	if err != nil || cur+l > len(mcs) {
		return nil, errors.New(core.Tr("MCS Connect-Initial 长度越界", "MCS Connect-Initial length invalid"))
	}
	data := mcs[:cur+l]
	ci := &MCSConnectInitial{}
	if ci.CallingDomainSelector, cur, err = berReadOctetString(data, cur); err != nil {
		return nil, err
	}
	if ci.CalledDomainSelector, cur, err = berReadOctetString(data, cur); err != nil {
		return nil, err
	}
	if cur+3 > len(data) || data[cur] != 0x01 || data[cur+1] != 0x01 {
		return nil, errors.New(core.Tr("期望 MCS upwardFlag BOOLEAN", "Expected MCS upwardFlag BOOLEAN"))
	}
	ci.UpwardFlag = data[cur+2] != 0
	cur += 3
	if ci.TargetParams, cur, err = berReadDomainParams(data, cur); err != nil {
		return nil, err
	}
	if ci.MinParams, cur, err = berReadDomainParams(data, cur); err != nil {
		return nil, err
	}
	if ci.MaxParams, cur, err = berReadDomainParams(data, cur); err != nil {
		return nil, err
	}
	if ci.RawUserData, cur, err = berReadOctetString(data, cur); err != nil {
		return nil, err
	}
	gcc, err := ParseGCCConferenceCreateRequest(ci.RawUserData)
	if err != nil {
		return nil, err
	}
	ci.GCC = gcc
	return ci, nil
}

// EncodeMCSConnectResponse wraps a GCC response inside T.125 MCS Connect-Response (0x7F 0x66) + X.224 DT + TPKT.
func EncodeMCSConnectResponse(gccRsp []byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x0A, 0x01, 0x00}) // result = rt-successful
	body.Write([]byte{0x02, 0x01, 0x00}) // calledConnectId = 0
	berWriteDomainParams(&body, defaultServerDomainParams())
	berWriteOctetString(&body, gccRsp)

	var mcs bytes.Buffer
	mcs.Write([]byte{0x7F, 0x66})
	berWriteLen(&mcs, body.Len())
	mcs.Write(body.Bytes())
	return WrapTPKTData(mcs.Bytes())
}

// ParseMCSConnectResponse decodes a TPKT-wrapped MCS Connect-Response + GCC response.
func ParseMCSConnectResponse(frame []byte) (*MCSConnectResponse, error) {
	mcs, err := UnwrapTPKTData(frame)
	if err != nil {
		return nil, err
	}
	if len(mcs) < 4 || mcs[0] != 0x7F || mcs[1] != 0x66 {
		return nil, errors.New(core.Tr("期望 MCS Connect-Response (0x7F66)", "Expected MCS Connect-Response (0x7F66)"))
	}
	l, cur, err := berReadLen(mcs, 2)
	if err != nil || cur+l > len(mcs) {
		return nil, errors.New(core.Tr("MCS Connect-Response 长度越界", "MCS Connect-Response length invalid"))
	}
	data := mcs[:cur+l]
	cr := &MCSConnectResponse{}
	if cur+3 > len(data) || data[cur] != 0x0A || data[cur+1] != 0x01 {
		return nil, errors.New(core.Tr("期望 MCS result ENUMERATED", "Expected MCS result ENUMERATED"))
	}
	cr.Result = data[cur+2]
	cur += 3
	if cr.CalledConnectID, cur, err = berReadInt(data, cur); err != nil {
		return nil, err
	}
	if cr.DomainParams, cur, err = berReadDomainParams(data, cur); err != nil {
		return nil, err
	}
	if cr.RawUserData, cur, err = berReadOctetString(data, cur); err != nil {
		return nil, err
	}
	gcc, err := ParseGCCConferenceCreateResponse(cr.RawUserData)
	if err != nil {
		return nil, err
	}
	cr.GCC = gcc
	return cr, nil
}

// --- Stage 4 & SendData MCS Domain PDUs (ALIGNED PER) ---

// MCSDomainPDU describes a decoded MCS Domain PDU.
type MCSDomainPDU struct {
	Type         byte
	Result       byte
	Reason       byte
	Initiator    uint16
	Requested    uint16
	ChannelID    uint16
	DataPriority byte
	Segmentation byte
	UserData     []byte
}

func EncodeErectDomainRequest(subHeight, subInterval uint32) []byte {
	var b bytes.Buffer
	b.WriteByte(MCSPDU_ErectDomainRequest << 2) // 0x04
	b.WriteByte(1)
	b.WriteByte(byte(subHeight))
	b.WriteByte(1)
	b.WriteByte(byte(subInterval))
	return WrapTPKTData(b.Bytes())
}

func EncodeAttachUserRequest() []byte {
	return WrapTPKTData([]byte{MCSPDU_AttachUserRequest << 2}) // 0x28
}

func EncodeAttachUserConfirm(result byte, userID uint16) []byte {
	var b [4]byte
	b[0] = (MCSPDU_AttachUserConfirm << 2) | 0x02 // 0x2E (initiator present)
	b[1] = result
	binary.BigEndian.PutUint16(b[2:4], userID-MCSUserIDOffset)
	return WrapTPKTData(b[:])
}

func EncodeChannelJoinRequest(userID, channelID uint16) []byte {
	var b [5]byte
	b[0] = MCSPDU_ChannelJoinRequest << 2 // 0x38
	binary.BigEndian.PutUint16(b[1:3], userID-MCSUserIDOffset)
	binary.BigEndian.PutUint16(b[3:5], channelID)
	return WrapTPKTData(b[:])
}

func EncodeChannelJoinConfirm(result byte, userID, requested, channelID uint16) []byte {
	var b [8]byte
	b[0] = (MCSPDU_ChannelJoinConfirm << 2) | 0x02 // 0x3E
	b[1] = result
	binary.BigEndian.PutUint16(b[2:4], userID-MCSUserIDOffset)
	binary.BigEndian.PutUint16(b[4:6], requested)
	binary.BigEndian.PutUint16(b[6:8], channelID)
	return WrapTPKTData(b[:])
}

func EncodeDisconnectProviderUltimatum(reason byte) []byte {
	b0 := (MCSPDU_DisconnectProviderUltimatum << 2) | ((reason >> 1) & 0x03)
	b1 := (reason & 0x01) << 7
	return WrapTPKTData([]byte{b0, b1})
}

func encodeMCSSendData(choice byte, initiator, channelID uint16, userData []byte, force2BLen bool) []byte {
	var b bytes.Buffer
	b.Grow(8 + len(userData))
	b.WriteByte(choice << 2)
	var hdr [5]byte
	binary.BigEndian.PutUint16(hdr[0:2], initiator-MCSUserIDOffset)
	binary.BigEndian.PutUint16(hdr[2:4], channelID)
	hdr[4] = 0x70 // high priority + begin|end
	b.Write(hdr[:])
	if force2BLen {
		perWriteLen2(&b, uint16(len(userData)))
	} else {
		perWriteLen(&b, uint16(len(userData)))
	}
	b.Write(userData)
	return WrapTPKTData(b.Bytes())
}

// EncodeSendDataRequest wraps client userData in MCS SendDataRequest (0x64).
func EncodeSendDataRequest(initiator, channelID uint16, userData []byte) []byte {
	return encodeMCSSendData(MCSPDU_SendDataRequest, initiator, channelID, userData, true)
}

// EncodeSendDataIndication wraps server userData in MCS SendDataIndication (0x68).
// Uses 2-byte PER length (0x8000 | len) to match FreeRDP rdp_write_header.
func EncodeSendDataIndication(initiator, channelID uint16, userData []byte) []byte {
	return encodeMCSSendData(MCSPDU_SendDataIndication, initiator, channelID, userData, true)
}

// ParseMCSDomainPDU decodes an MCS Domain PDU from a TPKT frame.
func ParseMCSDomainPDU(frame []byte) (*MCSDomainPDU, error) {
	mcs, err := UnwrapTPKTData(frame)
	if err != nil {
		return nil, err
	}
	if len(mcs) == 0 {
		return nil, errors.New(core.Tr("MCS Domain PDU 为空", "Empty MCS Domain PDU"))
	}
	choice := mcs[0] >> 2
	opt := mcs[0] & 0x03
	p := &MCSDomainPDU{Type: choice}

	switch choice {
	case MCSPDU_ErectDomainRequest:
		return p, nil
	case MCSPDU_AttachUserRequest:
		return p, nil
	case MCSPDU_AttachUserConfirm:
		if len(mcs) < 2 {
			return nil, errors.New(core.Tr("AttachUserConfirm 过短", "AttachUserConfirm too short"))
		}
		p.Result = mcs[1]
		if opt&0x02 != 0 && len(mcs) >= 4 {
			p.Initiator = binary.BigEndian.Uint16(mcs[2:4]) + MCSUserIDOffset
		}
		return p, nil
	case MCSPDU_ChannelJoinRequest:
		if len(mcs) < 5 {
			return nil, errors.New(core.Tr("ChannelJoinRequest 过短", "ChannelJoinRequest too short"))
		}
		p.Initiator = binary.BigEndian.Uint16(mcs[1:3]) + MCSUserIDOffset
		p.ChannelID = binary.BigEndian.Uint16(mcs[3:5])
		return p, nil
	case MCSPDU_ChannelJoinConfirm:
		if len(mcs) < 6 {
			return nil, errors.New(core.Tr("ChannelJoinConfirm 过短", "ChannelJoinConfirm too short"))
		}
		p.Result = mcs[1]
		p.Initiator = binary.BigEndian.Uint16(mcs[2:4]) + MCSUserIDOffset
		p.Requested = binary.BigEndian.Uint16(mcs[4:6])
		if opt&0x02 != 0 && len(mcs) >= 8 {
			p.ChannelID = binary.BigEndian.Uint16(mcs[6:8])
		} else {
			p.ChannelID = p.Requested
		}
		return p, nil
	case MCSPDU_SendDataRequest, MCSPDU_SendDataIndication:
		if len(mcs) < 7 {
			return nil, errors.New(core.Tr("MCS SendData 头部过短", "MCS SendData header too short"))
		}
		p.Initiator = binary.BigEndian.Uint16(mcs[1:3]) + MCSUserIDOffset
		p.ChannelID = binary.BigEndian.Uint16(mcs[3:5])
		p.DataPriority = (mcs[5] >> 6) & 0x03
		p.Segmentation = (mcs[5] >> 4) & 0x03
		ulen, off, err := perReadLen(mcs, 6)
		if err != nil {
			return nil, err
		}
		if off+int(ulen) > len(mcs) {
			return nil, fmt.Errorf(core.Tr("MCS SendData userData 越界: 需 %dB 实有 %dB", "MCS SendData userData truncated: need %dB, have %dB"), ulen, len(mcs)-off)
		}
		p.UserData = mcs[off : off+int(ulen)]
		return p, nil
	case MCSPDU_DisconnectProviderUltimatum:
		if len(mcs) >= 2 {
			p.Reason = ((opt & 0x03) << 1) | ((mcs[1] >> 7) & 0x01)
		}
		return p, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 MCS Domain PDU 类型: %d", "Unknown MCS Domain PDU type: %d"), choice)
	}
}

func mcsPDUTypeName(t byte) string {
	switch t {
	case MCSPDU_ErectDomainRequest:
		return "ErectDomainRequest"
	case MCSPDU_DisconnectProviderUltimatum:
		return "DisconnectProviderUltimatum"
	case MCSPDU_AttachUserRequest:
		return "AttachUserRequest"
	case MCSPDU_AttachUserConfirm:
		return "AttachUserConfirm"
	case MCSPDU_ChannelJoinRequest:
		return "ChannelJoinRequest"
	case MCSPDU_ChannelJoinConfirm:
		return "ChannelJoinConfirm"
	case MCSPDU_SendDataRequest:
		return "SendDataRequest"
	case MCSPDU_SendDataIndication:
		return "SendDataIndication"
	default:
		return fmt.Sprintf("MCSPDU(%d)", t)
	}
}

func mcsReasonName(r byte) string {
	switch r {
	case MCSReasonDomainDisconnected:
		return "rn-domain-disconnected (0)"
	case MCSReasonProviderInitiated:
		return "rn-provider-initiated (2)"
	case MCSReasonUserRequested:
		return "rn-user-requested (3)"
	default:
		return fmt.Sprintf("reason(%d)", r)
	}
}
