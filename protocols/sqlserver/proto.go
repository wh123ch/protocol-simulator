package sqlserver

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"

	"protosim/core"
)

const (
	DefaultPort       = 1433
	DefaultPacketSize = 4096
	MinPacketSize     = 512
	MaxPacketSize     = 32767
	MaxMessageSize    = 16 * 1024 * 1024
	TDSHeaderLen      = 8
	MaxHexLogBytes    = 2048

	RedactedPlaceholder = "[REDACTED]"
)

// TDS protocol versions (MS-TDS 2.2.6.4).
const (
	TDSVer70     uint32 = 0x70000000
	TDSVer71     uint32 = 0x71000000
	TDSVer71Rev1 uint32 = 0x71000001
	TDSVer72     uint32 = 0x72090002
	TDSVer73A    uint32 = 0x730A0003
	TDSVer73B    uint32 = 0x730B0003
	TDSVer74     uint32 = 0x74000004
	TDSVer80     uint32 = 0x08000000
)

// TDS packet types (MS-TDS 2.2.3.1.1).
const (
	TypeSQLBatch      uint8 = 0x01
	TypePreTDS7Login  uint8 = 0x02
	TypeRPCRequest    uint8 = 0x03
	TypeTabularResult uint8 = 0x04
	TypeAttention     uint8 = 0x06
	TypeBulkLoadBCP   uint8 = 0x07
	TypeFedAuthToken  uint8 = 0x08
	TypeTransMgrReq   uint8 = 0x0E
	TypeNormal        uint8 = 0x0F
	TypeLogin7        uint8 = 0x10
	TypeSSPI          uint8 = 0x11
	TypePrelogin      uint8 = 0x12
)

// TDS packet status flags (MS-TDS 2.2.3.1.2).
const (
	StatusNormal            uint8 = 0x00
	StatusEOM               uint8 = 0x01
	StatusIgnoreEvent       uint8 = 0x02
	StatusResetConn         uint8 = 0x08
	StatusResetConnSkipTran uint8 = 0x10
)

// PRELOGIN option tokens (MS-TDS 2.2.6.5).
const (
	PreloginVersion         uint8 = 0x00
	PreloginEncryption      uint8 = 0x01
	PreloginInstOpt         uint8 = 0x02
	PreloginThreadID        uint8 = 0x03
	PreloginMARS            uint8 = 0x04
	PreloginTraceID         uint8 = 0x05
	PreloginFedAuthRequired uint8 = 0x06
	PreloginNonceOpt        uint8 = 0x07
	PreloginTerminator      uint8 = 0xFF
)

// PRELOGIN encryption negotiation values.
const (
	EncryptOff    uint8 = 0x00
	EncryptOn     uint8 = 0x01
	EncryptNotSup uint8 = 0x02
	EncryptReq    uint8 = 0x03
	EncryptStrict uint8 = 0x04
)

// ALL_HEADERS stream header types (MS-TDS 2.2.5.3).
const (
	AllHdrQueryNotif    uint16 = 0x0001
	AllHdrTransDescr    uint16 = 0x0002
	AllHdrTraceActivity uint16 = 0x0003
)

// LOGIN7 option flags (MS-TDS 2.2.6.4).
const (
	Opt1UseDB          uint8 = 0x20
	Opt1SetLang        uint8 = 0x80
	Opt2LanguageFatal  uint8 = 0x01
	Opt2ODBC           uint8 = 0x02
	Opt2TransBoundary  uint8 = 0x04
	Opt2CacheConnect   uint8 = 0x08
	Opt2IntSecurity    uint8 = 0x80
	TypeReadOnlyIntent uint8 = 0x20
	Opt3ChangePassword uint8 = 0x01
	Opt3Extension      uint8 = 0x10
)

const login7FixedHeaderLen = 94

// TDSHeader represents the 8-byte NetLib TDS packet header.
type TDSHeader struct {
	Type     uint8
	Status   uint8
	Length   uint16
	SPID     uint16
	PacketID uint8
	Window   uint8
}

// TDSMessage is a reassembled logical TDS message spanning one or more 8B-framed packets.
type TDSMessage struct {
	Header      TDSHeader
	Payload     []byte
	Raw         []byte // concatenated wire bytes of all packets
	PacketCount int
}

// PreloginOptions holds parsed PRELOGIN options.
type PreloginOptions struct {
	HasVersion      bool
	Version         [6]byte
	HasEncryption   bool
	Encryption      uint8
	HasInstOpt      bool
	InstOpt         string
	HasThreadID     bool
	ThreadID        uint32
	HasMARS         bool
	MARS            uint8
	HasFedAuth      bool
	FedAuthRequired uint8
	Raw             map[uint8][]byte
}

// Login7 holds parsed TDS 7.x LOGIN7 fields (including password byte offsets for redaction).
type Login7 struct {
	TotalLength    uint32
	TDSVersion     uint32
	PacketSize     uint32
	ClientProgVer  uint32
	ClientPID      uint32
	ConnectionID   uint32
	OptionFlags1   uint8
	OptionFlags2   uint8
	TypeFlags      uint8
	OptionFlags3   uint8
	ClientTimeZone int32
	ClientLCID     uint32
	HostName       string
	UserName       string
	Password       string
	AppName        string
	ServerName     string
	CltIntName     string
	Language       string
	Database       string
	ClientID       [6]byte
	SSPI           []byte
	AtchDBFile     string
	ChangePassword string

	PasswordOffset       int
	PasswordByteLen      int
	ChangePasswordOffset int
	ChangePasswordByteLen int
}

// AllHeaderInfo describes an optional TDS 7.2+ ALL_HEADERS preamble.
type AllHeaderInfo struct {
	Present      bool
	TotalLen     uint32
	TransDescr   uint64
	RequestCount uint32
	BodyOffset   int
}

func encodeUTF16LE(s string) []byte {
	if s == "" {
		return nil
	}
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(out[i*2:], r)
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

// manglePassword encodes a password per MS-TDS 2.2.6.4:
// UTF-16LE bytes, each nibble-swapped then XORed with 0xA5.
func manglePassword(password string) []byte {
	b := encodeUTF16LE(password)
	for i, ch := range b {
		b[i] = ((ch << 4) | (ch >> 4)) ^ 0xA5
	}
	return b
}

// unmanglePassword decodes an obfuscated LOGIN7 password (exact involution of manglePassword).
func unmanglePassword(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	dec := make([]byte, len(b))
	for i, ch := range b {
		x := ch ^ 0xA5
		dec[i] = (x << 4) | (x >> 4)
	}
	return decodeUTF16LE(dec)
}

func clampPacketSize(sz int) int {
	if sz < MinPacketSize {
		return DefaultPacketSize
	}
	if sz > MaxPacketSize {
		return MaxPacketSize
	}
	return sz
}

func parseTDSHeader(b []byte) (TDSHeader, error) {
	if len(b) < TDSHeaderLen {
		return TDSHeader{}, errors.New(core.Tr("TDS 包头长度不足 8 字节", "TDS header shorter than 8 bytes"))
	}
	return TDSHeader{
		Type:     b[0],
		Status:   b[1],
		Length:   binary.BigEndian.Uint16(b[2:4]),
		SPID:     binary.BigEndian.Uint16(b[4:6]),
		PacketID: b[6],
		Window:   b[7],
	}, nil
}

// readTDSMessage reads and reassembles one logical TDS message (one or more packets until EOM bit 0x01).
func readTDSMessage(r io.Reader) (TDSMessage, error) {
	var msg TDSMessage
	var hdrBuf [TDSHeaderLen]byte
	for {
		if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
			return TDSMessage{}, err
		}
		h, err := parseTDSHeader(hdrBuf[:])
		if err != nil {
			return TDSMessage{}, err
		}
		if h.Length < TDSHeaderLen {
			return TDSMessage{}, fmt.Errorf(core.Tr("非法 TDS 包长度: %d（小于 8 字节）", "Invalid TDS packet length: %d (< 8 bytes)"), h.Length)
		}
		bodyLen := int(h.Length) - TDSHeaderLen
		if len(msg.Payload)+bodyLen > MaxMessageSize {
			return TDSMessage{}, fmt.Errorf(core.Tr("TDS 消息重组超过上限 %d 字节", "Reassembled TDS message exceeds limit %d bytes"), MaxMessageSize)
		}
		if msg.PacketCount == 0 {
			msg.Header = h
		}
		body := make([]byte, bodyLen)
		if bodyLen > 0 {
			if _, err := io.ReadFull(r, body); err != nil {
				return TDSMessage{}, err
			}
		}
		msg.PacketCount++
		msg.Payload = append(msg.Payload, body...)
		msg.Raw = append(msg.Raw, hdrBuf[:]...)
		msg.Raw = append(msg.Raw, body...)
		// Check EOM flag strictly (bit 0x01), ignoring ResetConnection (0x08) on non-final packets.
		if h.Status&StatusEOM != 0 {
			msg.Header.Status = h.Status
			return msg, nil
		}
	}
}

// splitTDSPackets splits payload into one or more framed TDS packets with sequential PacketIDs.
func splitTDSPackets(pktType uint8, baseStatus uint8, spid uint16, packetSize int, payload []byte) [][]byte {
	ps := clampPacketSize(packetSize)
	maxBody := ps - TDSHeaderLen
	if len(payload) == 0 {
		pkt := make([]byte, TDSHeaderLen)
		pkt[0] = pktType
		pkt[1] = baseStatus | StatusEOM
		binary.BigEndian.PutUint16(pkt[2:4], TDSHeaderLen)
		binary.BigEndian.PutUint16(pkt[4:6], spid)
		pkt[6] = 1
		pkt[7] = 0
		return [][]byte{pkt}
	}
	var pkts [][]byte
	seq := uint8(1)
	for off := 0; off < len(payload); off += maxBody {
		end := off + maxBody
		status := baseStatus
		if end >= len(payload) {
			end = len(payload)
			status |= StatusEOM
		}
		chunk := payload[off:end]
		pkt := make([]byte, TDSHeaderLen+len(chunk))
		pkt[0] = pktType
		pkt[1] = status
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		binary.BigEndian.PutUint16(pkt[4:6], spid)
		pkt[6] = seq
		pkt[7] = 0
		copy(pkt[TDSHeaderLen:], chunk)
		pkts = append(pkts, pkt)
		seq++
	}
	return pkts
}

// encodeTDSMessage concatenates all split TDS packets into a single byte slice.
func encodeTDSMessage(pktType uint8, spid uint16, packetSize int, payload []byte) []byte {
	pkts := splitTDSPackets(pktType, StatusNormal, spid, packetSize, payload)
	total := 0
	for _, p := range pkts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range pkts {
		out = append(out, p...)
	}
	return out
}

// makeTDSMessage builds a TDSMessage value from an outgoing type/spid/payload.
func makeTDSMessage(pktType uint8, spid uint16, packetSize int, payload []byte) TDSMessage {
	pkts := splitTDSPackets(pktType, StatusNormal, spid, packetSize, payload)
	raw := make([]byte, 0)
	for _, p := range pkts {
		raw = append(raw, p...)
	}
	hdr, _ := parseTDSHeader(raw[:TDSHeaderLen])
	if len(pkts) > 1 {
		hdr.Status = StatusEOM
	}
	return TDSMessage{
		Header:      hdr,
		Payload:     append([]byte(nil), payload...),
		Raw:         raw,
		PacketCount: len(pkts),
	}
}

func defaultServerPrelogin(major, minor, build uint16, instName string, threadID uint32) PreloginOptions {
	if instName == "" {
		instName = "MSSQLSERVER"
	}
	var ver [6]byte
	ver[0] = byte(major)
	ver[1] = byte(minor)
	binary.BigEndian.PutUint16(ver[2:4], build)
	binary.BigEndian.PutUint16(ver[4:6], 0)
	return PreloginOptions{
		HasVersion:    true,
		Version:       ver,
		HasEncryption: true,
		Encryption:    EncryptNotSup,
		HasInstOpt:    true,
		InstOpt:       instName,
		HasThreadID:   true,
		ThreadID:      threadID,
		HasMARS:       true,
		MARS:          0x00,
	}
}

func defaultClientPrelogin(threadID uint32) PreloginOptions {
	var ver [6]byte
	ver[0] = 15
	ver[1] = 0
	binary.BigEndian.PutUint16(ver[2:4], 0)
	binary.BigEndian.PutUint16(ver[4:6], 0)
	return PreloginOptions{
		HasVersion:    true,
		Version:       ver,
		HasEncryption: true,
		Encryption:    EncryptNotSup,
		HasInstOpt:    true,
		InstOpt:       "",
		HasThreadID:   true,
		ThreadID:      threadID,
		HasMARS:       true,
		MARS:          0x00,
	}
}

func encodePrelogin(opts PreloginOptions) []byte {
	fields := make(map[uint8][]byte)
	if opts.HasVersion {
		v := make([]byte, 6)
		copy(v, opts.Version[:])
		fields[PreloginVersion] = v
	}
	if opts.HasEncryption {
		fields[PreloginEncryption] = []byte{opts.Encryption}
	}
	if opts.HasInstOpt {
		fields[PreloginInstOpt] = append([]byte(opts.InstOpt), 0x00)
	}
	if opts.HasThreadID {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, opts.ThreadID)
		fields[PreloginThreadID] = b
	}
	if opts.HasMARS {
		fields[PreloginMARS] = []byte{opts.MARS}
	}
	if opts.HasFedAuth {
		fields[PreloginFedAuthRequired] = []byte{opts.FedAuthRequired}
	}
	for k, v := range opts.Raw {
		if _, exists := fields[k]; !exists && k != PreloginTerminator {
			fields[k] = append([]byte(nil), v...)
		}
	}

	keys := make([]int, 0, len(fields))
	for k := range fields {
		keys = append(keys, int(k))
	}
	sort.Ints(keys)

	offset := uint16(5*len(keys) + 1)
	var out []byte
	for _, k := range keys {
		val := fields[uint8(k)]
		var entry [5]byte
		entry[0] = uint8(k)
		binary.BigEndian.PutUint16(entry[1:3], offset)
		binary.BigEndian.PutUint16(entry[3:5], uint16(len(val)))
		out = append(out, entry[:]...)
		offset += uint16(len(val))
	}
	out = append(out, PreloginTerminator)
	for _, k := range keys {
		out = append(out, fields[uint8(k)]...)
	}
	return out
}

func decodePrelogin(payload []byte) (PreloginOptions, error) {
	if len(payload) == 0 {
		return PreloginOptions{}, errors.New(core.Tr("PRELOGIN 负载为空", "Empty PRELOGIN payload"))
	}
	opts := PreloginOptions{Raw: make(map[uint8][]byte)}
	pos := 0
	for {
		if pos >= len(payload) {
			return PreloginOptions{}, errors.New(core.Tr("PRELOGIN 选项目录缺少 0xFF 终止符", "PRELOGIN option table missing 0xFF terminator"))
		}
		tok := payload[pos]
		if tok == PreloginTerminator {
			break
		}
		if pos+5 > len(payload) {
			return PreloginOptions{}, errors.New(core.Tr("PRELOGIN 选项头截断", "Truncated PRELOGIN option header"))
		}
		off := int(binary.BigEndian.Uint16(payload[pos+1 : pos+3]))
		length := int(binary.BigEndian.Uint16(payload[pos+3 : pos+5]))
		if off < 0 || length < 0 || off+length > len(payload) {
			return PreloginOptions{}, fmt.Errorf(core.Tr("PRELOGIN 选项 0x%02X 越界 (offset=%d, len=%d)", "PRELOGIN option 0x%02X out of bounds (offset=%d, len=%d)"), tok, off, length)
		}
		val := append([]byte(nil), payload[off:off+length]...)
		opts.Raw[tok] = val
		switch tok {
		case PreloginVersion:
			if len(val) >= 6 {
				copy(opts.Version[:], val[:6])
				opts.HasVersion = true
			}
		case PreloginEncryption:
			if len(val) >= 1 {
				opts.Encryption = val[0]
				opts.HasEncryption = true
			}
		case PreloginInstOpt:
			opts.InstOpt = strings.TrimRight(string(val), "\x00")
			opts.HasInstOpt = true
		case PreloginThreadID:
			if len(val) >= 4 {
				opts.ThreadID = binary.BigEndian.Uint32(val[:4])
				opts.HasThreadID = true
			}
		case PreloginMARS:
			if len(val) >= 1 {
				opts.MARS = val[0]
				opts.HasMARS = true
			}
		case PreloginFedAuthRequired:
			if len(val) >= 1 {
				opts.FedAuthRequired = val[0]
				opts.HasFedAuth = true
			}
		}
		pos += 5
	}
	return opts, nil
}

func encodeLogin7(l Login7) []byte {
	if l.TDSVersion == 0 {
		l.TDSVersion = TDSVer74
	}
	if l.PacketSize == 0 {
		l.PacketSize = DefaultPacketSize
	}
	if l.ClientLCID == 0 {
		l.ClientLCID = 0x00000409 // en-US
	}
	if l.OptionFlags1 == 0 {
		l.OptionFlags1 = Opt1UseDB | Opt1SetLang
	}
	if l.OptionFlags2 == 0 {
		l.OptionFlags2 = Opt2ODBC
	}
	if l.CltIntName == "" {
		l.CltIntName = "protosim-tds"
	}

	hostB := encodeUTF16LE(l.HostName)
	userB := encodeUTF16LE(l.UserName)
	passB := manglePassword(l.Password)
	appB := encodeUTF16LE(l.AppName)
	srvB := encodeUTF16LE(l.ServerName)
	cltB := encodeUTF16LE(l.CltIntName)
	langB := encodeUTF16LE(l.Language)
	dbB := encodeUTF16LE(l.Database)
	atchB := encodeUTF16LE(l.AtchDBFile)
	chgPassB := manglePassword(l.ChangePassword)

	hdr := make([]byte, login7FixedHeaderLen)
	off := uint16(login7FixedHeaderLen)

	putPair := func(pos int, data []byte, isChar bool) {
		binary.LittleEndian.PutUint16(hdr[pos:], off)
		n := len(data)
		if isChar {
			n /= 2
		}
		binary.LittleEndian.PutUint16(hdr[pos+2:], uint16(n))
		off += uint16(len(data))
	}

	opt3 := l.OptionFlags3
	if len(chgPassB) > 0 {
		opt3 |= Opt3ChangePassword
	}

	binary.LittleEndian.PutUint32(hdr[4:8], l.TDSVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], l.PacketSize)
	binary.LittleEndian.PutUint32(hdr[12:16], l.ClientProgVer)
	binary.LittleEndian.PutUint32(hdr[16:20], l.ClientPID)
	binary.LittleEndian.PutUint32(hdr[20:24], l.ConnectionID)
	hdr[24] = l.OptionFlags1
	hdr[25] = l.OptionFlags2
	hdr[26] = l.TypeFlags
	hdr[27] = opt3
	binary.LittleEndian.PutUint32(hdr[28:32], uint32(l.ClientTimeZone))
	binary.LittleEndian.PutUint32(hdr[32:36], l.ClientLCID)

	putPair(36, hostB, true)
	putPair(40, userB, true)
	putPair(44, passB, true)
	putPair(48, appB, true)
	putPair(52, srvB, true)
	// Offset 56..59: Unused / Extension
	binary.LittleEndian.PutUint16(hdr[56:], off)
	binary.LittleEndian.PutUint16(hdr[58:], 0)
	putPair(60, cltB, true)
	putPair(64, langB, true)
	putPair(68, dbB, true)
	copy(hdr[72:78], l.ClientID[:])
	putPair(78, l.SSPI, false)
	putPair(82, atchB, true)
	putPair(86, chgPassB, true)
	binary.LittleEndian.PutUint32(hdr[90:94], uint32(len(l.SSPI)))

	binary.LittleEndian.PutUint32(hdr[0:4], uint32(off))

	out := make([]byte, 0, int(off))
	out = append(out, hdr...)
	out = append(out, hostB...)
	out = append(out, userB...)
	out = append(out, passB...)
	out = append(out, appB...)
	out = append(out, srvB...)
	out = append(out, cltB...)
	out = append(out, langB...)
	out = append(out, dbB...)
	out = append(out, l.SSPI...)
	out = append(out, atchB...)
	out = append(out, chgPassB...)
	return out
}

func decodeLogin7(payload []byte) (Login7, error) {
	if len(payload) < 86 {
		return Login7{}, fmt.Errorf(core.Tr("LOGIN7 报文过短 (%d B)", "LOGIN7 packet too short (%d B)"), len(payload))
	}
	l := Login7{
		TotalLength:    binary.LittleEndian.Uint32(payload[0:4]),
		TDSVersion:     binary.LittleEndian.Uint32(payload[4:8]),
		PacketSize:     binary.LittleEndian.Uint32(payload[8:12]),
		ClientProgVer:  binary.LittleEndian.Uint32(payload[12:16]),
		ClientPID:      binary.LittleEndian.Uint32(payload[16:20]),
		ConnectionID:   binary.LittleEndian.Uint32(payload[20:24]),
		OptionFlags1:   payload[24],
		OptionFlags2:   payload[25],
		TypeFlags:      payload[26],
		OptionFlags3:   payload[27],
		ClientTimeZone: int32(binary.LittleEndian.Uint32(payload[28:32])),
		ClientLCID:     binary.LittleEndian.Uint32(payload[32:36]),
	}
	if len(payload) >= 78 {
		copy(l.ClientID[:], payload[72:78])
	}

	readStr := func(pos int) (string, int, int) {
		if pos+4 > len(payload) {
			return "", 0, 0
		}
		off := int(binary.LittleEndian.Uint16(payload[pos : pos+2]))
		charLen := int(binary.LittleEndian.Uint16(payload[pos+2 : pos+4]))
		byteLen := charLen * 2
		if charLen == 0 || off < 0 || off+byteLen > len(payload) {
			return "", off, byteLen
		}
		return decodeUTF16LE(payload[off : off+byteLen]), off, byteLen
	}

	l.HostName, _, _ = readStr(36)
	l.UserName, _, _ = readStr(40)

	// Password (mangled UTF-16LE)
	pOff := int(binary.LittleEndian.Uint16(payload[44:46]))
	pLen := int(binary.LittleEndian.Uint16(payload[46:48])) * 2
	if pLen > 0 && pOff >= 0 && pOff < len(payload) {
		end := pOff + pLen
		if end > len(payload) {
			end = len(payload)
		}
		l.PasswordOffset = pOff
		l.PasswordByteLen = end - pOff
		l.Password = unmanglePassword(payload[pOff:end])
	}

	l.AppName, _, _ = readStr(48)
	l.ServerName, _, _ = readStr(52)
	l.CltIntName, _, _ = readStr(60)
	l.Language, _, _ = readStr(64)
	l.Database, _, _ = readStr(68)

	if len(payload) >= 82 {
		sOff := int(binary.LittleEndian.Uint16(payload[78:80]))
		sLen := int(binary.LittleEndian.Uint16(payload[80:82]))
		if len(payload) >= 94 && sLen == 0xFFFF {
			sLen = int(binary.LittleEndian.Uint32(payload[90:94]))
		}
		if sLen > 0 && sOff >= 0 && sOff+sLen <= len(payload) {
			l.SSPI = append([]byte(nil), payload[sOff:sOff+sLen]...)
		}
	}
	if len(payload) >= 86 {
		l.AtchDBFile, _, _ = readStr(82)
	}
	if len(payload) >= 90 {
		cpOff := int(binary.LittleEndian.Uint16(payload[86:88]))
		cpLen := int(binary.LittleEndian.Uint16(payload[88:90])) * 2
		if cpLen > 0 && cpOff >= 0 && cpOff < len(payload) {
			end := cpOff + cpLen
			if end > len(payload) {
				end = len(payload)
			}
			l.ChangePasswordOffset = cpOff
			l.ChangePasswordByteLen = end - cpOff
			l.ChangePassword = unmanglePassword(payload[cpOff:end])
		}
	}
	return l, nil
}

func encodeAllHeadersTransDescr(transDescr uint64, reqCount uint32) []byte {
	if reqCount == 0 {
		reqCount = 1
	}
	buf := make([]byte, 22)
	binary.LittleEndian.PutUint32(buf[0:4], 22)              // TotalLength
	binary.LittleEndian.PutUint32(buf[4:8], 18)              // HeaderLength
	binary.LittleEndian.PutUint16(buf[8:10], AllHdrTransDescr)
	binary.LittleEndian.PutUint64(buf[10:18], transDescr)
	binary.LittleEndian.PutUint32(buf[18:22], reqCount)
	return buf
}

// parseAllHeaders heuristically detects and skips TDS 7.2+ ALL_HEADERS while staying compatible
// with legacy SQL_BATCH/RPC packets that omit ALL_HEADERS.
func parseAllHeaders(payload []byte) AllHeaderInfo {
	if len(payload) < 10 {
		return AllHeaderInfo{}
	}
	totalLen := binary.LittleEndian.Uint32(payload[0:4])
	if totalLen < 4 || totalLen >= 0x100 || int(totalLen) > len(payload) {
		return AllHeaderInfo{}
	}
	if totalLen == 4 {
		return AllHeaderInfo{Present: true, TotalLen: 4, BodyOffset: 4}
	}
	info := AllHeaderInfo{Present: true, TotalLen: totalLen, BodyOffset: int(totalLen)}
	off := 4
	for off < int(totalLen) {
		if off+6 > int(totalLen) {
			return AllHeaderInfo{}
		}
		hdrLen := binary.LittleEndian.Uint32(payload[off : off+4])
		hdrType := binary.LittleEndian.Uint16(payload[off+4 : off+6])
		if hdrLen < 6 || off+int(hdrLen) > int(totalLen) {
			return AllHeaderInfo{}
		}
		switch hdrType {
		case AllHdrQueryNotif, AllHdrTraceActivity:
		case AllHdrTransDescr:
			if hdrLen == 18 && off+18 <= int(totalLen) {
				info.TransDescr = binary.LittleEndian.Uint64(payload[off+6 : off+14])
				info.RequestCount = binary.LittleEndian.Uint32(payload[off+14 : off+18])
			}
		default:
			return AllHeaderInfo{}
		}
		off += int(hdrLen)
	}
	return info
}

func encodeSQLBatch(sqlText string, transDescr uint64) []byte {
	hdr := encodeAllHeadersTransDescr(transDescr, 1)
	body := encodeUTF16LE(sqlText)
	out := make([]byte, 0, len(hdr)+len(body))
	out = append(out, hdr...)
	out = append(out, body...)
	return out
}

func decodeSQLBatch(payload []byte) (string, AllHeaderInfo, error) {
	hdr := parseAllHeaders(payload)
	body := payload[hdr.BodyOffset:]
	if len(body)%2 != 0 {
		body = body[:len(body)-1]
	}
	return decodeUTF16LE(body), hdr, nil
}

func encodeAttention(spid uint16) []byte {
	return encodeTDSMessage(TypeAttention, spid, DefaultPacketSize, nil)
}

func packetTypeName(t uint8) string {
	switch t {
	case TypeSQLBatch:
		return "SQL_BATCH"
	case TypePreTDS7Login:
		return "PRE_TDS7_LOGIN"
	case TypeRPCRequest:
		return "RPC_REQUEST"
	case TypeTabularResult:
		return "TABULAR_RESULT"
	case TypeAttention:
		return "ATTENTION"
	case TypeBulkLoadBCP:
		return "BULK_LOAD_BCP"
	case TypeFedAuthToken:
		return "FEDAUTH_TOKEN"
	case TypeTransMgrReq:
		return "TRANS_MGR_REQ"
	case TypeNormal:
		return "NORMAL"
	case TypeLogin7:
		return "LOGIN7"
	case TypeSSPI:
		return "SSPI"
	case TypePrelogin:
		return "PRELOGIN"
	default:
		return fmt.Sprintf("UNKNOWN_0x%02X", t)
	}
}

func statusFlagsDesc(st uint8) string {
	var parts []string
	if st == 0 {
		return "NORMAL"
	}
	if st&StatusEOM != 0 {
		parts = append(parts, "EOM")
	}
	if st&StatusIgnoreEvent != 0 {
		parts = append(parts, "IGNORE")
	}
	if st&StatusResetConn != 0 {
		parts = append(parts, "RESET_CONN")
	}
	if st&StatusResetConnSkipTran != 0 {
		parts = append(parts, "RESET_SKIP_TRAN")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%02X", st)
	}
	return strings.Join(parts, "|")
}

func encryptionName(e uint8) string {
	switch e {
	case EncryptOff:
		return "ENCRYPT_OFF"
	case EncryptOn:
		return "ENCRYPT_ON"
	case EncryptNotSup:
		return "ENCRYPT_NOT_SUP"
	case EncryptReq:
		return "ENCRYPT_REQ"
	case EncryptStrict:
		return "ENCRYPT_STRICT"
	default:
		return fmt.Sprintf("UNKNOWN_0x%02X", e)
	}
}

func preloginTokenName(tok uint8) string {
	switch tok {
	case PreloginVersion:
		return "VERSION"
	case PreloginEncryption:
		return "ENCRYPTION"
	case PreloginInstOpt:
		return "INSTOPT"
	case PreloginThreadID:
		return "THREADID"
	case PreloginMARS:
		return "MARS"
	case PreloginTraceID:
		return "TRACEID"
	case PreloginFedAuthRequired:
		return "FEDAUTHREQUIRED"
	case PreloginNonceOpt:
		return "NONCEOPT"
	case PreloginTerminator:
		return "TERMINATOR"
	default:
		return fmt.Sprintf("OPT_0x%02X", tok)
	}
}

func tdsVersionName(v uint32) string {
	switch v {
	case TDSVer70:
		return "TDS 7.0"
	case TDSVer71:
		return "TDS 7.1"
	case TDSVer71Rev1:
		return "TDS 7.1 Rev1"
	case TDSVer72:
		return "TDS 7.2"
	case TDSVer73A:
		return "TDS 7.3A"
	case TDSVer73B:
		return "TDS 7.3B"
	case TDSVer74:
		return "TDS 7.4"
	case TDSVer80:
		return "TDS 8.0"
	default:
		return fmt.Sprintf("0x%08X", v)
	}
}

func formatHexLimit(b []byte) string {
	if len(b) <= MaxHexLogBytes {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("%s ... (+%d B)", core.FormatHexBytes(b[:MaxHexLogBytes]), len(b)-MaxHexLogBytes)
}
