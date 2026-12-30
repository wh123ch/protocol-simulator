// Package ntp implements NTPv3/NTPv4 (RFC 5905) and SNTPv4 (RFC 4330)
// over UDP port 123 in pure Go with zero external dependencies.
package ntp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "ntp"
	DefaultPort          = 123
	ServerConfigFileName = "ntp-server.json"
	HeaderSize           = 48

	// Seconds between NTP prime epoch (1900-01-01 00:00:00 UTC)
	// and Unix epoch (1970-01-01 00:00:00 UTC). RFC 5905 §6 Figure 4.
	UnixEpochOffset = int64(2208988800)

	// NTP era 0/1 wrap length (2^32 seconds).
	ntpEraSeconds = int64(1) << 32

	// Leap Indicator (LI, 2 bits) - RFC 5905 §7.3 Figure 9.
	LINoWarning uint8 = 0
	LIAddSecond uint8 = 1 // last minute of day has 61 seconds
	LIDelSecond uint8 = 2 // last minute of day has 59 seconds
	LIAlarm     uint8 = 3 // unknown / clock unsynchronized

	// Mode (3 bits) - RFC 5905 §7.3 Figure 10 & RFC 4330 §4.
	ModeReserved         uint8 = 0
	ModeSymmetricActive  uint8 = 1
	ModeSymmetricPassive uint8 = 2
	ModeClient           uint8 = 3
	ModeServer           uint8 = 4
	ModeBroadcast        uint8 = 5
	ModeControl          uint8 = 6
	ModePrivate          uint8 = 7

	// Stratum boundaries - RFC 5905 §7.3 Figure 11.
	StratumKoD         uint8 = 0
	StratumPrimary     uint8 = 1
	StratumUnsync      uint8 = 16
	MinExtensionLength       = 16 // RFC 5905 §7.5
)

// ExtensionField represents an NTPv4 extension field (RFC 5905 §7.5 Figure 14).
type ExtensionField struct {
	Type     uint16 `json:"type"`
	Length   uint16 `json:"length"`   // total octets including 4B header and padding
	Value    []byte `json:"-"`        // payload after 4B header (includes any zero padding)
	Aligned  bool   `json:"aligned"`  // Length%4 == 0
	MinLenOK bool   `json:"minLenOk"` // Length >= 16 (RFC 5905 §7.5)
}

// Packet represents an NTPv3/NTPv4 UDP message (48B header + optional extensions/MAC).
type Packet struct {
	Leap           uint8
	Version        uint8
	Mode           uint8
	Stratum        uint8
	Poll           int8
	Precision      int8
	RootDelay      int32  // 32-bit signed 16.16 fixed-point seconds (RFC 4330 §4)
	RootDispersion uint32 // 32-bit unsigned 16.16 fixed-point seconds (RFC 4330 §4)
	RefID          [4]byte
	RefTS          uint64
	OriginTS       uint64 // T1
	ReceiveTS      uint64 // T2
	TransmitTS     uint64 // T3

	Extensions   []ExtensionField
	MAC          []byte // optional legacy symmetric MAC (4B KeyID + 16B MD5 or 20B SHA1)
	HasCryptoNAK bool   // trailing 4 zero bytes (RFC 5905 §9.2)
	Trailing     []byte // unrecognized trailing bytes
	ExtError     string // non-empty if extension parsing encountered malformed framing
}

// TimeToNTP converts a time.Time to an exact 64-bit NTP timestamp using integer math.
// Zero time maps to 0 (RFC 5905 §6 special case: unknown/unsynchronized).
func TimeToNTP(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	u := t.UTC()
	sec := uint64(u.Unix() + UnixEpochOffset)
	nsec := uint64(u.Nanosecond())
	// Round half-up: ((nsec << 32) + 5e8) / 1e9.
	// Max numerator is 999_999_999 * 2^32 + 5e8 < 2^62 (no uint64 overflow).
	frac := ((nsec << 32) + 500_000_000) / 1_000_000_000
	return (uint64(uint32(sec)) << 32) | uint64(uint32(frac))
}

// NTPToTime converts a 64-bit NTP timestamp to UTC time.Time with exact nanosecond rounding.
// Era resolution follows RFC 4330 §3: bit 31 set => Era 0 (1968-2036), bit 31 clear => Era 1 (2036-2104).
func NTPToTime(ts uint64) time.Time {
	if ts == 0 {
		return time.Time{}
	}
	sec := uint64(ts >> 32)
	frac := ts & 0xFFFFFFFF
	nsec := ((frac * 1_000_000_000) + (uint64(1) << 31)) >> 32
	if nsec >= 1_000_000_000 {
		sec++
		nsec -= 1_000_000_000
	}
	var unixSec int64
	if (sec & 0x80000000) != 0 {
		unixSec = int64(sec) - UnixEpochOffset
	} else {
		unixSec = int64(sec) + ntpEraSeconds - UnixEpochOffset
	}
	return time.Unix(unixSec, int64(nsec)).UTC()
}

// FormatNTPTime formats a 64-bit NTP timestamp as UTC RFC3339Nano, or localized unset label if zero.
func FormatNTPTime(ts uint64) string {
	if ts == 0 {
		return core.Tr("0 (未设置)", "0 (unset)")
	}
	return NTPToTime(ts).Format(time.RFC3339Nano)
}

// FormatNTPTimeHex returns the canonical 16-char uppercase hex representation.
func FormatNTPTimeHex(ts uint64) string {
	return fmt.Sprintf("0x%016X", ts)
}

// ntpDiffToSeconds converts a two's-complement 64-bit NTP timestamp difference
// (a - b) to floating-point seconds without epoch cancellation loss.
func ntpDiffToSeconds(diff int64) float64 {
	sec := diff >> 32
	frac := uint64(diff) & 0xFFFFFFFF
	return float64(sec) + float64(frac)/4294967296.0
}

// CalculateOffsetDelay computes RFC 5905 §8 / RFC 4330 §5 clock offset (theta)
// and round-trip delay (delta) in milliseconds from T1..T4.
// Positive offsetMs means the server clock is ahead of the client clock.
func CalculateOffsetDelay(t1, t2, t3, t4 uint64) (offsetMs, delayMs float64) {
	d21 := ntpDiffToSeconds(int64(t2 - t1))
	d34 := ntpDiffToSeconds(int64(t3 - t4))
	d41 := ntpDiffToSeconds(int64(t4 - t1))
	d32 := ntpDiffToSeconds(int64(t3 - t2))
	offsetMs = (d21 + d34) * 500.0
	delayMs = (d41 - d32) * 1000.0
	return offsetMs, delayMs
}

// MsToShortSigned converts milliseconds to signed 16.16 fixed-point seconds (Root Delay).
func MsToShortSigned(ms float64) int32 {
	v := math.Round((ms / 1000.0) * 65536.0)
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < math.MinInt32 {
		return math.MinInt32
	}
	return int32(v)
}

// ShortSignedToMs converts signed 16.16 fixed-point seconds to milliseconds.
func ShortSignedToMs(v int32) float64 {
	return float64(v) * 1000.0 / 65536.0
}

// MsToShortUnsigned converts milliseconds to unsigned 16.16 fixed-point seconds (Root Dispersion).
func MsToShortUnsigned(ms float64) uint32 {
	if ms <= 0 {
		return 0
	}
	v := math.Round((ms / 1000.0) * 65536.0)
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

// ShortUnsignedToMs converts unsigned 16.16 fixed-point seconds to milliseconds.
func ShortUnsignedToMs(v uint32) float64 {
	return float64(v) * 1000.0 / 65536.0
}

// Encode serializes the NTP header, optional 4-byte-aligned extension fields, and optional MAC.
func (p *Packet) Encode() ([]byte, error) {
	if p.Leap > 3 {
		return nil, fmt.Errorf(core.Tr("无效 LI 值: %d (范围 0..3)", "invalid LI value: %d (range 0..3)"), p.Leap)
	}
	if p.Version > 7 {
		return nil, fmt.Errorf(core.Tr("无效 VN 值: %d (范围 0..7)", "invalid VN value: %d (range 0..7)"), p.Version)
	}
	if p.Mode > 7 {
		return nil, fmt.Errorf(core.Tr("无效 Mode 值: %d (范围 0..7)", "invalid Mode value: %d (range 0..7)"), p.Mode)
	}

	var buf bytes.Buffer
	buf.Grow(HeaderSize + len(p.Extensions)*16 + len(p.MAC))

	var hdr [HeaderSize]byte
	hdr[0] = (p.Leap << 6) | ((p.Version & 0x07) << 3) | (p.Mode & 0x07)
	hdr[1] = p.Stratum
	hdr[2] = byte(p.Poll)
	hdr[3] = byte(p.Precision)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(p.RootDelay))
	binary.BigEndian.PutUint32(hdr[8:12], p.RootDispersion)
	copy(hdr[12:16], p.RefID[:])
	binary.BigEndian.PutUint64(hdr[16:24], p.RefTS)
	binary.BigEndian.PutUint64(hdr[24:32], p.OriginTS)
	binary.BigEndian.PutUint64(hdr[32:40], p.ReceiveTS)
	binary.BigEndian.PutUint64(hdr[40:48], p.TransmitTS)
	buf.Write(hdr[:])

	for i, ext := range p.Extensions {
		rawLen := 4 + len(ext.Value)
		if ext.Length > 0 {
			if int(ext.Length) < rawLen {
				return nil, fmt.Errorf(core.Tr("扩展字段[%d] Length=%d 小于实际数据长度 %d", "extension field[%d] Length=%d smaller than actual data length %d"), i, ext.Length, rawLen)
			}
			rawLen = int(ext.Length)
		}
		if pad := (4 - (rawLen % 4)) % 4; pad != 0 {
			rawLen += pad
		}
		if rawLen > math.MaxUint16 {
			return nil, fmt.Errorf(core.Tr("扩展字段[%d] 长度 %d 超过 65535", "extension field[%d] length %d exceeds 65535"), i, rawLen)
		}
		var eh [4]byte
		binary.BigEndian.PutUint16(eh[0:2], ext.Type)
		binary.BigEndian.PutUint16(eh[2:4], uint16(rawLen))
		buf.Write(eh[:])
		buf.Write(ext.Value)
		if pad := rawLen - 4 - len(ext.Value); pad > 0 {
			buf.Write(make([]byte, pad))
		}
	}

	if p.HasCryptoNAK && len(p.MAC) == 0 {
		buf.Write([]byte{0, 0, 0, 0})
	} else if len(p.MAC) > 0 {
		buf.Write(p.MAC)
	}
	return buf.Bytes(), nil
}

// DecodePacket parses a raw UDP payload into an NTP Packet (48B header + optional extensions/MAC).
func DecodePacket(raw []byte) (Packet, error) {
	if len(raw) < HeaderSize {
		return Packet{}, fmt.Errorf(core.Tr("NTP 报文过短: %d 字节 (标准头部需至少 %d 字节)", "NTP packet too short: %d bytes (standard header requires at least %d bytes)"), len(raw), HeaderSize)
	}
	p := Packet{
		Leap:           (raw[0] >> 6) & 0x03,
		Version:        (raw[0] >> 3) & 0x07,
		Mode:           raw[0] & 0x07,
		Stratum:        raw[1],
		Poll:           int8(raw[2]),
		Precision:      int8(raw[3]),
		RootDelay:      int32(binary.BigEndian.Uint32(raw[4:8])),
		RootDispersion: binary.BigEndian.Uint32(raw[8:12]),
		RefTS:          binary.BigEndian.Uint64(raw[16:24]),
		OriginTS:       binary.BigEndian.Uint64(raw[24:32]),
		ReceiveTS:      binary.BigEndian.Uint64(raw[32:40]),
		TransmitTS:     binary.BigEndian.Uint64(raw[40:48]),
	}
	copy(p.RefID[:], raw[12:16])

	rest := raw[HeaderSize:]
	for len(rest) > 0 {
		if len(rest) == 4 {
			if rest[0] == 0 && rest[1] == 0 && rest[2] == 0 && rest[3] == 0 {
				p.HasCryptoNAK = true
			} else {
				p.Trailing = append([]byte(nil), rest...)
				p.ExtError = core.Tr("尾部存在 4 字节非零数据（非 crypto-NAK 且不足以构成扩展字段）", "4 trailing non-zero bytes (not crypto-NAK and too short for extension field)")
			}
			break
		}
		if len(rest) < 4 {
			p.Trailing = append([]byte(nil), rest...)
			p.ExtError = fmt.Sprintf(core.Tr("尾部剩余 %d 字节，不足扩展字段头或 MAC 长度", "trailing %d bytes too short for extension header or MAC"), len(rest))
			break
		}
		extType := binary.BigEndian.Uint16(rest[0:2])
		extLen := int(binary.BigEndian.Uint16(rest[2:4]))

		// Check if remaining bytes look like a legacy symmetric MAC (20B MD5 or 24B SHA-1)
		// rather than a properly framed extension field.
		remAfter := len(rest) - extLen
		looksLikeExt := extLen >= 4 && extLen <= len(rest) &&
			(remAfter == 0 || remAfter == 4 || remAfter >= 16) &&
			!(len(rest) == 20 && extType == 0) &&
			!(len(rest) == 24 && extType == 0)

		if (len(rest) == 20 || len(rest) == 24) && !looksLikeExt {
			p.MAC = append([]byte(nil), rest...)
			break
		}
		if extLen < 4 || extLen > len(rest) {
			if len(rest) == 20 || len(rest) == 24 {
				p.MAC = append([]byte(nil), rest...)
			} else {
				p.Trailing = append([]byte(nil), rest...)
				p.ExtError = fmt.Sprintf(core.Tr("扩展字段长度非法: Length=%d, 剩余字节=%d", "invalid extension field length: Length=%d, remaining=%d"), extLen, len(rest))
			}
			break
		}
		aligned := extLen%4 == 0
		minOK := extLen >= MinExtensionLength
		val := append([]byte(nil), rest[4:extLen]...)
		p.Extensions = append(p.Extensions, ExtensionField{
			Type:     extType,
			Length:   uint16(extLen),
			Value:    val,
			Aligned:  aligned,
			MinLenOK: minOK,
		})
		if !aligned {
			p.ExtError = fmt.Sprintf(core.Tr("扩展字段 Type=0x%04X Length=%d 未按 4 字节对齐 (RFC 5905 §7.5)", "extension field Type=0x%04X Length=%d not 4-byte aligned (RFC 5905 §7.5)"), extType, extLen)
		} else if !minOK {
			p.ExtError = fmt.Sprintf(core.Tr("扩展字段 Type=0x%04X Length=%d 小于 RFC 5905 §7.5 最小长度 16B", "extension field Type=0x%04X Length=%d shorter than RFC 5905 §7.5 minimum 16B"), extType, extLen)
		}
		rest = rest[extLen:]
	}
	return p, nil
}

// EncodeRefID encodes a Reference ID according to RFC 5905 §7.3.
// Stratum 0 (KoD) and 1 (Primary) use 4-char left-justified zero-padded ASCII.
// Stratum >= 2 uses an IPv4 address if valid; otherwise falls back to ASCII/zero.
func EncodeRefID(stratum uint8, refID string) [4]byte {
	var out [4]byte
	s := strings.TrimSpace(refID)
	if s == "" {
		if stratum == StratumPrimary {
			s = "LOCL"
		} else if stratum == StratumKoD {
			s = "RATE"
		} else {
			return [4]byte{127, 0, 0, 1}
		}
	}
	if stratum >= 2 {
		if ip := net.ParseIP(s); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				copy(out[:], ip4)
				return out
			}
		}
	}
	s = strings.ToUpper(s)
	copy(out[:], []byte(s))
	return out
}

// DecodeRefID formats a 4-byte Reference ID according to stratum.
func DecodeRefID(stratum uint8, raw [4]byte) string {
	if stratum <= 1 {
		b := bytes.TrimRight(raw[:], "\x00")
		if len(b) == 0 {
			return "0x00000000"
		}
		if isPrintableASCII(b) {
			return string(b)
		}
		return fmt.Sprintf("0x%02X%02X%02X%02X", raw[0], raw[1], raw[2], raw[3])
	}
	return net.IPv4(raw[0], raw[1], raw[2], raw[3]).String()
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// ModeName returns the localized description of an NTP Mode value.
func ModeName(mode uint8) string {
	switch mode {
	case ModeReserved:
		return core.Tr("保留 (0)", "Reserved (0)")
	case ModeSymmetricActive:
		return core.Tr("对称主动 Symmetric Active (1)", "Symmetric Active (1)")
	case ModeSymmetricPassive:
		return core.Tr("对称被动 Symmetric Passive (2)", "Symmetric Passive (2)")
	case ModeClient:
		return core.Tr("客户端 Client (3)", "Client (3)")
	case ModeServer:
		return core.Tr("服务端 Server (4)", "Server (4)")
	case ModeBroadcast:
		return core.Tr("广播 Broadcast (5)", "Broadcast (5)")
	case ModeControl:
		return core.Tr("控制报文 Control (6)", "Control (6)")
	case ModePrivate:
		return core.Tr("私有保留 Private (7)", "Private (7)")
	default:
		return fmt.Sprintf(core.Tr("未知 (%d)", "Unknown (%d)"), mode)
	}
}

// ModeShortName returns a concise FC label for FrameLog.
func ModeShortName(mode uint8) string {
	switch mode {
	case ModeSymmetricActive:
		return "SYM-ACT"
	case ModeSymmetricPassive:
		return "SYM-PAS"
	case ModeClient:
		return "CLIENT"
	case ModeServer:
		return "SERVER"
	case ModeBroadcast:
		return "BCAST"
	case ModeControl:
		return "CTRL"
	case ModePrivate:
		return "PRIV"
	default:
		return "RSV"
	}
}

// LeapName returns the localized description for Leap Indicator (LI).
func LeapName(li uint8) string {
	switch li {
	case LINoWarning:
		return core.Tr("无闰秒警告 (0)", "No warning (0)")
	case LIAddSecond:
		return core.Tr("最后一分钟 61 秒 (+1s)", "Last minute has 61 seconds (+1s)")
	case LIDelSecond:
		return core.Tr("最后一分钟 59 秒 (-1s)", "Last minute has 59 seconds (-1s)")
	case LIAlarm:
		return core.Tr("告警 / 时钟未同步 (3)", "Alarm / clock unsynchronized (3)")
	default:
		return fmt.Sprintf(core.Tr("未知 (%d)", "Unknown (%d)"), li)
	}
}

// StratumName returns the localized description for Stratum.
func StratumName(s uint8) string {
	switch {
	case s == 0:
		return core.Tr("0 (KoD 吻死 / 未指定)", "0 (KoD / unspecified)")
	case s == 1:
		return core.Tr("1 (一级参考时钟 Primary)", "1 (Primary reference clock)")
	case s >= 2 && s <= 15:
		return fmt.Sprintf(core.Tr("%d (二级时钟 Secondary)", "%d (Secondary server)"), s)
	case s == 16:
		return core.Tr("16 (未同步 Unsynchronized)", "16 (Unsynchronized)")
	default:
		return fmt.Sprintf(core.Tr("%d (保留)", "%d (Reserved)"), s)
	}
}

// KoDMeaning returns the localized explanation for RFC 5905 §7.4 Kiss-o'-Death codes.
func KoDMeaning(code string) string {
	c := strings.ToUpper(strings.TrimRight(strings.TrimSpace(code), "\x00"))
	switch c {
	case "ACST":
		return core.Tr("属于单播/任播关联服务端", "Association belongs to a unicast/anycast server")
	case "AUTH":
		return core.Tr("服务端认证失败", "Server authentication failed")
	case "AUTO":
		return core.Tr("Autokey 序列失败", "Autokey sequence failed")
	case "BCST":
		return core.Tr("属于广播服务端关联", "Association belongs to a broadcast server")
	case "CRYP":
		return core.Tr("密码学认证或标识失败", "Cryptographic authentication or identification failed")
	case "DENY":
		return core.Tr("服务端拒绝访问（应停止向该服务端发送请求）", "Access denied by server (stop querying this server)")
	case "DROP":
		return core.Tr("对称模式对端丢失", "Lost peer in symmetric mode")
	case "RSTR":
		return core.Tr("本地策略拒绝访问（应停止向该服务端发送请求）", "Access denied due to local policy (stop querying this server)")
	case "INIT":
		return core.Tr("关联尚未完成首次同步", "Association has not yet synchronized for the first time")
	case "MCST":
		return core.Tr("属于动态发现的多播服务端", "Association belongs to a dynamically discovered multicast server")
	case "NKEY":
		return core.Tr("未找到密钥或密钥不受信任", "No key found or key untrusted")
	case "RATE":
		return core.Tr("请求速率超限（应立即增大轮询间隔退避）", "Rate exceeded (increase poll interval immediately)")
	case "RMOT":
		return core.Tr("远端 ntpdc 修改了关联", "Association modified by remote ntpdc")
	case "STEP":
		return core.Tr("系统时钟发生阶跃跳变，尚未重新同步", "Step change in system time, not yet resynchronized")
	default:
		if strings.HasPrefix(c, "X") {
			return core.Tr("实验保留吻死码 (未知时按 RFC 5905 忽略)", "Experimental kiss code (ignore if unknown per RFC 5905)")
		}
		return core.Tr("未知/自定义 KoD 代码", "Unknown/custom KoD code")
	}
}

// RefClockMeaning returns the localized description for common Stratum 1 ASCII Reference IDs.
func RefClockMeaning(code string) string {
	c := strings.ToUpper(strings.TrimRight(strings.TrimSpace(code), "\x00"))
	switch c {
	case "GPS":
		return core.Tr("GPS 卫星授时", "GPS satellite time")
	case "GAL":
		return core.Tr("Galileo 卫星授时", "Galileo satellite time")
	case "GOES":
		return core.Tr("GOES 地球同步卫星", "GOES geostationary satellite")
	case "LOCL":
		return core.Tr("本地未校准参考时钟", "Undisciplined local clock")
	case "ATOM":
		return core.Tr("原子钟参考源", "Atomic clock source")
	case "PPS":
		return core.Tr("秒脉冲 (PPS) 参考源", "Pulse-per-second (PPS) source")
	case "IRIG":
		return core.Tr("IRIG 时间码", "IRIG time code")
	case "WWVB":
		return core.Tr("WWVB 长波电台 (60 kHz)", "WWVB LF radio (60 kHz)")
	case "DCF":
		return core.Tr("DCF77 长波电台 (77.5 kHz)", "DCF77 LF radio (77.5 kHz)")
	case "MSF":
		return core.Tr("MSF 长波电台 (60 kHz)", "MSF LF radio (60 kHz)")
	case "JJY":
		return core.Tr("JJY 长波电台 (40/60 kHz)", "JJY LF radio (40/60 kHz)")
	case "CHU":
		return core.Tr("CHU 短波授时台", "CHU HF time signal")
	case "WWV":
		return core.Tr("WWV 短波授时台", "WWV HF time signal")
	case "WWVH":
		return core.Tr("WWVH 短波授时台", "WWVH HF time signal")
	case "CESM":
		return core.Tr("铯原子钟", "Cesium atomic clock")
	case "RBDM":
		return core.Tr("铷原子钟", "Rubidium atomic clock")
	case "NIST", "ACTS":
		return core.Tr("NIST 电话拨号授时", "NIST dial-up time service")
	case "USNO":
		return core.Tr("USNO 电话拨号授时", "USNO dial-up time service")
	case "PTB":
		return core.Tr("PTB 欧洲授时", "PTB time service")
	default:
		if strings.HasPrefix(c, "X") {
			return core.Tr("实验自定义时钟源", "Experimental custom clock source")
		}
		return core.Tr("参考时钟标识", "Reference clock identifier")
	}
}

// FormatLog2Seconds renders an int8 log2(s) exponent as a human-readable duration.
func FormatLog2Seconds(exp int8) string {
	sec := math.Exp2(float64(exp))
	switch {
	case sec >= 1:
		return fmt.Sprintf("2^%d = %.3g s", exp, sec)
	case sec >= 1e-3:
		return fmt.Sprintf("2^%d = %.3f ms", exp, sec*1e3)
	case sec >= 1e-6:
		return fmt.Sprintf("2^%d = %.3f µs", exp, sec*1e6)
	default:
		return fmt.Sprintf("2^%d = %.3f ns", exp, sec*1e9)
	}
}
