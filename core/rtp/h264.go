package rtp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// RFC 6184 §5.3 H.264 NAL unit type constants.
const (
	NALNonIDR uint8 = 1
	NALIDR    uint8 = 5
	NALSEI    uint8 = 6
	NALSPS    uint8 = 7
	NALPPS    uint8 = 8
	NALAUD    uint8 = 9
	NALSTAPA  uint8 = 24
	NALSTAPB  uint8 = 25
	NALMTAP16 uint8 = 26
	NALMTAP24 uint8 = 27
	NALFUA    uint8 = 28
	NALFUB    uint8 = 29

	DefaultMTU = 1200
)

// H264RTPPayload is one RTP payload slice produced by PacketizeH264 together with its Marker bit.
type H264RTPPayload struct {
	Data   []byte
	Marker bool
}

// NALTypeName returns a concise human-readable label for an H.264 NAL type (0..31).
func NALTypeName(t uint8) string {
	switch t {
	case NALNonIDR:
		return "Non-IDR Slice"
	case NALIDR:
		return "IDR Slice"
	case NALSEI:
		return "SEI"
	case NALSPS:
		return "SPS"
	case NALPPS:
		return "PPS"
	case NALAUD:
		return "AUD"
	case 12:
		return "Filler"
	case NALSTAPA:
		return "STAP-A"
	case NALSTAPB:
		return "STAP-B"
	case NALMTAP16:
		return "MTAP16"
	case NALMTAP24:
		return "MTAP24"
	case NALFUA:
		return "FU-A"
	case NALFUB:
		return "FU-B"
	default:
		if t >= 1 && t <= 23 {
			return fmt.Sprintf("VCL/NAL(%d)", t)
		}
		return fmt.Sprintf("Reserved(%d)", t)
	}
}

// ExtractProfileLevelID returns the 6-hex-character profile-level-id from a raw SPS NALU.
func ExtractProfileLevelID(sps []byte) string {
	if len(sps) < 4 {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(sps[1:4]))
}

// RBSPToEBSP applies ISO/IEC 14496-10 §7.4.1 emulation prevention escaping:
// 00 00 00 -> 00 00 03 00
// 00 00 01 -> 00 00 03 01
// 00 00 02 -> 00 00 03 02
// 00 00 03 -> 00 00 03 03
func RBSPToEBSP(rbsp []byte) []byte {
	out := make([]byte, 0, len(rbsp)+len(rbsp)/16+4)
	zeros := 0
	for _, b := range rbsp {
		if zeros == 2 && b <= 0x03 {
			out = append(out, 0x03)
			zeros = 0
		}
		out = append(out, b)
		if b == 0x00 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

// EBSPToRBSP removes ISO/IEC 14496-10 §7.4.1 emulation prevention 0x03 bytes.
func EBSPToRBSP(ebsp []byte) []byte {
	out := make([]byte, 0, len(ebsp))
	zeros := 0
	for i := 0; i < len(ebsp); i++ {
		b := ebsp[i]
		if zeros == 2 && b == 0x03 && i+1 < len(ebsp) && ebsp[i+1] <= 0x03 {
			zeros = 0
			continue
		}
		out = append(out, b)
		if b == 0x00 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

// SplitAnnexB splits an Annex-B H.264 byte stream (00 00 01 or 00 00 00 01 start codes)
// into bare NAL units (without start codes).
func SplitAnnexB(data []byte) [][]byte {
	var nalus [][]byte
	n := len(data)
	start := -1
	i := 0
	for i < n {
		// Look for 00 00 01 or 00 00 00 01.
		scLen := 0
		if i+2 < n && data[i] == 0 && data[i+1] == 0 && data[i+2] == 1 {
			scLen = 3
		} else if i+3 < n && data[i] == 0 && data[i+1] == 0 && data[i+2] == 0 && data[i+3] == 1 {
			scLen = 4
		}
		if scLen > 0 {
			if start >= 0 {
				end := i
				for end > start && data[end-1] == 0 {
					end--
				}
				if end > start {
					unit := make([]byte, end-start)
					copy(unit, data[start:end])
					nalus = append(nalus, unit)
				}
			}
			i += scLen
			start = i
			continue
		}
		i++
	}
	if start >= 0 && start < n {
		end := n
		for end > start && data[end-1] == 0 {
			// Keep genuine trailing zeros in slices only when strictly needed;
			// Annex-B RBSP trailing bits always end in non-zero byte (stop bit 1),
			// except emulation-safe trailing zeros. Only strip zeros before a start code.
			break
		}
		if end > start {
			unit := make([]byte, end-start)
			copy(unit, data[start:end])
			nalus = append(nalus, unit)
		}
	}
	return nalus
}

// JoinAnnexB prepends 4-byte Annex-B start codes (00 00 00 01) to each non-empty NALU.
func JoinAnnexB(nalus ...[]byte) []byte {
	var total int
	for _, u := range nalus {
		if len(u) > 0 {
			total += 4 + len(u)
		}
	}
	out := make([]byte, 0, total)
	for _, u := range nalus {
		if len(u) == 0 {
			continue
		}
		out = append(out, 0x00, 0x00, 0x00, 0x01)
		out = append(out, u...)
	}
	return out
}

// BuildSTAPA aggregates 2+ small bare NALUs into an RFC 6184 §5.7.1 STAP-A (Type=24) payload.
func BuildSTAPA(nalus [][]byte) ([]byte, error) {
	if len(nalus) < 2 {
		return nil, errors.New(core.Tr("STAP-A 至少需要 2 个 NALU", "STAP-A requires at least 2 NALUs"))
	}
	var fOr, nriMax uint8
	total := 1
	for _, u := range nalus {
		if len(u) == 0 {
			return nil, errors.New(core.Tr("STAP-A 不允许空 NALU", "STAP-A cannot contain empty NALU"))
		}
		if len(u) > 0xFFFF {
			return nil, errors.New(core.Tr("STAP-A 单个 NALU 超过 65535 B", "STAP-A NALU exceeds 65535 bytes"))
		}
		nt := u[0] & 0x1F
		if nt >= 24 {
			return nil, fmt.Errorf(core.Tr("STAP-A 禁止嵌套聚合/分片单元 (Type=%d)", "STAP-A must not nest aggregation/fragmentation unit (Type=%d)"), nt)
		}
		if u[0]&0x80 != 0 {
			fOr = 0x80
		}
		if nri := u[0] & 0x60; nri > nriMax {
			nriMax = nri
		}
		total += 2 + len(u)
	}
	out := make([]byte, total)
	out[0] = fOr | nriMax | NALSTAPA
	off := 1
	for _, u := range nalus {
		binary.BigEndian.PutUint16(out[off:off+2], uint16(len(u)))
		off += 2
		copy(out[off:], u)
		off += len(u)
	}
	return out, nil
}

// ParseSTAPA unpacks an RFC 6184 §5.7.1 STAP-A payload into bare NALUs.
func ParseSTAPA(payload []byte) ([][]byte, error) {
	if len(payload) < 4 || (payload[0]&0x1F) != NALSTAPA {
		return nil, errors.New(core.Tr("非法 STAP-A 载荷", "Invalid STAP-A payload"))
	}
	var out [][]byte
	off := 1
	for off < len(payload) {
		if off+2 > len(payload) {
			return nil, errors.New(core.Tr("STAP-A 长度字段截断", "STAP-A NALU size truncated"))
		}
		sz := int(binary.BigEndian.Uint16(payload[off : off+2]))
		off += 2
		if sz == 0 || off+sz > len(payload) {
			return nil, fmt.Errorf(core.Tr("STAP-A 单元越界: size=%d", "STAP-A NALU size out of bounds: %d"), sz)
		}
		u := make([]byte, sz)
		copy(u, payload[off:off+sz])
		out = append(out, u)
		off += sz
	}
	return out, nil
}

// PacketizeH264 packs one access unit's NALUs according to RFC 6184.
// mode=0 uses Single NAL Unit mode only; mode=1 uses Non-Interleaved mode (Single NAL + STAP-A + FU-A).
// maxPayload defaults to 1200 bytes when <= 0.
func PacketizeH264(nalus [][]byte, maxPayload int, mode int, markerOnLast bool) ([]H264RTPPayload, error) {
	if maxPayload <= 0 {
		maxPayload = DefaultMTU
	}
	if maxPayload < 16 {
		return nil, fmt.Errorf(core.Tr("H.264 MTU 分片上限过小: %d", "H.264 maxPayload too small: %d"), maxPayload)
	}
	// Filter empty units.
	clean := make([][]byte, 0, len(nalus))
	for _, u := range nalus {
		if len(u) > 0 {
			clean = append(clean, u)
		}
	}
	if len(clean) == 0 {
		return nil, nil
	}

	if mode == 0 {
		out := make([]H264RTPPayload, 0, len(clean))
		for i, u := range clean {
			if len(u) > maxPayload {
				return nil, fmt.Errorf(core.Tr("packetization-mode=0 拒绝超过 MTU(%dB) 的 NALU(%dB)", "packetization-mode=0 rejects NALU (%dB) exceeding MTU (%dB)"), len(u), maxPayload)
			}
			cp := make([]byte, len(u))
			copy(cp, u)
			out = append(out, H264RTPPayload{
				Data:   cp,
				Marker: markerOnLast && i == len(clean)-1,
			})
		}
		return out, nil
	}

	// Non-Interleaved (mode=1): aggregate consecutive non-VCL parameter sets (e.g. SPS+PPS) into STAP-A
	// when they fit within maxPayload, send normal small NALUs as Single NAL, and fragment large NALUs via FU-A.
	var out []H264RTPPayload
	for i := 0; i < len(clean); {
		u := clean[i]
		nt := u[0] & 0x1F
		// Try STAP-A for consecutive small SPS/PPS/SEI/AUD units.
		if (nt == NALSPS || nt == NALPPS || nt == NALSEI || nt == NALAUD) && len(u)+3 < maxPayload {
			j := i + 1
			est := 1 + 2 + len(u)
			for j < len(clean) {
				next := clean[j]
				nnt := next[0] & 0x1F
				if nnt != NALSPS && nnt != NALPPS && nnt != NALSEI && nnt != NALAUD {
					break
				}
				if est+2+len(next) > maxPayload {
					break
				}
				est += 2 + len(next)
				j++
			}
			if j-i >= 2 {
				stap, err := BuildSTAPA(clean[i:j])
				if err != nil {
					return nil, err
				}
				out = append(out, H264RTPPayload{
					Data:   stap,
					Marker: markerOnLast && j == len(clean),
				})
				i = j
				continue
			}
		}

		isLastNALU := i == len(clean)-1
		if len(u) <= maxPayload {
			cp := make([]byte, len(u))
			copy(cp, u)
			out = append(out, H264RTPPayload{
				Data:   cp,
				Marker: markerOnLast && isLastNALU,
			})
		} else {
			// RFC 6184 §5.8 FU-A: strip original 1B NAL header; S=1 && E=1 is strictly forbidden.
			origHdr := u[0]
			fuInd := (origHdr & 0xE0) | NALFUA
			origType := origHdr & 0x1F
			data := u[1:]
			chunkSize := maxPayload - 2
			for off := 0; off < len(data); off += chunkSize {
				end := off + chunkSize
				if end > len(data) {
					end = len(data)
				}
				first := off == 0
				last := end == len(data)
				fuHdr := origType
				if first {
					fuHdr |= 0x80 // S=1
				}
				if last {
					fuHdr |= 0x40 // E=1
				}
				pkt := make([]byte, 2+end-off)
				pkt[0] = fuInd
				pkt[1] = fuHdr
				copy(pkt[2:], data[off:end])
				out = append(out, H264RTPPayload{
					Data:   pkt,
					Marker: markerOnLast && isLastNALU && last,
				})
			}
		}
		i++
	}
	return out, nil
}

// H264DepacketizerStats exposes reassembly diagnostics.
type H264DepacketizerStats struct {
	SingleNALs      uint64 `json:"singleNals"`
	STAPAs          uint64 `json:"stapas"`
	FUAsCompleted   uint64 `json:"fuasCompleted"`
	FUAsDropped     uint64 `json:"fuasDropped"`
	InvalidSE       uint64 `json:"invalidSE"`
	ForbiddenErrors uint64 `json:"forbiddenErrors"`
	NALUsOut        uint64 `json:"nalusOut"`
	SPSCount        uint64 `json:"spsCount"`
	PPSCount        uint64 `json:"ppsCount"`
	IDRFrames       uint64 `json:"idrFrames"`
	PFrames         uint64 `json:"pFrames"`
}

// H264Depacketizer reassembles RFC 6184 Single NAL, STAP-A, and FU-A payloads into bare NALUs.
type H264Depacketizer struct {
	inFU      bool
	fuCorrupt bool
	fuLastSeq uint16
	fuBuf     []byte
	stats     H264DepacketizerStats
}

// NewH264Depacketizer creates a clean depacketizer.
func NewH264Depacketizer() *H264Depacketizer { return &H264Depacketizer{} }

// Stats returns a copy of accumulated depacketization statistics.
func (d *H264Depacketizer) Stats() H264DepacketizerStats { return d.stats }

// Reset clears any in-progress FU-A buffer (e.g. after reconnect or seek).
func (d *H264Depacketizer) Reset() {
	d.inFU = false
	d.fuCorrupt = false
	d.fuBuf = nil
}

func (d *H264Depacketizer) recordNALU(u []byte) {
	if len(u) == 0 {
		return
	}
	d.stats.NALUsOut++
	switch u[0] & 0x1F {
	case NALSPS:
		d.stats.SPSCount++
	case NALPPS:
		d.stats.PPSCount++
	case NALIDR:
		d.stats.IDRFrames++
	case NALNonIDR:
		d.stats.PFrames++
	}
}

// Push feeds one RTP payload with its 16-bit sequence number and returns any completed bare NALUs.
// On packet loss inside an FU-A sequence, all subsequent fragments of that NAL are discarded
// until the next S=1 or non-FU packet (RFC 6184 §5.8 / §7.3).
func (d *H264Depacketizer) Push(seq uint16, payload []byte) (nalus [][]byte, dropped bool, err error) {
	if len(payload) == 0 {
		return nil, false, errors.New(core.Tr("H.264 RTP 载荷为空", "H.264 RTP payload is empty"))
	}
	nalHdr := payload[0]
	if nalHdr&0x80 != 0 {
		d.stats.ForbiddenErrors++
	}
	nt := nalHdr & 0x1F

	if nt >= 1 && nt <= 23 {
		if d.inFU {
			if !d.fuCorrupt {
				d.stats.FUAsDropped++
			}
			d.Reset()
			dropped = true
		}
		u := make([]byte, len(payload))
		copy(u, payload)
		d.stats.SingleNALs++
		d.recordNALU(u)
		return [][]byte{u}, dropped, nil
	}

	if nt == NALSTAPA {
		if d.inFU {
			if !d.fuCorrupt {
				d.stats.FUAsDropped++
			}
			d.Reset()
			dropped = true
		}
		units, perr := ParseSTAPA(payload)
		if perr != nil {
			return nil, dropped, perr
		}
		d.stats.STAPAs++
		for _, u := range units {
			d.recordNALU(u)
		}
		return units, dropped, nil
	}

	if nt == NALFUA {
		if len(payload) < 2 {
			d.Reset()
			d.stats.FUAsDropped++
			return nil, true, errors.New(core.Tr("FU-A 载荷长度不足 2 字节", "FU-A payload shorter than 2 bytes"))
		}
		fuHdr := payload[1]
		s := (fuHdr & 0x80) != 0
		e := (fuHdr & 0x40) != 0
		origType := fuHdr & 0x1F

		// RFC 6184 §5.8 strictly forbids S=1 && E=1 in the same FU-A packet.
		if s && e {
			d.stats.InvalidSE++
			d.Reset()
			return nil, true, errors.New(core.Tr("非法 FU-A 分片: 禁止同时置位 S=1 和 E=1", "Invalid FU-A fragment: S=1 and E=1 must not both be set"))
		}

		if s {
			if d.inFU && !d.fuCorrupt {
				d.stats.FUAsDropped++
				dropped = true
			}
			d.inFU = true
			d.fuCorrupt = false
			d.fuLastSeq = seq
			rebuiltHdr := (nalHdr & 0xE0) | origType
			d.fuBuf = make([]byte, 1, 1+len(payload)-2)
			d.fuBuf[0] = rebuiltHdr
			d.fuBuf = append(d.fuBuf, payload[2:]...)
			return nil, dropped, nil
		}

		if !d.inFU {
			// Orphan middle/end fragment without prior S=1.
			d.stats.FUAsDropped++
			return nil, true, nil
		}

		if d.fuCorrupt {
			if e {
				d.Reset()
			}
			return nil, true, nil
		}

		if seq != uint16(d.fuLastSeq+1) {
			d.fuCorrupt = true
			d.fuBuf = nil
			d.stats.FUAsDropped++
			if e {
				d.Reset()
			}
			return nil, true, nil
		}

		d.fuLastSeq = seq
		d.fuBuf = append(d.fuBuf, payload[2:]...)
		if e {
			out := d.fuBuf
			d.Reset()
			d.stats.FUAsCompleted++
			d.recordNALU(out)
			return [][]byte{out}, false, nil
		}
		return nil, false, nil
	}

	// Unsupported / reserved NAL unit types (0, 25..27, 29..31).
	if d.inFU {
		if !d.fuCorrupt {
			d.stats.FUAsDropped++
		}
		d.Reset()
		dropped = true
	}
	return nil, dropped, fmt.Errorf(core.Tr("未支持的 H.264 RTP 载荷类型: Type=%d", "Unsupported H.264 RTP payload type: Type=%d"), nt)
}
