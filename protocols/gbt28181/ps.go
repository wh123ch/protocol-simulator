package gbt28181

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"strings"

	"protosim/core"
	"protosim/core/rtp"
)

const (
	PTPS          uint8  = 96
	StreamTypeAVC uint8  = 0x1B // H.264 / ISO 14496-10
	StreamIDVideo uint8  = 0xE0
	MaxPESPayload int    = 65000 // safely under 65535 - PES header
	psStartCode   uint32 = 0x000001BA
	sysStartCode  uint32 = 0x000001BB
	psmStartCode  uint32 = 0x000001BC
)

// mpegCRC32 computes ITU-T H.222.0 / ISO 13818-1 CRC-32 (poly 0x04C11DB7, init 0xFFFFFFFF).
func mpegCRC32(data []byte) uint32 {
	var crc uint32 = 0xFFFFFFFF
	for _, b := range data {
		crc ^= uint32(b) << 24
		for i := 0; i < 8; i++ {
			if crc&0x80000000 != 0 {
				crc = (crc << 1) ^ 0x04C11DB7
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// WritePSPackHeader encodes a 14-byte MPEG-2 PS Pack Header (0x000001BA) matching ireader/media-server.
func WritePSPackHeader(scrBase uint64, scrExt uint16, muxRate uint32) []byte {
	var out [14]byte
	binary.BigEndian.PutUint32(out[0:4], psStartCode)
	scrBase &= (1 << 33) - 1
	scrExt &= 0x1FF
	if muxRate == 0 {
		muxRate = 6106
	}
	out[4] = 0x44 | byte(((scrBase>>30)&0x07)<<3) | byte((scrBase>>28)&0x03)
	out[5] = byte((scrBase >> 20) & 0xFF)
	out[6] = 0x04 | byte(((scrBase>>15)&0x1F)<<3) | byte((scrBase>>13)&0x03)
	out[7] = byte((scrBase >> 5) & 0xFF)
	out[8] = 0x04 | byte((scrBase&0x1F)<<3) | byte((scrExt>>7)&0x03)
	out[9] = 0x01 | byte((scrExt&0x7F)<<1)
	out[10] = byte(muxRate >> 14)
	out[11] = byte(muxRate >> 6)
	out[12] = 0x03 | byte((muxRate&0x3F)<<2)
	out[13] = 0xF8 // stuffing_length = 0
	return out[:]
}

// WritePSSystemHeader encodes an MPEG-2 PS System Header (0x000001BB) declaring one H.264 video stream (0xE0).
func WritePSSystemHeader(rateBound uint32) []byte {
	if rateBound == 0 {
		rateBound = 26234
	}
	var out [15]byte
	binary.BigEndian.PutUint32(out[0:4], sysStartCode)
	binary.BigEndian.PutUint16(out[4:6], 9) // 6 fixed bytes + 3 bytes for stream 0xE0
	out[6] = 0x80 | byte((rateBound>>15)&0x7F)
	out[7] = byte((rateBound >> 7) & 0xFF)
	out[8] = 0x01 | byte((rateBound&0x7F)<<1)
	out[9] = 0x00  // audio_bound=0, fixed=0, CSPS=0
	out[10] = 0x21 // marker=1, video_bound=1
	out[11] = 0x7F // packet_rate_restriction=0, reserved=0x7F
	out[12] = StreamIDVideo
	out[13] = 0xC0 | (1 << 5) | ((400 >> 8) & 0x1F)
	out[14] = byte(400 & 0xFF)
	return out[:]
}

// WritePSM encodes a Program Stream Map (0x000001BC) mapping stream_id 0xE0 -> H.264 (0x1B).
func WritePSM(version uint8, streamType, streamID byte) []byte {
	// Total: 4 (start) + 2 (len) + 2 (flags) + 2 (ps_info_len) + 2 (es_map_len) + 4 (entry) + 4 (crc) = 20 B
	var out [20]byte
	binary.BigEndian.PutUint32(out[0:4], psmStartCode)
	binary.BigEndian.PutUint16(out[4:6], 14) // bytes following length field including CRC32
	out[6] = 0xE0 | (version & 0x1F)         // current_next=1, single_ext=1
	out[7] = 0x01                            // reserved + marker_bit=1
	binary.BigEndian.PutUint16(out[8:10], 0) // program_stream_info_length = 0
	binary.BigEndian.PutUint16(out[10:12], 4)
	out[12] = streamType
	out[13] = streamID
	binary.BigEndian.PutUint16(out[14:16], 0) // es_info_length = 0
	crc := mpegCRC32(out[:16])
	// Little-endian CRC32 per ireader_mpeg_psm.c lines 267-270.
	out[16] = byte(crc)
	out[17] = byte(crc >> 8)
	out[18] = byte(crc >> 16)
	out[19] = byte(crc >> 24)
	return out[:]
}

func writePTSField(dst []byte, prefix byte, ts uint64) {
	ts &= (1 << 33) - 1
	dst[0] = prefix | byte(((ts>>30)&0x07)<<1) | 0x01
	dst[1] = byte((ts >> 22) & 0xFF)
	dst[2] = byte(((ts >> 14) & 0xFE) | 0x01)
	dst[3] = byte((ts >> 7) & 0xFF)
	dst[4] = byte(((ts << 1) & 0xFE) | 0x01)
}

func readPTSField(src []byte) uint64 {
	return (uint64((src[0]>>1)&0x07) << 30) |
		(uint64(src[1]) << 22) |
		(uint64((src[2]>>1)&0x7F) << 15) |
		(uint64(src[3]) << 7) |
		uint64((src[4]>>1)&0x7F)
}

// MuxPSFrame packs one H.264 Annex-B access unit into a complete MPEG-PS pack.
// Keyframes include Pack Header (0x1BA) + System Header (0x1BB) + PSM (0x1BC) + PES (0x1E0).
// Non-keyframes include Pack Header (0x1BA) + PES (0x1E0).
func MuxPSFrame(annexB []byte, pts uint64, isKey bool, psmVersion uint8) []byte {
	scrBase := uint64(0)
	if pts >= 3600 {
		scrBase = pts - 3600
	}
	var out bytes.Buffer
	out.Grow(len(annexB) + 128)
	out.Write(WritePSPackHeader(scrBase, 0, 6106))
	if isKey {
		out.Write(WritePSSystemHeader(26234))
		out.Write(WritePSM(psmVersion, StreamTypeAVC, StreamIDVideo))
	}
	data := annexB
	first := true
	for len(data) > 0 {
		hdrDataLen := 0
		flags := byte(0)
		if first {
			flags = 0x80 // PTS only (DTS == PTS)
			hdrDataLen = 5
		}
		maxChunk := MaxPESPayload - (3 + hdrDataLen)
		n := len(data)
		if n > maxChunk {
			n = maxChunk
		}
		pesLen := 3 + hdrDataLen + n
		var hdr [14]byte
		hdr[0] = 0x00
		hdr[1] = 0x00
		hdr[2] = 0x01
		hdr[3] = StreamIDVideo
		binary.BigEndian.PutUint16(hdr[4:6], uint16(pesLen))
		hdr[6] = 0x80
		if first && isKey {
			hdr[6] |= 0x04 // data_alignment_indicator
		}
		hdr[7] = flags
		hdr[8] = byte(hdrDataLen)
		if first {
			writePTSField(hdr[9:14], 0x20, pts)
			out.Write(hdr[:14])
		} else {
			out.Write(hdr[:9])
		}
		out.Write(data[:n])
		data = data[n:]
		first = false
	}
	return out.Bytes()
}

// PSDemuxResult summarizes decoded structures from one MPEG-PS pack or buffer.
type PSDemuxResult struct {
	PackHeaders   int
	SystemHeaders int
	PSMs          int
	PESPackets    int
	StreamTypes   []byte
	PTS           uint64
	HasPTS        bool
	H264Payload   []byte
	NALUs         [][]byte
	SPSCount      int
	PPSCount      int
	IDRCount      int
	PCount        int
}

// DemuxPS scans an MPEG-PS byte buffer for 0x1BA/0x1BB/0x1BC/0x1E0 headers and extracts H.264 Annex-B video.
func DemuxPS(data []byte) PSDemuxResult {
	var res PSDemuxResult
	var es bytes.Buffer
	pos := 0
	for pos+4 <= len(data) {
		if data[pos] != 0x00 || data[pos+1] != 0x00 || data[pos+2] != 0x01 {
			pos++
			continue
		}
		sid := data[pos+3]
		switch sid {
		case 0xBA: // Pack Header
			res.PackHeaders++
			if pos+14 > len(data) {
				pos = len(data)
				continue
			}
			stuffing := int(data[pos+13] & 0x07)
			next := pos + 14 + stuffing
			if next > len(data) {
				pos = len(data)
			} else {
				pos = next
			}
		case 0xBB: // System Header
			res.SystemHeaders++
			if pos+6 > len(data) {
				pos = len(data)
				continue
			}
			hl := int(binary.BigEndian.Uint16(data[pos+4 : pos+6]))
			next := pos + 6 + hl
			if next > len(data) {
				pos = len(data)
			} else {
				pos = next
			}
		case 0xBC: // Program Stream Map
			res.PSMs++
			if pos+6 > len(data) {
				pos = len(data)
				continue
			}
			ml := int(binary.BigEndian.Uint16(data[pos+4 : pos+6]))
			if pos+12 <= len(data) && pos+6+ml <= len(data) {
				psInfoLen := int(binary.BigEndian.Uint16(data[pos+8 : pos+10]))
				esOff := pos + 10 + psInfoLen
				if esOff+2 <= len(data) {
					esMapLen := int(binary.BigEndian.Uint16(data[esOff : esOff+2]))
					p := esOff + 2
					end := p + esMapLen
					if end > pos+6+ml-4 {
						end = pos + 6 + ml - 4
					}
					for p+4 <= end {
						res.StreamTypes = append(res.StreamTypes, data[p])
						el := int(binary.BigEndian.Uint16(data[p+2 : p+4]))
						p += 4 + el
					}
				}
			}
			next := pos + 6 + ml
			if next > len(data) {
				pos = len(data)
			} else {
				pos = next
			}
		default:
			if (sid >= 0xE0 && sid <= 0xEF) || (sid >= 0xC0 && sid <= 0xDF) {
				if pos+9 > len(data) {
					pos = len(data)
					continue
				}
				pesLen := int(binary.BigEndian.Uint16(data[pos+4 : pos+6]))
				flags := data[pos+7]
				hdrLen := int(data[pos+8])
				if pos+9+hdrLen > len(data) {
					pos = len(data)
					continue
				}
				if sid >= 0xE0 && sid <= 0xEF {
					res.PESPackets++
					if flags&0x80 != 0 && hdrLen >= 5 && !res.HasPTS {
						res.PTS = readPTSField(data[pos+9 : pos+14])
						res.HasPTS = true
					}
				}
				payloadStart := pos + 9 + hdrLen
				payloadEnd := len(data)
				if pesLen > 0 {
					cand := pos + 6 + pesLen
					if cand <= len(data) {
						payloadEnd = cand
					}
				}
				if sid >= 0xE0 && sid <= 0xEF && payloadStart < payloadEnd {
					es.Write(data[payloadStart:payloadEnd])
				}
				pos = payloadEnd
			} else {
				pos += 4
			}
		}
	}
	if es.Len() > 0 {
		res.H264Payload = es.Bytes()
		res.NALUs = rtp.SplitAnnexB(res.H264Payload)
		for _, u := range res.NALUs {
			if len(u) == 0 {
				continue
			}
			switch u[0] & 0x1F {
			case rtp.NALSPS:
				res.SPSCount++
			case rtp.NALPPS:
				res.PPSCount++
			case rtp.NALIDR:
				res.IDRCount++
			case rtp.NALNonIDR:
				res.PCount++
			}
		}
	}
	return res
}

// WriteRFC4571 writes one RTP/RTCP packet prefixed with a 2-byte big-endian length (RFC 4571 §2).
func WriteRFC4571(w io.Writer, pkt []byte) error {
	if len(pkt) > 0xFFFF {
		return fmt.Errorf(core.Tr("RFC 4571 包长度超限: %d B", "RFC 4571 packet length exceeds 65535 B: %d"), len(pkt))
	}
	frame := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(pkt)))
	copy(frame[2:], pkt)
	_, err := w.Write(frame)
	return err
}

// ReadRFC4571 reads one RFC 4571 framed packet, skipping zero-length null packets per RFC 4571 §2.
func ReadRFC4571(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 {
			continue
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
}

// --- H.264 Source (file with pure-Go I_PCM/P_Skip synthetic fallback) ---

type h264Source interface {
	Kind() string // "file" | "synth"
	NextFrame() (annexB []byte, isKey bool)
}

type fileH264Source struct {
	units [][]byte // each element is an Annex-B access unit
	keys  []bool
	idx   int
}

func (s *fileH264Source) Kind() string { return "file" }

func (s *fileH264Source) NextFrame() ([]byte, bool) {
	if len(s.units) == 0 {
		return nil, false
	}
	u := s.units[s.idx]
	k := s.keys[s.idx]
	s.idx = (s.idx + 1) % len(s.units)
	return u, k
}

func loadH264FileSource(path string) (h264Source, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("empty path")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	nalus := rtp.SplitAnnexB(raw)
	if len(nalus) == 0 {
		return nil, errors.New(core.Tr("H.264 文件中未找到 Annex-B NALU", "No Annex-B NALUs found in H.264 file"))
	}
	var units [][]byte
	var keys []bool
	var pending [][]byte
	var sps, pps []byte
	flush := func(isKey bool) {
		if len(pending) == 0 {
			return
		}
		if isKey && len(sps) > 0 && len(pps) > 0 {
			hasSPS := false
			for _, u := range pending {
				if u[0]&0x1F == rtp.NALSPS {
					hasSPS = true
					break
				}
			}
			if !hasSPS {
				withPS := make([][]byte, 0, 2+len(pending))
				withPS = append(withPS, sps, pps)
				withPS = append(withPS, pending...)
				pending = withPS
			}
		}
		units = append(units, rtp.JoinAnnexB(pending...))
		keys = append(keys, isKey)
		pending = nil
	}
	for _, u := range nalus {
		if len(u) == 0 {
			continue
		}
		nt := u[0] & 0x1F
		switch nt {
		case rtp.NALSPS:
			sps = u
			pending = append(pending, u)
		case rtp.NALPPS:
			pps = u
			pending = append(pending, u)
		case rtp.NALAUD, rtp.NALSEI:
			pending = append(pending, u)
		case rtp.NALIDR:
			pending = append(pending, u)
			flush(true)
		case rtp.NALNonIDR:
			pending = append(pending, u)
			flush(false)
		default:
			pending = append(pending, u)
		}
	}
	if len(pending) > 0 {
		flush(false)
	}
	if len(units) == 0 {
		return nil, errors.New(core.Tr("H.264 文件未解析出有效视频帧", "No valid video frames parsed from H.264 file"))
	}
	return &fileH264Source{units: units, keys: keys}, nil
}

// Synthetic Constrained Baseline H.264 generator (I_PCM IDR + P_Skip P-frame).
type bitWriter struct {
	buf   []byte
	cur   byte
	nbits int
}

func (bw *bitWriter) writeBit(b uint32) {
	bw.cur = (bw.cur << 1) | byte(b&1)
	bw.nbits++
	if bw.nbits == 8 {
		bw.buf = append(bw.buf, bw.cur)
		bw.cur = 0
		bw.nbits = 0
	}
}

func (bw *bitWriter) writeBits(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		bw.writeBit((v >> uint(i)) & 1)
	}
}

func (bw *bitWriter) writeUE(v uint32) {
	codeNum := v + 1
	zeros := bits.Len32(codeNum) - 1
	for i := 0; i < zeros; i++ {
		bw.writeBit(0)
	}
	bw.writeBits(codeNum, zeros+1)
}

func (bw *bitWriter) writeSE(v int32) {
	if v <= 0 {
		bw.writeUE(uint32(-2 * v))
	} else {
		bw.writeUE(uint32(2*v - 1))
	}
}

func (bw *bitWriter) byteAlignZero() {
	for bw.nbits != 0 {
		bw.writeBit(0)
	}
}

func (bw *bitWriter) writeRBSPTrailingBits() {
	bw.writeBit(1)
	bw.byteAlignZero()
}

func (bw *bitWriter) writeBytes(p []byte) {
	bw.byteAlignZero()
	bw.buf = append(bw.buf, p...)
}

func buildNALU(hdr byte, rbsp []byte) []byte {
	ebsp := rtp.RBSPToEBSP(rbsp)
	out := make([]byte, 1+len(ebsp))
	out[0] = hdr
	copy(out[1:], ebsp)
	return out
}

var gbColorBars = [8][3]byte{
	{235, 128, 128}, {210, 16, 146}, {170, 166, 16}, {145, 54, 34},
	{106, 202, 222}, {81, 90, 240}, {41, 240, 110}, {16, 128, 128},
}

type synthH264Source struct {
	width, height, fps, gop int
	mbW, mbH                int
	sps, pps                []byte
	frameIdx                uint64
	idrID                   uint32
	frameNum                uint32
}

func newSynthH264Source(width, height, fps, gop int) *synthH264Source {
	if width < 64 {
		width = 128
	} else if width > 320 {
		width = 320
	}
	width = (width / 16) * 16
	if height < 64 {
		height = 96
	} else if height > 240 {
		height = 240
	}
	height = (height / 16) * 16
	if fps < 1 {
		fps = 10
	}
	if gop < 1 {
		gop = 10
	}
	g := &synthH264Source{
		width: width, height: height, fps: fps, gop: gop,
		mbW: width / 16, mbH: height / 16,
	}
	g.sps = g.encodeSPS()
	g.pps = g.encodePPS()
	return g
}

func (g *synthH264Source) Kind() string { return "synth" }

func (g *synthH264Source) encodeSPS() []byte {
	mbCount := g.mbW * g.mbH
	levelIDC := uint32(11)
	if mbCount > 396 {
		levelIDC = 30
	} else if mbCount > 99 {
		levelIDC = 13
	}
	var bw bitWriter
	bw.writeBits(66, 8)
	bw.writeBits(0xC0, 8)
	bw.writeBits(levelIDC, 8)
	bw.writeUE(0)
	bw.writeUE(0)
	bw.writeUE(2)
	bw.writeUE(1)
	bw.writeBit(0)
	bw.writeUE(uint32(g.mbW - 1))
	bw.writeUE(uint32(g.mbH - 1))
	bw.writeBit(1)
	bw.writeBit(1)
	bw.writeBit(0)
	bw.writeBit(0)
	bw.writeRBSPTrailingBits()
	return buildNALU(0x67, bw.buf)
}

func (g *synthH264Source) encodePPS() []byte {
	var bw bitWriter
	bw.writeUE(0)
	bw.writeUE(0)
	bw.writeBit(0)
	bw.writeBit(0)
	bw.writeUE(0)
	bw.writeUE(0)
	bw.writeUE(0)
	bw.writeBit(0)
	bw.writeBits(0, 2)
	bw.writeSE(0)
	bw.writeSE(0)
	bw.writeSE(0)
	bw.writeBit(1)
	bw.writeBit(0)
	bw.writeBit(0)
	bw.writeRBSPTrailingBits()
	return buildNALU(0x68, bw.buf)
}

func (g *synthH264Source) encodeIDR(frame uint64) []byte {
	var bw bitWriter
	bw.writeUE(0)
	bw.writeUE(7)
	bw.writeUE(0)
	bw.writeBits(0, 4)
	bw.writeUE(g.idrID)
	bw.writeBit(0)
	bw.writeBit(0)
	bw.writeSE(0)
	bw.writeUE(1)
	g.idrID = (g.idrID + 1) & 1
	var yBlk [256]byte
	var uBlk [64]byte
	var vBlk [64]byte
	for mby := 0; mby < g.mbH; mby++ {
		for mbx := 0; mbx < g.mbW; mbx++ {
			idx := (mbx + int(frame)) % len(gbColorBars)
			c := gbColorBars[idx]
			for i := range yBlk {
				yBlk[i] = c[0]
			}
			for i := range uBlk {
				uBlk[i] = c[1]
				vBlk[i] = c[2]
			}
			bw.writeUE(25) // I_PCM
			bw.byteAlignZero()
			bw.writeBytes(yBlk[:])
			bw.writeBytes(uBlk[:])
			bw.writeBytes(vBlk[:])
		}
	}
	bw.writeRBSPTrailingBits()
	return buildNALU(0x65, bw.buf)
}

func (g *synthH264Source) encodePSkip(frameNum uint32) []byte {
	var bw bitWriter
	bw.writeUE(0)
	bw.writeUE(5)
	bw.writeUE(0)
	bw.writeBits(frameNum&0x0F, 4)
	bw.writeBit(0)
	bw.writeBit(0)
	bw.writeBit(0)
	bw.writeSE(0)
	bw.writeUE(1)
	bw.writeUE(uint32(g.mbW * g.mbH))
	bw.writeRBSPTrailingBits()
	return buildNALU(0x41, bw.buf)
}

func (g *synthH264Source) NextFrame() ([]byte, bool) {
	isKey := (g.frameIdx % uint64(g.gop)) == 0
	if isKey {
		idr := g.encodeIDR(g.frameIdx)
		g.frameNum = 1
		g.frameIdx++
		aud := []byte{0x09, 0xE0}
		return rtp.JoinAnnexB(aud, g.sps, g.pps, idr), true
	}
	p := g.encodePSkip(g.frameNum)
	g.frameNum = (g.frameNum + 1) & 0x0F
	g.frameIdx++
	return rtp.JoinAnnexB(p), false
}
