package jtt1078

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
	ProtocolID           = "jtt1078"
	DefaultPort          = 10780
	ServerConfigFileName = "jtt1078-server.json"

	// Table 19 magic frame header identifier: "01cd".
	Magic0 byte = 0x30
	Magic1 byte = 0x31
	Magic2 byte = 0x63
	Magic3 byte = 0x64

	// Default byte 4: V=2 (10), P=0, X=0, CC=1 (0001) => 0x81.
	DefaultVpxcc byte = 0x81

	// Table 19 exact header lengths (including 4B magic and 2B BodyLength).
	HeaderLenVideo       = 30
	HeaderLenAudio       = 26
	HeaderLenTransparent = 18

	// Table 19 maximum RTP payload body length.
	MaxBodyLen = 950

	// Maximum pending bytes per (SIM, Channel, DataType) reassembly buffer.
	maxReassemblyBytes = 4 << 20
)

var MagicBytes = [4]byte{Magic0, Magic1, Magic2, Magic3}

// Payload Type constants per JT/T 1078-2016 Table 12 (referenced from Table 19).
const (
	PTG711A  uint8 = 6  // PCMA
	PTG711U  uint8 = 7  // PCMU
	PTAAC    uint8 = 19 // AAC
	PTMP3    uint8 = 25 // MP3
	PTADPCMA uint8 = 26 // ADPCM-A
	PTH264   uint8 = 98 // H.264
	PTH265   uint8 = 99 // H.265
)

// DataType constants (high 4 bits of byte 15).
const (
	DataTypeVideoI      uint8 = 0x00 // 0000: Video I-frame
	DataTypeVideoP      uint8 = 0x01 // 0001: Video P-frame
	DataTypeVideoB      uint8 = 0x02 // 0010: Video B-frame
	DataTypeAudio       uint8 = 0x03 // 0011: Audio frame
	DataTypeTransparent uint8 = 0x04 // 0100: Transparent data
)

// SubpackageFlag constants (low 4 bits of byte 15).
const (
	SubpkgAtomic uint8 = 0x00 // 0000: Atomic (complete frame in single packet)
	SubpkgFirst  uint8 = 0x01 // 0001: First fragment
	SubpkgLast   uint8 = 0x02 // 0010: Last fragment
	SubpkgMiddle uint8 = 0x03 // 0011: Middle fragment
)

var (
	ErrBadMagic       = errors.New("jtt1078: bad frame header magic")
	ErrHeaderTooShort = errors.New("jtt1078: header too short")
	ErrBodyTooShort   = errors.New("jtt1078: body shorter than declared length")
	ErrBodyTooLarge   = errors.New("jtt1078: body length exceeds limit")
	ErrBadDataType    = errors.New("jtt1078: unsupported data type")
)

// IsVideoDataType reports whether dt is I/P/B video (0x00..0x02).
func IsVideoDataType(dt uint8) bool {
	return dt == DataTypeVideoI || dt == DataTypeVideoP || dt == DataTypeVideoB
}

// HeaderLen returns the exact Table 19 header length for dt (including magic & BodyLength).
func HeaderLen(dt uint8) int {
	switch dt {
	case DataTypeVideoI, DataTypeVideoP, DataTypeVideoB:
		return HeaderLenVideo
	case DataTypeAudio:
		return HeaderLenAudio
	case DataTypeTransparent:
		return HeaderLenTransparent
	default:
		return 0
	}
}

// PTName returns a readable name for a JT/T 1078 Table 12 payload type.
func PTName(pt uint8) string {
	switch pt {
	case PTG711A:
		return "G.711A(PCMA)"
	case PTG711U:
		return "G.711U(PCMU)"
	case PTAAC:
		return "AAC"
	case PTMP3:
		return "MP3"
	case PTADPCMA:
		return "ADPCMA"
	case PTH264:
		return "H.264"
	case PTH265:
		return "H.265"
	default:
		return fmt.Sprintf("PT(%d)", pt)
	}
}

// DataTypeName returns a localized label for dt.
func DataTypeName(dt uint8) string {
	switch dt {
	case DataTypeVideoI:
		return core.Tr("视频I帧", "Video I-Frame")
	case DataTypeVideoP:
		return core.Tr("视频P帧", "Video P-Frame")
	case DataTypeVideoB:
		return core.Tr("视频B帧", "Video B-Frame")
	case DataTypeAudio:
		return core.Tr("音频帧", "Audio Frame")
	case DataTypeTransparent:
		return core.Tr("透传数据", "Transparent")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%X)", "Unknown(0x%X)"), dt)
	}
}

// DataTypeOp returns the stable canonical operation key used by ServerGov fault rules.
func DataTypeOp(dt uint8) string {
	switch dt {
	case DataTypeVideoI:
		return "VIDEO_I"
	case DataTypeVideoP:
		return "VIDEO_P"
	case DataTypeVideoB:
		return "VIDEO_B"
	case DataTypeAudio:
		return "AUDIO"
	case DataTypeTransparent:
		return "TRANSPARENT"
	default:
		return fmt.Sprintf("DT_%X", dt)
	}
}

// SubpkgName returns a localized label for subpackage flag sp.
func SubpkgName(sp uint8) string {
	switch sp {
	case SubpkgAtomic:
		return core.Tr("原子包", "Atomic")
	case SubpkgFirst:
		return core.Tr("首包", "First")
	case SubpkgLast:
		return core.Tr("尾包", "Last")
	case SubpkgMiddle:
		return core.Tr("中间包", "Middle")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%X)", "Unknown(0x%X)"), sp)
	}
}

// NormalizeSIM normalizes a SIM string to 12 decimal digits (left zero-padded).
func NormalizeSIM(sim string) string {
	var b strings.Builder
	for _, r := range sim {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if s == "" {
		return "013900123456"
	}
	if len(s) > 12 {
		return s[len(s)-12:]
	}
	if len(s) < 12 {
		return strings.Repeat("0", 12-len(s)) + s
	}
	return s
}

// StreamKey returns the canonical "(SIM, Channel)" key string.
func StreamKey(sim string, ch uint8) string {
	return fmt.Sprintf("%s_%d", NormalizeSIM(sim), ch)
}

// Packet represents a JT/T 1078-2016 Table 19 RTP-like media packet.
type Packet struct {
	V                  uint8  // 2 bits, fixed 2
	P                  uint8  // 1 bit, fixed 0
	X                  uint8  // 1 bit, fixed 0
	CC                 uint8  // 4 bits, fixed 1
	M                  uint8  // 1 bit, frame boundary marker
	PT                 uint8  // 7 bits, Table 12 payload type
	Seq                uint16 // sequence number
	SIM                string // 12-digit BCD[6] SIM number
	Channel            uint8  // logical channel number (1..37 typical)
	DataType           uint8  // 4 bits (0..4)
	SubpkgFlag         uint8  // 4 bits (0..3)
	Timestamp          uint64 // ms, omitted when DataType == Transparent
	LastIFrameInterval uint16 // ms, present only for Video I/P/B
	LastFrameInterval  uint16 // ms, present only for Video I/P/B
	BodyLen            uint16 // declared body length
	Body               []byte
	Raw                []byte // raw wire bytes if decoded/encoded
}

// Encode serializes p into wire bytes strictly matching Table 19.
func (p Packet) Encode() ([]byte, error) {
	hdrLen := HeaderLen(p.DataType)
	if hdrLen == 0 {
		return nil, fmt.Errorf("%w: 0x%X", ErrBadDataType, p.DataType)
	}
	if len(p.Body) > MaxBodyLen {
		return nil, fmt.Errorf("%w: %d > %d", ErrBodyTooLarge, len(p.Body), MaxBodyLen)
	}
	v := p.V
	if v == 0 {
		v = 2
	}
	cc := p.CC
	if cc == 0 && p.V == 0 {
		cc = 1
	}
	out := make([]byte, hdrLen+len(p.Body))
	out[0], out[1], out[2], out[3] = Magic0, Magic1, Magic2, Magic3
	out[4] = ((v & 0x03) << 6) | ((p.P & 0x01) << 5) | ((p.X & 0x01) << 4) | (cc & 0x0F)
	out[5] = ((p.M & 0x01) << 7) | (p.PT & 0x7F)
	binary.BigEndian.PutUint16(out[6:8], p.Seq)
	copy(out[8:14], core.EncodeBCDDigits(NormalizeSIM(p.SIM), 6, false))
	out[14] = p.Channel
	out[15] = ((p.DataType & 0x0F) << 4) | (p.SubpkgFlag & 0x0F)

	off := 16
	if p.DataType != DataTypeTransparent {
		binary.BigEndian.PutUint64(out[off:off+8], p.Timestamp)
		off += 8
	}
	if IsVideoDataType(p.DataType) {
		binary.BigEndian.PutUint16(out[off:off+2], p.LastIFrameInterval)
		binary.BigEndian.PutUint16(out[off+2:off+4], p.LastFrameInterval)
		off += 4
	}
	binary.BigEndian.PutUint16(out[off:off+2], uint16(len(p.Body)))
	off += 2
	copy(out[off:], p.Body)
	return out, nil
}

// Decode parses a single JT/T 1078 packet from the start of data.
// Returns the decoded Packet, bytes remaining after the packet, and any error.
func Decode(data []byte, maxBody int) (Packet, []byte, error) {
	if maxBody <= 0 {
		maxBody = MaxBodyLen
	}
	var p Packet
	if len(data) < 16 {
		return p, data, fmt.Errorf("%w: %d < 16", ErrHeaderTooShort, len(data))
	}
	if data[0] != Magic0 || data[1] != Magic1 || data[2] != Magic2 || data[3] != Magic3 {
		return p, data, fmt.Errorf("%w: %02X %02X %02X %02X", ErrBadMagic, data[0], data[1], data[2], data[3])
	}
	parseFixedPrefix(&p, data[4:16])
	hdrLen := HeaderLen(p.DataType)
	if hdrLen == 0 {
		return p, data, fmt.Errorf("%w: 0x%X", ErrBadDataType, p.DataType)
	}
	if len(data) < hdrLen {
		return p, data, fmt.Errorf("%w: %d < %d", ErrHeaderTooShort, len(data), hdrLen)
	}
	parseConditionalHeader(&p, data[16:hdrLen])
	if int(p.BodyLen) > maxBody {
		return p, data, fmt.Errorf("%w: %d > %d", ErrBodyTooLarge, p.BodyLen, maxBody)
	}
	total := hdrLen + int(p.BodyLen)
	if len(data) < total {
		return p, data, fmt.Errorf("%w: %d < %d", ErrBodyTooShort, len(data)-hdrLen, p.BodyLen)
	}
	body := make([]byte, p.BodyLen)
	copy(body, data[hdrLen:total])
	raw := make([]byte, total)
	copy(raw, data[:total])
	p.Body = body
	p.Raw = raw
	return p, data[total:], nil
}

func parseFixedPrefix(p *Packet, b []byte) {
	p.V = (b[0] >> 6) & 0x03
	p.P = (b[0] >> 5) & 0x01
	p.X = (b[0] >> 4) & 0x01
	p.CC = b[0] & 0x0F
	p.M = (b[1] >> 7) & 0x01
	p.PT = b[1] & 0x7F
	p.Seq = binary.BigEndian.Uint16(b[2:4])
	p.SIM = core.DecodeBCDDigits(b[4:10], false)
	p.Channel = b[10]
	p.DataType = (b[11] >> 4) & 0x0F
	p.SubpkgFlag = b[11] & 0x0F
}

func parseConditionalHeader(p *Packet, b []byte) {
	off := 0
	if p.DataType != DataTypeTransparent {
		p.Timestamp = binary.BigEndian.Uint64(b[off : off+8])
		off += 8
	} else {
		p.Timestamp = 0
	}
	if IsVideoDataType(p.DataType) {
		p.LastIFrameInterval = binary.BigEndian.Uint16(b[off : off+2])
		p.LastFrameInterval = binary.BigEndian.Uint16(b[off+2 : off+4])
		off += 4
	} else {
		p.LastIFrameInterval = 0
		p.LastFrameInterval = 0
	}
	p.BodyLen = binary.BigEndian.Uint16(b[off : off+2])
}

// ReadPacket reads a single JT/T 1078 packet from a TCP stream using io.ReadFull,
// resynchronizing on the 0x30 0x31 0x63 0x64 magic header.
// Any skipped leading noise bytes are returned in noise so callers can log/count them.
func ReadPacket(r io.Reader, maxBody int) (pkt Packet, noise []byte, err error) {
	if maxBody <= 0 {
		maxBody = MaxBodyLen
	}
	const maxNoiseCap = 4096
	var win [4]byte
	if _, err = io.ReadFull(r, win[:]); err != nil {
		return pkt, nil, err
	}
	for win != MagicBytes {
		if len(noise) < maxNoiseCap {
			noise = append(noise, win[0])
		}
		var one [1]byte
		if _, err = io.ReadFull(r, one[:]); err != nil {
			return pkt, noise, err
		}
		win[0], win[1], win[2], win[3] = win[1], win[2], win[3], one[0]
	}

	var fixed [12]byte // bytes 4..15
	if _, err = io.ReadFull(r, fixed[:]); err != nil {
		raw := append(MagicBytes[:], fixed[:0]...)
		pkt.Raw = raw
		return pkt, noise, err
	}
	parseFixedPrefix(&pkt, fixed[:])
	hdrLen := HeaderLen(pkt.DataType)
	if hdrLen == 0 {
		raw := make([]byte, 16)
		copy(raw[0:4], MagicBytes[:])
		copy(raw[4:16], fixed[:])
		pkt.Raw = raw
		return pkt, noise, fmt.Errorf("%w: 0x%X", ErrBadDataType, pkt.DataType)
	}

	condLen := hdrLen - 16
	cond := make([]byte, condLen)
	if _, err = io.ReadFull(r, cond); err != nil {
		raw := make([]byte, 16)
		copy(raw[0:4], MagicBytes[:])
		copy(raw[4:16], fixed[:])
		pkt.Raw = raw
		return pkt, noise, err
	}
	parseConditionalHeader(&pkt, cond)

	hdrRaw := make([]byte, hdrLen)
	copy(hdrRaw[0:4], MagicBytes[:])
	copy(hdrRaw[4:16], fixed[:])
	copy(hdrRaw[16:hdrLen], cond)
	if int(pkt.BodyLen) > maxBody {
		pkt.Raw = hdrRaw
		return pkt, noise, fmt.Errorf("%w: %d > %d", ErrBodyTooLarge, pkt.BodyLen, maxBody)
	}

	body := make([]byte, pkt.BodyLen)
	if pkt.BodyLen > 0 {
		if _, err = io.ReadFull(r, body); err != nil {
			pkt.Raw = hdrRaw
			return pkt, noise, err
		}
	}
	raw := make([]byte, hdrLen+len(body))
	copy(raw[:hdrLen], hdrRaw)
	copy(raw[hdrLen:], body)
	pkt.Body = body
	pkt.Raw = raw
	return pkt, noise, nil
}

// SplitSubpackages splits body into JT/T 1078 packets of at most maxBody bytes (capped at 950B).
// Returns the generated packets and the next sequence number.
func SplitSubpackages(
	sim string,
	channel uint8,
	pt uint8,
	dataType uint8,
	timestamp uint64,
	lastIFrameInterval uint16,
	lastFrameInterval uint16,
	body []byte,
	startSeq uint16,
	maxBody int,
) ([]Packet, uint16, error) {
	if HeaderLen(dataType) == 0 {
		return nil, startSeq, fmt.Errorf("%w: 0x%X", ErrBadDataType, dataType)
	}
	if maxBody <= 0 || maxBody > MaxBodyLen {
		maxBody = MaxBodyLen
	}
	normSIM := NormalizeSIM(sim)
	if len(body) <= maxBody {
		cp := make([]byte, len(body))
		copy(cp, body)
		p := Packet{
			V: 2, P: 0, X: 0, CC: 1,
			M:                  1,
			PT:                 pt & 0x7F,
			Seq:                startSeq,
			SIM:                normSIM,
			Channel:            channel,
			DataType:           dataType,
			SubpkgFlag:         SubpkgAtomic,
			Timestamp:          timestamp,
			LastIFrameInterval: lastIFrameInterval,
			LastFrameInterval:  lastFrameInterval,
			BodyLen:            uint16(len(cp)),
			Body:               cp,
		}
		raw, err := p.Encode()
		if err != nil {
			return nil, startSeq, err
		}
		p.Raw = raw
		return []Packet{p}, startSeq + 1, nil
	}

	var out []Packet
	seq := startSeq
	for off := 0; off < len(body); off += maxBody {
		end := off + maxBody
		if end > len(body) {
			end = len(body)
		}
		var flag uint8
		var marker uint8
		switch {
		case off == 0:
			flag = SubpkgFirst
			marker = 0
		case end == len(body):
			flag = SubpkgLast
			marker = 1
		default:
			flag = SubpkgMiddle
			marker = 0
		}
		chunk := make([]byte, end-off)
		copy(chunk, body[off:end])
		p := Packet{
			V: 2, P: 0, X: 0, CC: 1,
			M:                  marker,
			PT:                 pt & 0x7F,
			Seq:                seq,
			SIM:                normSIM,
			Channel:            channel,
			DataType:           dataType,
			SubpkgFlag:         flag,
			Timestamp:          timestamp,
			LastIFrameInterval: lastIFrameInterval,
			LastFrameInterval:  lastFrameInterval,
			BodyLen:            uint16(len(chunk)),
			Body:               chunk,
		}
		raw, err := p.Encode()
		if err != nil {
			return nil, startSeq, err
		}
		p.Raw = raw
		out = append(out, p)
		seq++
	}
	return out, seq, nil
}

type reassemblyKey struct {
	sim      string
	channel  uint8
	dataType uint8
}

type reassemblyBuf struct {
	buf       []byte
	lastSeq   uint16
	fragments int
	pt        uint8
	ts        uint64
}

// ReassembleResult summarizes the outcome of feeding one packet to Reassembler.
type ReassembleResult struct {
	Complete          bool
	Frame             []byte
	FragmentCount     int
	DroppedIncomplete bool
	OrphanFragment    bool
	SeqGap            bool
}

// Reassembler merges Atomic / First / Middle / Last JT/T 1078 subpackages per (SIM, Channel, DataType).
type Reassembler struct {
	pending map[reassemblyKey]*reassemblyBuf
}

// NewReassembler constructs an empty Reassembler.
func NewReassembler() *Reassembler {
	return &Reassembler{pending: make(map[reassemblyKey]*reassemblyBuf)}
}

// Reset clears all buffered partial frames.
func (r *Reassembler) Reset() {
	clear(r.pending)
}

// Push feeds one decoded packet into the reassembler.
func (r *Reassembler) Push(p Packet) ReassembleResult {
	key := reassemblyKey{
		sim:      NormalizeSIM(p.SIM),
		channel:  p.Channel,
		dataType: p.DataType,
	}
	var res ReassembleResult
	switch p.SubpkgFlag {
	case SubpkgAtomic:
		if _, stale := r.pending[key]; stale {
			delete(r.pending, key)
			res.DroppedIncomplete = true
		}
		cp := make([]byte, len(p.Body))
		copy(cp, p.Body)
		res.Complete = true
		res.Frame = cp
		res.FragmentCount = 1
		return res

	case SubpkgFirst:
		if _, stale := r.pending[key]; stale {
			res.DroppedIncomplete = true
		}
		buf := make([]byte, len(p.Body))
		copy(buf, p.Body)
		r.pending[key] = &reassemblyBuf{
			buf:       buf,
			lastSeq:   p.Seq,
			fragments: 1,
			pt:        p.PT,
			ts:        p.Timestamp,
		}
		return res

	case SubpkgMiddle:
		st, ok := r.pending[key]
		if !ok {
			res.OrphanFragment = true
			return res
		}
		if p.Seq != uint16(st.lastSeq+1) {
			delete(r.pending, key)
			res.SeqGap = true
			res.DroppedIncomplete = true
			return res
		}
		if len(st.buf)+len(p.Body) > maxReassemblyBytes {
			delete(r.pending, key)
			res.DroppedIncomplete = true
			return res
		}
		st.buf = append(st.buf, p.Body...)
		st.lastSeq = p.Seq
		st.fragments++
		return res

	case SubpkgLast:
		st, ok := r.pending[key]
		if !ok {
			res.OrphanFragment = true
			return res
		}
		delete(r.pending, key)
		if p.Seq != uint16(st.lastSeq+1) {
			res.SeqGap = true
			res.DroppedIncomplete = true
			return res
		}
		if len(st.buf)+len(p.Body) > maxReassemblyBytes {
			res.DroppedIncomplete = true
			return res
		}
		st.buf = append(st.buf, p.Body...)
		st.fragments++
		res.Complete = true
		res.Frame = st.buf
		res.FragmentCount = st.fragments
		return res

	default:
		res.OrphanFragment = true
		return res
	}
}

// --- Pure Go synthetic H.264 Annex-B generator + optional .h264 loader ---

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
	var codeNum uint32
	if v <= 0 {
		codeNum = uint32(-2 * v)
	} else {
		codeNum = uint32(2*v - 1)
	}
	bw.writeUE(codeNum)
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

func buildNALU(nalHeader byte, rbsp []byte) []byte {
	ebsp := rtp.RBSPToEBSP(rbsp)
	out := make([]byte, 1+len(ebsp))
	out[0] = nalHeader
	copy(out[1:], ebsp)
	return out
}

var colorBarsYUV = [8][3]byte{
	{235, 128, 128}, // White
	{210, 16, 146},  // Yellow
	{170, 166, 16},  // Cyan
	{145, 54, 34},   // Green
	{106, 202, 222}, // Magenta
	{81, 90, 240},   // Red
	{41, 240, 110},  // Blue
	{16, 128, 128},  // Black
}

// SynthVideoGenerator emits Constrained Baseline H.264 Annex-B frames
// (I_PCM IDR keyframes > 950B to exercise subpackaging, and compact P_Skip P-frames).
type SynthVideoGenerator struct {
	Width    int
	Height   int
	FPS      int
	GOP      int
	mbW      int
	mbH      int
	sps      []byte
	pps      []byte
	frameIdx uint64
	idrID    uint32
	frameNum uint32
	yPlane   []byte
	uPlane   []byte
	vPlane   []byte
}

// NewSynthVideoGenerator constructs a validated H.264 synthesizer.
func NewSynthVideoGenerator(width, height, fps, gop int) *SynthVideoGenerator {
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
	} else if fps > 30 {
		fps = 30
	}
	if gop < 1 {
		gop = 10
	} else if gop > 60 {
		gop = 60
	}
	g := &SynthVideoGenerator{
		Width:  width,
		Height: height,
		FPS:    fps,
		GOP:    gop,
		mbW:    width / 16,
		mbH:    height / 16,
		yPlane: make([]byte, width*height),
		uPlane: make([]byte, (width/2)*(height/2)),
		vPlane: make([]byte, (width/2)*(height/2)),
	}
	g.sps = g.encodeSPS()
	g.pps = g.encodePPS()
	return g
}

func (g *SynthVideoGenerator) encodeSPS() []byte {
	mbCount := g.mbW * g.mbH
	mbps := mbCount * g.FPS
	levelIDC := uint32(11)
	if mbCount > 396 || mbps > 11880 {
		levelIDC = 30
	} else if mbCount > 99 || mbps > 3000 {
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

func (g *SynthVideoGenerator) encodePPS() []byte {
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

func (g *SynthVideoGenerator) fillColorBars(frame uint64) {
	w, h := g.Width, g.Height
	shift := int((frame * 4) % uint64(w))
	barW := w / len(colorBarsYUV)
	if barW < 1 {
		barW = 1
	}
	bandY0 := int(frame*3) % h
	bandY1 := bandY0 + 8
	for y := 0; y < h; y++ {
		row := y * w
		inBand := y >= bandY0 && y < bandY1
		for x := 0; x < w; x++ {
			sx := (x + shift) % w
			idx := sx / barW
			if idx >= len(colorBarsYUV) {
				idx = len(colorBarsYUV) - 1
			}
			yy := colorBarsYUV[idx][0]
			if inBand {
				yy = 235
			}
			g.yPlane[row+x] = yy
		}
	}
	cw, ch := w/2, h/2
	for cy := 0; cy < ch; cy++ {
		crow := cy * cw
		for cx := 0; cx < cw; cx++ {
			sx := (cx*2 + shift) % w
			idx := sx / barW
			if idx >= len(colorBarsYUV) {
				idx = len(colorBarsYUV) - 1
			}
			g.uPlane[crow+cx] = colorBarsYUV[idx][1]
			g.vPlane[crow+cx] = colorBarsYUV[idx][2]
		}
	}
}

func (g *SynthVideoGenerator) encodeIDRSlice(frame uint64) []byte {
	g.fillColorBars(frame)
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

	w := g.Width
	cw := w / 2
	var yBlk [256]byte
	var uBlk [64]byte
	var vBlk [64]byte
	for mby := 0; mby < g.mbH; mby++ {
		for mbx := 0; mbx < g.mbW; mbx++ {
			bw.writeUE(25)
			bw.byteAlignZero()
			ox, oy := mbx*16, mby*16
			for r := 0; r < 16; r++ {
				src := (oy+r)*w + ox
				copy(yBlk[r*16:(r+1)*16], g.yPlane[src:src+16])
			}
			cx, cy := mbx*8, mby*8
			for r := 0; r < 8; r++ {
				src := (cy+r)*cw + cx
				copy(uBlk[r*8:(r+1)*8], g.uPlane[src:src+8])
				copy(vBlk[r*8:(r+1)*8], g.vPlane[src:src+8])
			}
			bw.writeBytes(yBlk[:])
			bw.writeBytes(uBlk[:])
			bw.writeBytes(vBlk[:])
		}
	}
	bw.writeRBSPTrailingBits()
	return buildNALU(0x65, bw.buf)
}

func (g *SynthVideoGenerator) encodePSkipSlice(frameNum uint32) []byte {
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

// NextAnnexBFrame returns an Annex-B H.264 access unit and whether it is a keyframe (I-frame).
func (g *SynthVideoGenerator) NextAnnexBFrame() (annexB []byte, isKey bool) {
	isKey = (g.frameIdx % uint64(g.GOP)) == 0
	if isKey {
		idr := g.encodeIDRSlice(g.frameIdx)
		g.frameNum = 1
		g.frameIdx++
		return rtp.JoinAnnexB(g.sps, g.pps, idr), true
	}
	p := g.encodePSkipSlice(g.frameNum)
	g.frameNum = (g.frameNum + 1) & 0x0F
	g.frameIdx++
	return rtp.JoinAnnexB(p), false
}

// AnnexBFrameSource reads frames from an optional .h264 file or falls back to SynthVideoGenerator.
type AnnexBFrameSource struct {
	frames []struct {
		data  []byte
		isKey bool
	}
	idx    int
	synth  *SynthVideoGenerator
	source string // "file" or "synth"
}

// NewAnnexBFrameSource attempts to load filePath; if empty, missing, or invalid,
// it cleanly falls back to synthetic H.264 generation.
func NewAnnexBFrameSource(filePath string, width, height, fps, gop int) *AnnexBFrameSource {
	s := &AnnexBFrameSource{
		synth:  NewSynthVideoGenerator(width, height, fps, gop),
		source: "synth",
	}
	p := strings.TrimSpace(filePath)
	if p == "" {
		return s
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return s
	}
	nalus := rtp.SplitAnnexB(raw)
	if len(nalus) == 0 {
		return s
	}
	var cur [][]byte
	var curKey bool
	flush := func() {
		if len(cur) == 0 {
			return
		}
		s.frames = append(s.frames, struct {
			data  []byte
			isKey bool
		}{
			data:  rtp.JoinAnnexB(cur...),
			isKey: curKey,
		})
		cur = nil
		curKey = false
	}
	var pendingParams [][]byte
	for _, u := range nalus {
		if len(u) == 0 {
			continue
		}
		nt := u[0] & 0x1F
		switch nt {
		case rtp.NALSPS, rtp.NALPPS, rtp.NALAUD, rtp.NALSEI:
			pendingParams = append(pendingParams, u)
		case rtp.NALIDR:
			flush()
			cur = append(cur, pendingParams...)
			pendingParams = nil
			cur = append(cur, u)
			curKey = true
			flush()
		default:
			if len(pendingParams) > 0 {
				cur = append(cur, pendingParams...)
				pendingParams = nil
			}
			cur = append(cur, u)
			curKey = false
			flush()
		}
	}
	if len(s.frames) == 0 {
		return s
	}
	s.source = "file"
	return s
}

// Source returns "file" when reading an external .h264 file, or "synth" for fallback.
func (s *AnnexBFrameSource) Source() string { return s.source }

// Next returns the next Annex-B access unit and whether it is a keyframe.
func (s *AnnexBFrameSource) Next() (data []byte, isKey bool) {
	if len(s.frames) > 0 {
		f := s.frames[s.idx%len(s.frames)]
		s.idx++
		return f.data, f.isKey
	}
	return s.synth.NextAnnexBFrame()
}

// IsValidAnnexBPreview returns true if data starts with an Annex-B 00 00 01 or 00 00 00 01 start code.
func IsValidAnnexBPreview(data []byte) bool {
	return bytes.HasPrefix(data, []byte{0, 0, 1}) || bytes.HasPrefix(data, []byte{0, 0, 0, 1})
}
