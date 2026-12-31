package rtsp

import (
	"fmt"
	"math/bits"
	"strconv"
	"time"

	"protosim/core/rtp"
)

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

// 8 classic SMPTE/EBU color bars in BT.601 TV limited range (Y, Cb, Cr).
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

// SynthVideoGenerator emits a standards-compliant H.264 Constrained Baseline
// stream using I_PCM (mb_type=25) IDR keyframes and P_Skip non-IDR P-frames,
// strictly applying RBSP -> EBSP (00 00 03) emulation prevention.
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
	}
	if width > 640 {
		width = 640
	}
	width = (width / 16) * 16
	if height < 64 {
		height = 96
	}
	if height > 480 {
		height = 480
	}
	height = (height / 16) * 16
	if fps < 1 {
		fps = 15
	} else if fps > 30 {
		fps = 30
	}
	if gop < 1 {
		gop = 15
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

func (g *SynthVideoGenerator) SPS() []byte { return g.sps }
func (g *SynthVideoGenerator) PPS() []byte { return g.pps }

func (g *SynthVideoGenerator) encodeSPS() []byte {
	mbCount := g.mbW * g.mbH
	mbps := mbCount * g.FPS
	// Select lowest compliant Baseline level: 1.1 (42C00B), 1.3 (42C00D), or 3.0 (42C01E).
	levelIDC := uint32(11)
	if mbCount > 396 || mbps > 11880 {
		levelIDC = 30
	} else if mbCount > 99 || mbps > 3000 {
		levelIDC = 13
	}
	var bw bitWriter
	bw.writeBits(66, 8)       // profile_idc = Baseline (66)
	bw.writeBits(0xC0, 8)     // constraint_set0=1, constraint_set1=1 (Constrained Baseline)
	bw.writeBits(levelIDC, 8) // level_idc
	bw.writeUE(0)             // seq_parameter_set_id = 0
	bw.writeUE(0)             // log2_max_frame_num_minus4 = 0 (4-bit frame_num)
	bw.writeUE(2)             // pic_order_cnt_type = 2
	bw.writeUE(1)             // max_num_ref_frames = 1
	bw.writeBit(0)            // gaps_in_frame_num_value_allowed_flag = 0
	bw.writeUE(uint32(g.mbW - 1))
	bw.writeUE(uint32(g.mbH - 1))
	bw.writeBit(1) // frame_mbs_only_flag = 1
	bw.writeBit(1) // direct_8x8_inference_flag = 1
	bw.writeBit(0) // frame_cropping_flag = 0
	bw.writeBit(0) // vui_parameters_present_flag = 0
	bw.writeRBSPTrailingBits()
	return buildNALU(0x67, bw.buf)
}

func (g *SynthVideoGenerator) encodePPS() []byte {
	var bw bitWriter
	bw.writeUE(0)  // pic_parameter_set_id = 0
	bw.writeUE(0)  // seq_parameter_set_id = 0
	bw.writeBit(0) // entropy_coding_mode_flag = 0 (CAVLC)
	bw.writeBit(0) // bottom_field_pic_order_in_frame_present_flag = 0
	bw.writeUE(0)  // num_slice_groups_minus1 = 0
	bw.writeUE(0)  // num_ref_idx_l0_default_active_minus1 = 0
	bw.writeUE(0)  // num_ref_idx_l1_default_active_minus1 = 0
	bw.writeBit(0) // weighted_pred_flag = 0
	bw.writeBits(0, 2)
	bw.writeSE(0)  // pic_init_qp_minus26 = 0
	bw.writeSE(0)  // pic_init_qs_minus26 = 0
	bw.writeSE(0)  // chroma_qp_index_offset = 0
	bw.writeBit(1) // deblocking_filter_control_present_flag = 1
	bw.writeBit(0) // constrained_intra_pred_flag = 0
	bw.writeBit(0) // redundant_pic_cnt_present_flag = 0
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
	// Tiny 3-byte zero run in bottom-right corner to verify RBSP->EBSP 00 00 03 escaping.
	if w >= 16 && h >= 16 {
		lastRow := (h - 1) * w
		g.yPlane[lastRow+w-1] = 0
		g.yPlane[lastRow+w-2] = 0
		g.yPlane[lastRow+w-3] = 0
	}
}

func (g *SynthVideoGenerator) encodeIDRSlice(frame uint64) []byte {
	g.fillColorBars(frame)
	var bw bitWriter
	bw.writeUE(0)       // first_mb_in_slice = 0
	bw.writeUE(7)       // slice_type = I (all I)
	bw.writeUE(0)       // pic_parameter_set_id = 0
	bw.writeBits(0, 4)  // frame_num = 0
	bw.writeUE(g.idrID) // idr_pic_id
	bw.writeBit(0)      // no_output_of_prior_pics_flag
	bw.writeBit(0)      // long_term_reference_flag
	bw.writeSE(0)       // slice_qp_delta
	bw.writeUE(1)       // disable_deblocking_filter_idc = 1
	g.idrID = (g.idrID + 1) & 1

	w := g.Width
	cw := w / 2
	var yBlk [256]byte
	var uBlk [64]byte
	var vBlk [64]byte

	for mby := 0; mby < g.mbH; mby++ {
		for mbx := 0; mbx < g.mbW; mbx++ {
			bw.writeUE(25) // mb_type = 25 (I_PCM)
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
	bw.writeUE(0)                     // first_mb_in_slice = 0
	bw.writeUE(5)                     // slice_type = P (all P)
	bw.writeUE(0)                     // pic_parameter_set_id = 0
	bw.writeBits(frameNum&0x0F, 4)    // frame_num
	bw.writeBit(0)                    // num_ref_idx_active_override_flag
	bw.writeBit(0)                    // ref_pic_list_modification_flag_l0
	bw.writeBit(0)                    // adaptive_ref_pic_marking_mode_flag
	bw.writeSE(0)                     // slice_qp_delta
	bw.writeUE(1)                     // disable_deblocking_filter_idc = 1
	bw.writeUE(uint32(g.mbW * g.mbH)) // mb_skip_run = all macroblocks
	bw.writeRBSPTrailingBits()
	return buildNALU(0x41, bw.buf)
}

// NextAccessUnit returns the bare NALUs for the next frame. Keyframes include [SPS, PPS, IDR]
// (exercising STAP-A + FU-A in mode=1); P-frames return [P_Skip] (exercising Single NAL).
func (g *SynthVideoGenerator) NextAccessUnit() (nalus [][]byte, isKey bool) {
	isKey = (g.frameIdx % uint64(g.GOP)) == 0
	if isKey {
		idr := g.encodeIDRSlice(g.frameIdx)
		g.frameNum = 1
		g.frameIdx++
		return [][]byte{g.sps, g.pps, idr}, true
	}
	p := g.encodePSkipSlice(g.frameNum)
	g.frameNum = (g.frameNum + 1) & 0x0F
	g.frameIdx++
	return [][]byte{p}, false
}

// BuildSynthSDP constructs an RFC 8866 / RFC 6184 SDP for the synthetic test stream.
func BuildSynthSDP(ip, sessionName string, video *SynthVideoGenerator, pktMode int, audioCodec string) *rtp.SessionDescription {
	if ip == "" || ip == "0.0.0.0" {
		ip = "127.0.0.1"
	}
	if sessionName == "" {
		sessionName = "ProtoSim RTSP Live Stream"
	}
	ntpSec := strconv.FormatUint(rtp.TimeToNTP(time.Now())>>32, 10)
	sd := &rtp.SessionDescription{
		Version: 0,
		Origin: rtp.Origin{
			Username: "-", SessionID: ntpSec, SessionVersion: ntpSec,
			NetType: "IN", AddrType: "IP4", Address: ip,
		},
		Name:       sessionName,
		Info:       fmt.Sprintf("H.264 Baseline %dx%d@%dfps + G.711 %s", video.Width, video.Height, video.FPS, audioCodec),
		Connection: &rtp.Connection{NetType: "IN", AddrType: "IP4", Address: "0.0.0.0"},
		Timing:     rtp.Timing{Start: "0", Stop: "0"},
		Attributes: []rtp.Attribute{
			{Key: "tool", Value: "ProtoSim-RTSP/1.0"},
			{Key: "control", Value: "*"},
			{Key: "range", Value: "npt=0-"},
		},
		Media: []*rtp.MediaDescription{
			rtp.BuildH264VideoMedia(int(rtp.PTH264), "trackID=1", video.FPS, 256, pktMode, video.SPS(), video.PPS()),
		},
	}
	switch audioCodec {
	case AudioCodecPCMU:
		sd.Media = append(sd.Media, rtp.BuildG711AudioMedia(rtp.PTPCMU, "trackID=2", 20))
	case AudioCodecPCMA:
		sd.Media = append(sd.Media, rtp.BuildG711AudioMedia(rtp.PTPCMA, "trackID=2", 20))
	}
	return sd
}
