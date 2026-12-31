package rtmp

import (
	"math/bits"
)

// Synth audio mode constants.
const (
	AudioModeNone       = "none"
	AudioModeAACSilence = "aac_silence"
)

// AAC-LC 44.1 kHz stereo AudioSpecificConfig:
// AOT=2 (00010), freqIdx=4 (0100), channels=2 (0010), GASpecificConfig=000 -> 0x12 0x10.
var aacSilenceASC = []byte{0x12, 0x10}

// Static AAC-LC 44.1 kHz stereo silent raw_data_block (ADTS header stripped, 6 bytes: CPE max_sfb=0 + ID_END).
// Default SynthAudioMode is "none" (pure H.264 video) so streams never carry unverified audio unless explicitly enabled.
var aacSilenceRawFrame = []byte{0x21, 0x10, 0x04, 0x60, 0x8C, 0x1C}

type bitWriter struct {
	buf   []byte
	cur   byte
	nbits int // bits currently filled in cur (0..7)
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

func (bw *bitWriter) bytes() []byte {
	return bw.buf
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

func buildNALU(nalHeader byte, rbsp []byte) []byte {
	ebsp := RBSPToEBSP(rbsp)
	out := make([]byte, 1+len(ebsp))
	out[0] = nalHeader
	copy(out[1:], ebsp)
	return out
}

// SynthVideoGenerator generates a legal pure-Go H.264 Constrained Baseline stream
// using I_PCM (mb_type=25) IDR keyframes and P_Skip non-IDR P-frames.
type SynthVideoGenerator struct {
	Width      int
	Height     int
	FPS        int
	GOP        int
	AudioMode  string
	mbW        int
	mbH        int
	sps        []byte
	pps        []byte
	avcSeq     []byte
	aacSeq     []byte
	frameIdx   uint64
	idrID      uint32
	frameNum   uint32
	yPlane     []byte
	uPlane     []byte
	vPlane     []byte
	audioAccum float64
}

// NewSynthVideoGenerator constructs a validated synthesizer (rounds dims to multiples of 16).
func NewSynthVideoGenerator(width, height, fps, gop int, audioMode string) *SynthVideoGenerator {
	if width < 64 {
		width = 160
	}
	if width > 640 {
		width = 640
	}
	width = (width / 16) * 16
	if height < 64 {
		height = 128
	}
	if height > 480 {
		height = 480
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
	if audioMode != AudioModeAACSilence {
		audioMode = AudioModeNone
	}
	mbW := width / 16
	mbH := height / 16
	g := &SynthVideoGenerator{
		Width:     width,
		Height:    height,
		FPS:       fps,
		GOP:       gop,
		AudioMode: audioMode,
		mbW:       mbW,
		mbH:       mbH,
		yPlane:    make([]byte, width*height),
		uPlane:    make([]byte, (width/2)*(height/2)),
		vPlane:    make([]byte, (width/2)*(height/2)),
	}
	g.sps = g.encodeSPS()
	g.pps = g.encodePPS()
	g.avcSeq = BuildAVCCSeqHeader(g.sps, g.pps)
	if g.AudioMode == AudioModeAACSilence {
		g.aacSeq = BuildAACSeqHeader(aacSilenceASC)
	}
	return g
}

// SPS returns the raw SPS NALU (no Annex-B start code).
func (g *SynthVideoGenerator) SPS() []byte { return g.sps }

// PPS returns the raw PPS NALU (no Annex-B start code).
func (g *SynthVideoGenerator) PPS() []byte { return g.pps }

// AVCSeqHeader returns the RTMP Video Sequence Header payload (0x17 0x00 ...).
func (g *SynthVideoGenerator) AVCSeqHeader() []byte { return g.avcSeq }

// AACSeqHeader returns the RTMP Audio Sequence Header payload if audio is enabled, else nil.
func (g *SynthVideoGenerator) AACSeqHeader() []byte { return g.aacSeq }

// MetaData builds an FLV/RTMP onMetaData ECMA Array for this synthesized stream.
func (g *SynthVideoGenerator) MetaData() AMFECMAArray {
	bitrateKbps := float64(g.Width*g.Height*3/2*8*g.FPS/g.GOP) / 1000.0
	if bitrateKbps < 16 {
		bitrateKbps = 16
	}
	arr := AMFECMAArray{
		{Key: "duration", Value: float64(0)},
		{Key: "width", Value: float64(g.Width)},
		{Key: "height", Value: float64(g.Height)},
		{Key: "videodatarate", Value: bitrateKbps},
		{Key: "framerate", Value: float64(g.FPS)},
		{Key: "videocodecid", Value: float64(VideoCodecAVC)},
		{Key: "encoder", Value: "ProtoSim RTMP Synth"},
	}
	if g.AudioMode == AudioModeAACSilence {
		arr = append(arr,
			AMFProp{Key: "audiocodecid", Value: float64(AudioFormatAAC)},
			AMFProp{Key: "audiosamplerate", Value: float64(44100)},
			AMFProp{Key: "audiosamplesize", Value: float64(16)},
			AMFProp{Key: "stereo", Value: true},
		)
	}
	return arr
}

func (g *SynthVideoGenerator) encodeSPS() []byte {
	var bw bitWriter
	bw.writeBits(66, 8)   // profile_idc = Baseline (66)
	bw.writeBits(0xC0, 8) // constraint_set0_flag=1, constraint_set1_flag=1 (Constrained Baseline)
	bw.writeBits(30, 8)   // level_idc = 3.0
	bw.writeUE(0)         // seq_parameter_set_id
	bw.writeUE(0)         // log2_max_frame_num_minus4 = 0 (MaxFrameNum = 16)
	bw.writeUE(2)         // pic_order_cnt_type = 2
	bw.writeUE(1)         // max_num_ref_frames = 1
	bw.writeBit(0)        // gaps_in_frame_num_value_allowed_flag
	bw.writeUE(uint32(g.mbW - 1))
	bw.writeUE(uint32(g.mbH - 1))
	bw.writeBit(1) // frame_mbs_only_flag = 1
	bw.writeBit(1) // direct_8x8_inference_flag = 1
	bw.writeBit(0) // frame_cropping_flag = 0
	bw.writeBit(0) // vui_parameters_present_flag = 0
	bw.writeRBSPTrailingBits()
	return buildNALU(0x67, bw.bytes())
}

func (g *SynthVideoGenerator) encodePPS() []byte {
	var bw bitWriter
	bw.writeUE(0)  // pic_parameter_set_id
	bw.writeUE(0)  // seq_parameter_set_id
	bw.writeBit(0) // entropy_coding_mode_flag = 0 (CAVLC)
	bw.writeBit(0) // bottom_field_pic_order_in_frame_present_flag = 0
	bw.writeUE(0)  // num_slice_groups_minus1 = 0
	bw.writeUE(0)  // num_ref_idx_l0_default_active_minus1 = 0
	bw.writeUE(0)  // num_ref_idx_l1_default_active_minus1 = 0
	bw.writeBit(0) // weighted_pred_flag = 0
	bw.writeBits(0, 2)
	bw.writeSE(0)  // pic_init_qp_minus26
	bw.writeSE(0)  // pic_init_qs_minus26
	bw.writeSE(0)  // chroma_qp_index_offset
	bw.writeBit(1) // deblocking_filter_control_present_flag = 1
	bw.writeBit(0) // constrained_intra_pred_flag = 0
	bw.writeBit(0) // redundant_pic_cnt_present_flag = 0
	bw.writeRBSPTrailingBits()
	return buildNALU(0x68, bw.bytes())
}

// 8 classic SMPTE/EBU color bars in BT.601 limited range (Y, Cb, Cr).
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

func (g *SynthVideoGenerator) fillColorBars(frame uint64) {
	w, h := g.Width, g.Height
	shift := int((frame * 4) % uint64(w))
	barW := w / len(colorBarsYUV)
	if barW < 1 {
		barW = 1
	}
	bandY0 := (int(frame*3) % h)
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
	// Inject a tiny dark 2x2 patch at bottom-right (Y=0,U=0,V=0) to exercise RBSP->EBSP 00 00 03 escaping cleanly.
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
	bw.writeUE(0)          // first_mb_in_slice = 0
	bw.writeUE(7)          // slice_type = I (all I)
	bw.writeUE(0)          // pic_parameter_set_id = 0
	bw.writeBits(0, 4)     // frame_num = 0 (log2_max_frame_num_minus4=0 => 4 bits)
	bw.writeUE(g.idrID)    // idr_pic_id
	bw.writeBit(0)         // no_output_of_prior_pics_flag
	bw.writeBit(0)         // long_term_reference_flag
	bw.writeSE(0)          // slice_qp_delta
	bw.writeUE(1)          // disable_deblocking_filter_idc = 1 (disabled)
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
	return buildNALU(0x65, bw.bytes())
}

func (g *SynthVideoGenerator) encodePSkipSlice(frameNum uint32) []byte {
	var bw bitWriter
	bw.writeUE(0)                          // first_mb_in_slice = 0
	bw.writeUE(5)                          // slice_type = P (all P)
	bw.writeUE(0)                          // pic_parameter_set_id = 0
	bw.writeBits(frameNum&0x0F, 4)         // frame_num (4 bits)
	bw.writeBit(0)                         // num_ref_idx_active_override_flag = 0
	bw.writeBit(0)                         // ref_pic_list_modification_flag_l0 = 0
	bw.writeBit(0)                         // adaptive_ref_pic_marking_mode_flag = 0 (sliding window)
	bw.writeSE(0)                          // slice_qp_delta = 0
	bw.writeUE(1)                          // disable_deblocking_filter_idc = 1
	bw.writeUE(uint32(g.mbW * g.mbH))      // mb_skip_run = all macroblocks
	bw.writeRBSPTrailingBits()
	return buildNALU(0x41, bw.bytes())
}

// NextVideoFrame produces the next RTMP Video (Type 9) AVCC tag payload and whether it is a keyframe.
func (g *SynthVideoGenerator) NextVideoFrame() (payload []byte, isKey bool, rawNALU []byte) {
	isKey = (g.frameIdx % uint64(g.GOP)) == 0
	if isKey {
		rawNALU = g.encodeIDRSlice(g.frameIdx)
		g.frameNum = 1
	} else {
		rawNALU = g.encodePSkipSlice(g.frameNum)
		g.frameNum = (g.frameNum + 1) & 0x0F
	}
	g.frameIdx++
	return BuildAVCCVideoTag(isKey, 0, rawNALU), isKey, rawNALU
}

// AudioFramePayload returns a raw AAC-LC silent RTMP Audio tag payload when AudioMode == "aac_silence".
func (g *SynthVideoGenerator) AudioFramePayload() []byte {
	if g.AudioMode != AudioModeAACSilence {
		return nil
	}
	return BuildAACAudioTag(aacSilenceRawFrame)
}

// BuildSampleFLVTags generates N video frames (+ optional AAC silence frames) ready for WriteFLVFile or playback.
func (g *SynthVideoGenerator) BuildSampleFLVTags(videoFrames int) []MediaTag {
	var tags []MediaTag
	metaBytes, err := EncodeAMF0Values("onMetaData", g.MetaData())
	if err == nil {
		tags = append(tags, MediaTag{TypeID: MsgAMF0Data, Timestamp: 0, Payload: metaBytes})
	}
	tags = append(tags, MediaTag{TypeID: MsgVideo, Timestamp: 0, IsKey: true, Payload: g.AVCSeqHeader()})
	if g.AudioMode == AudioModeAACSilence && len(g.aacSeq) > 0 {
		tags = append(tags, MediaTag{TypeID: MsgAudio, Timestamp: 0, Payload: g.aacSeq})
	}
	frameDurMs := 1000.0 / float64(g.FPS)
	aacDurMs := 1024.0 * 1000.0 / 44100.0
	var nextAudioMs float64
	for i := 0; i < videoFrames; i++ {
		vts := uint32(float64(i) * frameDurMs)
		if g.AudioMode == AudioModeAACSilence {
			for nextAudioMs <= float64(vts) {
				tags = append(tags, MediaTag{
					TypeID:    MsgAudio,
					Timestamp: uint32(nextAudioMs),
					Payload:   BuildAACAudioTag(aacSilenceRawFrame),
				})
				nextAudioMs += aacDurMs
			}
		}
		vp, isKey, _ := g.NextVideoFrame()
		tags = append(tags, MediaTag{
			TypeID:    MsgVideo,
			Timestamp: vts,
			IsKey:     isKey,
			Payload:   vp,
		})
	}
	return tags
}
