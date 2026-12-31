package rtmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"protosim/core"
)

// Video & Audio FLV tag constants (Adobe FLV v10 pp.6-10).
const (
	VideoFrameKey        uint8 = 1
	VideoFrameInter      uint8 = 2
	VideoFrameDisposable uint8 = 3
	VideoFrameGenerated  uint8 = 4
	VideoFrameInfo       uint8 = 5

	VideoCodecH263   uint8 = 2
	VideoCodecScreen uint8 = 3
	VideoCodecVP6    uint8 = 4
	VideoCodecVP6A   uint8 = 5
	VideoCodecScrn2  uint8 = 6
	VideoCodecAVC    uint8 = 7

	AVCPacketSeqHeader uint8 = 0
	AVCPacketNALU      uint8 = 1
	AVCPacketEndOfSeq  uint8 = 2

	AudioFormatLinearPCM uint8 = 0
	AudioFormatADPCM     uint8 = 1
	AudioFormatMP3       uint8 = 2
	AudioFormatPCMLE     uint8 = 3
	AudioFormatG711A     uint8 = 7
	AudioFormatG711U     uint8 = 8
	AudioFormatExHeader  uint8 = 9 // Enhanced RTMP v2 SoundFormat.ExHeader
	AudioFormatAAC       uint8 = 10
	AudioFormatSpeex     uint8 = 11

	AACPacketSeqHeader uint8 = 0
	AACPacketRaw       uint8 = 1

	FLVAudioHeaderAAC byte = 0xAF // AAC, 44kHz(3), 16bit(1), stereo(1)
	FLVVideoKeyAVC    byte = 0x17
	FLVVideoInterAVC  byte = 0x27
)

var aacSampleRates = [...]int{
	96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
}

// IsExVideoHeader reports whether Byte0 has Enhanced RTMP v2 bit 7 set.
func IsExVideoHeader(b0 byte) bool {
	return (b0 & 0x80) != 0
}

// IsExAudioHeader reports whether Byte0 has Enhanced RTMP v2 SoundFormat == 9.
// Note: MUST use (b0 >> 4) == 9 rather than (b0 & 0x90) == 0x90 to avoid matching Speex (0xB0)!
func IsExAudioHeader(b0 byte) bool {
	return (b0 >> 4) == AudioFormatExHeader
}

// VideoTagInfo holds decoded FLV VIDEODATA header metadata.
type VideoTagInfo struct {
	IsExHeader    bool
	FrameType     uint8
	CodecID       uint8
	AVCPacketType uint8
	CTSMs         int32
	Profile       uint8
	Compat        uint8
	Level         uint8
	SPSLen        int
	PPSLen        int
	NALUTypes     []uint8
	NALUCount     int
	PayloadLen    int
}

// ParseVideoTag inspects an RTMP Video (Type 9) message payload.
func ParseVideoTag(payload []byte) (VideoTagInfo, error) {
	if len(payload) < 1 {
		return VideoTagInfo{}, errors.New(core.Tr("视频载荷为空", "Video payload is empty"))
	}
	b0 := payload[0]
	info := VideoTagInfo{
		IsExHeader: IsExVideoHeader(b0),
		FrameType:  (b0 >> 4) & 0x07,
		CodecID:    b0 & 0x0F,
		PayloadLen: len(payload),
	}
	if info.IsExHeader {
		return info, nil
	}
	if info.CodecID != VideoCodecAVC {
		return info, nil
	}
	if len(payload) < 5 {
		return info, errors.New(core.Tr("AVC 视频包头不足 5 字节", "AVC video header shorter than 5 bytes"))
	}
	info.AVCPacketType = payload[1]
	// Sign-extend 24-bit big-endian CompositionTime (CTS = PTS - DTS).
	rawCTS := int32(payload[2])<<16 | int32(payload[3])<<8 | int32(payload[4])
	if rawCTS&0x800000 != 0 {
		rawCTS |= ^0xFFFFFF
	}
	info.CTSMs = rawCTS
	body := payload[5:]
	switch info.AVCPacketType {
	case AVCPacketSeqHeader:
		if len(body) >= 7 && body[0] == 1 {
			info.Profile = body[1]
			info.Compat = body[2]
			info.Level = body[3]
			off := 5
			numSPS := int(body[off] & 0x1F)
			off++
			for i := 0; i < numSPS && off+2 <= len(body); i++ {
				slen := int(binary.BigEndian.Uint16(body[off : off+2]))
				off += 2
				if off+slen <= len(body) {
					if i == 0 {
						info.SPSLen = slen
					}
					off += slen
				} else {
					break
				}
			}
			if off < len(body) {
				numPPS := int(body[off])
				off++
				for i := 0; i < numPPS && off+2 <= len(body); i++ {
					plen := int(binary.BigEndian.Uint16(body[off : off+2]))
					off += 2
					if off+plen <= len(body) {
						if i == 0 {
							info.PPSLen = plen
						}
						off += plen
					} else {
						break
					}
				}
			}
		}
	case AVCPacketNALU:
		types, count, _ := ExtractAVCCNALUTypes(body)
		info.NALUTypes = types
		info.NALUCount = count
	}
	return info, nil
}

// ExtractAVCCNALUTypes walks length-prefixed (4B BE) AVCC NALUs and collects types.
func ExtractAVCCNALUTypes(body []byte) ([]uint8, int, error) {
	off := 0
	count := 0
	var types []uint8
	for off+4 <= len(body) {
		nlen := int(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if nlen <= 0 || off+nlen > len(body) {
			return types, count, errors.New(core.Tr("AVCC NALU 长度非法或越界", "AVCC NALU length invalid or out of bounds"))
		}
		naluType := body[off] & 0x1F
		types = append(types, naluType)
		count++
		off += nlen
		if count >= 64 {
			break
		}
	}
	return types, count, nil
}

// AudioTagInfo holds decoded FLV AUDIODATA header metadata.
type AudioTagInfo struct {
	IsExHeader    bool
	SoundFormat   uint8
	SoundRate     uint8
	SoundSize     uint8
	SoundType     uint8
	AACPacketType uint8
	AOT           uint8
	SampleRateHz  int
	Channels      uint8
	PayloadLen    int
}

// ParseAudioTag inspects an RTMP Audio (Type 8) message payload.
func ParseAudioTag(payload []byte) (AudioTagInfo, error) {
	if len(payload) < 1 {
		return AudioTagInfo{}, errors.New(core.Tr("音频载荷为空", "Audio payload is empty"))
	}
	b0 := payload[0]
	info := AudioTagInfo{
		IsExHeader:  IsExAudioHeader(b0),
		SoundFormat: (b0 >> 4) & 0x0F,
		SoundRate:   (b0 >> 2) & 0x03,
		SoundSize:   (b0 >> 1) & 0x01,
		SoundType:   b0 & 0x01,
		PayloadLen:  len(payload),
	}
	if info.IsExHeader {
		return info, nil
	}
	if info.SoundFormat == AudioFormatAAC && len(payload) >= 2 {
		info.AACPacketType = payload[1]
		if info.AACPacketType == AACPacketSeqHeader && len(payload) >= 4 {
			b1, b2 := payload[2], payload[3]
			info.AOT = (b1 >> 3) & 0x1F
			freqIdx := int(((b1 & 0x07) << 1) | ((b2 >> 7) & 0x01))
			if freqIdx >= 0 && freqIdx < len(aacSampleRates) {
				info.SampleRateHz = aacSampleRates[freqIdx]
			}
			info.Channels = (b2 >> 3) & 0x0F
		}
	}
	return info, nil
}

// BuildAVCDecoderConfig builds ISO/IEC 14496-15 AVCDecoderConfigurationRecord (no Annex-B start codes).
func BuildAVCDecoderConfig(sps, pps []byte) []byte {
	if len(sps) < 4 {
		return nil
	}
	var buf bytes.Buffer
	buf.WriteByte(0x01)   // configurationVersion
	buf.WriteByte(sps[1]) // AVCProfileIndication
	buf.WriteByte(sps[2]) // profile_compatibility
	buf.WriteByte(sps[3]) // AVCLevelIndication
	buf.WriteByte(0xFF)   // lengthSizeMinusOne = 3 (4-byte NALU lengths)
	buf.WriteByte(0xE1)   // numOfSequenceParameterSets = 1
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(sps)))
	buf.Write(lenBuf[:])
	buf.Write(sps)
	buf.WriteByte(0x01) // numOfPictureParameterSets = 1
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pps)))
	buf.Write(lenBuf[:])
	buf.Write(pps)
	return buf.Bytes()
}

// BuildAVCCSeqHeader wraps SPS/PPS as an RTMP Video Sequence Header payload (0x17 0x00 0x00 0x00 0x00 + avcC).
func BuildAVCCSeqHeader(sps, pps []byte) []byte {
	avcc := BuildAVCDecoderConfig(sps, pps)
	out := make([]byte, 5+len(avcc))
	out[0] = FLVVideoKeyAVC
	out[1] = AVCPacketSeqHeader
	// CTS must be 0 for sequence headers.
	copy(out[5:], avcc)
	return out
}

// BuildAVCCVideoTag wraps one or more raw H.264 NALUs (without Annex-B start codes) in an AVCVIDEO packet.
func BuildAVCCVideoTag(isKey bool, cts int32, nalus ...[]byte) []byte {
	total := 5
	for _, n := range nalus {
		total += 4 + len(n)
	}
	out := make([]byte, total)
	if isKey {
		out[0] = FLVVideoKeyAVC
	} else {
		out[0] = FLVVideoInterAVC
	}
	out[1] = AVCPacketNALU
	out[2] = byte((cts >> 16) & 0xFF)
	out[3] = byte((cts >> 8) & 0xFF)
	out[4] = byte(cts & 0xFF)
	off := 5
	for _, n := range nalus {
		binary.BigEndian.PutUint32(out[off:off+4], uint32(len(n)))
		off += 4
		copy(out[off:], n)
		off += len(n)
	}
	return out
}

// BuildAACSeqHeader builds an RTMP AAC Sequence Header payload (0xAF 0x00 + AudioSpecificConfig).
func BuildAACSeqHeader(asc []byte) []byte {
	out := make([]byte, 2+len(asc))
	out[0] = FLVAudioHeaderAAC
	out[1] = AACPacketSeqHeader
	copy(out[2:], asc)
	return out
}

// BuildAACAudioTag wraps a raw AAC frame (ADTS header stripped) as an RTMP Audio message payload.
func BuildAACAudioTag(rawAAC []byte) []byte {
	out := make([]byte, 2+len(rawAAC))
	out[0] = FLVAudioHeaderAAC
	out[1] = AACPacketRaw
	copy(out[2:], rawAAC)
	return out
}

// MediaTag is a single timestamped RTMP audio/video/data tag for GOP caching or FLV writing.
type MediaTag struct {
	TypeID    uint8
	Timestamp uint32
	IsKey     bool
	Payload   []byte
}

// WriteFLVFile writes a standard FLV v1 container file (used in tests and ffprobe verification).
func WriteFLVFile(path string, hasAudio bool, hasVideo bool, tags []MediaTag) error {
	var buf bytes.Buffer
	var flags byte
	if hasAudio {
		flags |= 0x04
	}
	if hasVideo {
		flags |= 0x01
	}
	// FLV Header (9B) + PreviousTagSize0 (4B)
	buf.Write([]byte{'F', 'L', 'V', 0x01, flags, 0x00, 0x00, 0x00, 0x09})
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00})
	for _, t := range tags {
		var hdr [11]byte
		hdr[0] = t.TypeID
		putUint24BE(hdr[1:4], uint32(len(t.Payload)))
		putUint24BE(hdr[4:7], t.Timestamp&0xFFFFFF)
		hdr[7] = byte((t.Timestamp >> 24) & 0xFF)
		// StreamID is always 0 in FLV file format.
		buf.Write(hdr[:])
		buf.Write(t.Payload)
		var prev [4]byte
		binary.BigEndian.PutUint32(prev[:], uint32(11+len(t.Payload)))
		buf.Write(prev[:])
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func videoFrameTypeName(ft uint8) string {
	switch ft {
	case VideoFrameKey:
		return "Keyframe"
	case VideoFrameInter:
		return "Inter"
	case VideoFrameDisposable:
		return "Disposable"
	case VideoFrameGenerated:
		return "GeneratedKey"
	case VideoFrameInfo:
		return "VideoInfo"
	default:
		return fmt.Sprintf("Frame(%d)", ft)
	}
}

func videoCodecName(cid uint8) string {
	switch cid {
	case VideoCodecH263:
		return "H.263"
	case VideoCodecScreen:
		return "Screen"
	case VideoCodecVP6:
		return "VP6"
	case VideoCodecVP6A:
		return "VP6A"
	case VideoCodecScrn2:
		return "Screen2"
	case VideoCodecAVC:
		return "AVC(H.264)"
	default:
		return fmt.Sprintf("Codec(%d)", cid)
	}
}

func audioFormatName(sf uint8) string {
	switch sf {
	case AudioFormatLinearPCM:
		return "PCM"
	case AudioFormatADPCM:
		return "ADPCM"
	case AudioFormatMP3:
		return "MP3"
	case AudioFormatPCMLE:
		return "PCM-LE"
	case AudioFormatG711A:
		return "G.711A"
	case AudioFormatG711U:
		return "G.711U"
	case AudioFormatExHeader:
		return "ExHeader(E-RTMP)"
	case AudioFormatAAC:
		return "AAC"
	case AudioFormatSpeex:
		return "Speex"
	default:
		return fmt.Sprintf("Sound(%d)", sf)
	}
}

func naluTypeName(t uint8) string {
	switch t {
	case 1:
		return "NonIDR"
	case 5:
		return "IDR"
	case 6:
		return "SEI"
	case 7:
		return "SPS"
	case 8:
		return "PPS"
	case 9:
		return "AUD"
	default:
		return fmt.Sprintf("NAL(%d)", t)
	}
}
