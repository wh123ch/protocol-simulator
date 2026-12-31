package rtp

import (
	"encoding/binary"
	"io"
	"math"
)

const (
	ulawBias = 0x84
	ulawClip = 32635
	alawClip = 32635
)

var ulawExpLUT = [256]uint8{
	0, 0, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
	5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
}

// LinearToULaw encodes a 16-bit linear PCM sample using ITU-T G.711 μ-law (PCMU, PT=0).
func LinearToULaw(sample int16) byte {
	s := int(sample)
	sign := (s >> 8) & 0x80
	if sign != 0 {
		s = -s
	}
	if s > ulawClip {
		s = ulawClip
	}
	s += ulawBias
	exp := ulawExpLUT[(s>>7)&0xFF]
	mant := byte((s >> (exp + 3)) & 0x0F)
	return ^(byte(sign) | (exp << 4) | mant)
}

// ULawToLinear decodes an ITU-T G.711 μ-law byte back to 16-bit linear PCM.
func ULawToLinear(u byte) int16 {
	u = ^u
	t := (int(u&0x0F) << 3) + ulawBias
	t <<= (u & 0x70) >> 4
	if u&0x80 != 0 {
		return int16(ulawBias - t)
	}
	return int16(t - ulawBias)
}

var alawExpLUT = [128]uint8{
	1, 1, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4,
	5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
}

// LinearToALaw encodes a 16-bit linear PCM sample using ITU-T G.711 A-law (PCMA, PT=8).
func LinearToALaw(sample int16) byte {
	s := int(sample)
	sign := ((^s) >> 8) & 0x80
	if sign == 0 {
		s = -s
	}
	if s > alawClip {
		s = alawClip
	}
	var exp, mant uint8
	if s >= 256 {
		exp = alawExpLUT[(s>>8)&0x7F]
		mant = uint8((s >> (exp + 3)) & 0x0F)
	} else {
		mant = uint8((s >> 4) & 0x0F)
	}
	return (byte(sign) | (exp << 4) | mant) ^ 0x55
}

// ALawToLinear decodes an ITU-T G.711 A-law byte back to 16-bit linear PCM.
func ALawToLinear(a byte) int16 {
	a ^= 0x55
	t := int(a&0x0F) << 4
	seg := (a & 0x70) >> 4
	switch seg {
	case 0:
		t += 8
	case 1:
		t += 0x108
	default:
		t += 0x108
		t <<= seg - 1
	}
	if a&0x80 != 0 {
		return int16(t)
	}
	return int16(-t)
}

// EncodePCMU converts linear 16-bit PCM samples to G.711 μ-law bytes.
func EncodePCMU(pcm []int16) []byte {
	out := make([]byte, len(pcm))
	for i, s := range pcm {
		out[i] = LinearToULaw(s)
	}
	return out
}

// DecodePCMU converts G.711 μ-law bytes to linear 16-bit PCM samples.
func DecodePCMU(data []byte) []int16 {
	out := make([]int16, len(data))
	for i, b := range data {
		out[i] = ULawToLinear(b)
	}
	return out
}

// EncodePCMA converts linear 16-bit PCM samples to G.711 A-law bytes.
func EncodePCMA(pcm []int16) []byte {
	out := make([]byte, len(pcm))
	for i, s := range pcm {
		out[i] = LinearToALaw(s)
	}
	return out
}

// DecodePCMA converts G.711 A-law bytes to linear 16-bit PCM samples.
func DecodePCMA(data []byte) []int16 {
	out := make([]int16, len(data))
	for i, b := range data {
		out[i] = ALawToLinear(b)
	}
	return out
}

// ToneGenerator produces continuous-phase 8 kHz G.711 sine waves (160 B / 20 ms per call).
type ToneGenerator struct {
	SampleRate int
	FreqHz     float64
	Amplitude  float64 // 0..1
	PayloadPT  uint8   // PTPCMU (0) or PTPCMA (8)
	phase      float64
}

// NewToneGenerator constructs an 8 kHz tone generator (default 440 Hz PCMU).
func NewToneGenerator(freqHz float64, pt uint8) *ToneGenerator {
	if freqHz <= 0 {
		freqHz = 440
	}
	if pt != PTPCMA {
		pt = PTPCMU
	}
	return &ToneGenerator{
		SampleRate: int(ClockRateAudio),
		FreqHz:     freqHz,
		Amplitude:  0.35,
		PayloadPT:  pt,
	}
}

// NextFrame generates n samples (default 160 = 20 ms @ 8 kHz) encoded as PCMU or PCMA.
func (g *ToneGenerator) NextFrame(samples int) []byte {
	if samples <= 0 {
		samples = 160
	}
	sr := float64(g.SampleRate)
	if sr <= 0 {
		sr = 8000
	}
	step := 2 * math.Pi * g.FreqHz / sr
	amp := g.Amplitude * 32000.0
	out := make([]byte, samples)
	for i := 0; i < samples; i++ {
		s := int16(amp * math.Sin(g.phase))
		g.phase += step
		if g.phase >= 2*math.Pi {
			g.phase -= 2 * math.Pi
		}
		if g.PayloadPT == PTPCMA {
			out[i] = LinearToALaw(s)
		} else {
			out[i] = LinearToULaw(s)
		}
	}
	return out
}

// BuildWAV wraps mono 16-bit signed PCM samples in a standard RIFF/WAVE container.
func BuildWAV(pcm []int16, sampleRate int) []byte {
	if sampleRate <= 0 {
		sampleRate = int(ClockRateAudio)
	}
	dataLen := len(pcm) * 2
	buf := make([]byte, 44+dataLen)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(36+dataLen))
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16) // PCM fmt chunk size
	binary.LittleEndian.PutUint16(buf[20:22], 1) // AudioFormat = PCM
	binary.LittleEndian.PutUint16(buf[22:24], 1) // NumChannels = 1
	binary.LittleEndian.PutUint32(buf[24:28], uint32(sampleRate))
	binary.LittleEndian.PutUint32(buf[28:32], uint32(sampleRate*2)) // ByteRate
	binary.LittleEndian.PutUint16(buf[32:34], 2)                    // BlockAlign
	binary.LittleEndian.PutUint16(buf[34:36], 16)                   // BitsPerSample
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataLen))
	for i, s := range pcm {
		binary.LittleEndian.PutUint16(buf[44+i*2:46+i*2], uint16(s))
	}
	return buf
}

// WriteWAV writes mono 16-bit signed PCM samples as a standard RIFF/WAVE file.
func WriteWAV(w io.Writer, pcm []int16, sampleRate int) error {
	_, err := w.Write(BuildWAV(pcm, sampleRate))
	return err
}
