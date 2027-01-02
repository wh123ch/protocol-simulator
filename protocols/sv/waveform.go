package sv

import "math"

// ComputePhsMeas1Sample generates one coherent 3-phase + neutral sample at sample index smpCnt.
// Current scale: 1 mA/LSB; Voltage scale: 10 mV/LSB.
func ComputePhsMeas1Sample(w WaveformConfig, freqHz int, samplesPerCycle int, smpCnt uint16, q uint32) [ChannelCount]ChannelSample {
	if samplesPerCycle <= 0 {
		samplesPerCycle = 80
	}
	if freqHz <= 0 {
		freqHz = 50
	}
	// Phase angle in radians: omega * t = 2*pi * smpCnt / samplesPerCycle.
	theta := 2.0 * math.Pi * float64(smpCnt) / float64(samplesPerCycle)
	sqrt2 := math.Sqrt2

	rms := [ChannelCount]float64{w.IaRMS, w.IbRMS, w.IcRMS, w.InRMS, w.VaRMS, w.VbRMS, w.VcRMS, w.VnRMS}
	ang := [ChannelCount]float64{w.IaPhaseDeg, w.IbPhaseDeg, w.IcPhaseDeg, w.InPhaseDeg, w.VaPhaseDeg, w.VbPhaseDeg, w.VcPhaseDeg, w.VnPhaseDeg}

	var out [ChannelCount]ChannelSample
	for i := 0; i < ChannelCount; i++ {
		val := rms[i] * sqrt2 * math.Sin(theta+ang[i]*math.Pi/180.0)
		out[i] = ChannelSample{
			Raw:     EngToRaw(i, val),
			Quality: q,
		}
	}
	return out
}

// ChannelMetrics holds computed RMS, fundamental phasor phase, latest instantaneous value, and quality.
type ChannelMetrics struct {
	Index    int     `json:"index"`
	Name     string  `json:"name"`
	Unit     string  `json:"unit"`
	Latest   float64 `json:"latest"`
	RMS      float64 `json:"rms"`
	PhaseDeg float64 `json:"phaseDeg"`
	Raw      int32   `json:"raw"`
	Quality  uint32  `json:"quality"`
	QualText string  `json:"qualText"`
	Abnormal bool    `json:"abnormal"`
}

// rmsEstimator tracks a rolling window of samplesPerCycle points and a longer display buffer.
type rmsEstimator struct {
	samplesPerCycle int
	win             [ChannelCount][]float64
	winSmpCnt       []uint16
	wave            [ChannelCount][]float64
	pos             int
	filled          int
	maxWave         int
}

func newRMSEstimator(spc int) *rmsEstimator {
	if spc <= 0 {
		spc = 80
	}
	maxWave := spc * 2
	if maxWave > 256 {
		maxWave = 256
	}
	e := &rmsEstimator{samplesPerCycle: spc, maxWave: maxWave, winSmpCnt: make([]uint16, spc)}
	for i := 0; i < ChannelCount; i++ {
		e.win[i] = make([]float64, spc)
		e.wave[i] = make([]float64, 0, maxWave)
	}
	return e
}

func (e *rmsEstimator) reset(spc int) {
	if spc <= 0 {
		spc = 80
	}
	e.samplesPerCycle = spc
	e.maxWave = spc * 2
	if e.maxWave > 256 {
		e.maxWave = 256
	}
	e.pos = 0
	e.filled = 0
	e.winSmpCnt = make([]uint16, spc)
	for i := 0; i < ChannelCount; i++ {
		e.win[i] = make([]float64, spc)
		e.wave[i] = e.wave[i][:0]
	}
}

func (e *rmsEstimator) push(smpCnt uint16, chs [ChannelCount]ChannelSample) {
	e.winSmpCnt[e.pos] = smpCnt
	for i := 0; i < ChannelCount; i++ {
		v := RawToEng(i, chs[i].Raw)
		e.win[i][e.pos] = v
		if len(e.wave[i]) >= e.maxWave {
			copy(e.wave[i], e.wave[i][1:])
			e.wave[i][len(e.wave[i])-1] = v
		} else {
			e.wave[i] = append(e.wave[i], v)
		}
	}
	e.pos = (e.pos + 1) % e.samplesPerCycle
	if e.filled < e.samplesPerCycle {
		e.filled++
	}
}

func (e *rmsEstimator) metrics(latest [ChannelCount]ChannelSample) []ChannelMetrics {
	n := e.filled
	out := make([]ChannelMetrics, ChannelCount)
	for i := 0; i < ChannelCount; i++ {
		unit := "V"
		if IsCurrentChannel(i) {
			unit = "A"
		}
		var sumSq, re, im float64
		if n > 0 {
			for k := 0; k < n; k++ {
				idx := k
				if e.filled == e.samplesPerCycle {
					idx = (e.pos + k) % e.samplesPerCycle
				}
				v := e.win[i][idx]
				sumSq += v * v
				if n == e.samplesPerCycle {
					ang := 2.0 * math.Pi * float64(e.winSmpCnt[idx]) / float64(e.samplesPerCycle)
					re += v * math.Sin(ang)
					im += v * math.Cos(ang)
				}
			}
		}
		rms := 0.0
		if n > 0 {
			rms = math.Sqrt(sumSq / float64(n))
		}
		phase := 0.0
		if n == e.samplesPerCycle && (re*re+im*im) > 1e-9 {
			phase = math.Atan2(im, re) * 180.0 / math.Pi
		}
		q := latest[i].Quality
		out[i] = ChannelMetrics{
			Index:    i,
			Name:     ChannelNames[i],
			Unit:     unit,
			Latest:   round3(RawToEng(i, latest[i].Raw)),
			RMS:      round3(rms),
			PhaseDeg: round2(phase),
			Raw:      latest[i].Raw,
			Quality:  q,
			QualText: QualityFlagsText(q),
			Abnormal: q != 0,
		}
	}
	return out
}

func (e *rmsEstimator) waveforms() [ChannelCount][]float64 {
	var out [ChannelCount][]float64
	for i := 0; i < ChannelCount; i++ {
		cp := make([]float64, len(e.wave[i]))
		for j, v := range e.wave[i] {
			cp[j] = round3(v)
		}
		out[i] = cp
	}
	return out
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
