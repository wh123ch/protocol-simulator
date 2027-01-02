package sv

import (
	"fmt"
	"strings"

	"protosim/core"
)

// WaveformConfig configures the 3-phase + neutral sinusoidal generator (RMS & phase degrees).
type WaveformConfig struct {
	IaRMS      float64 `json:"iaRms"`
	IbRMS      float64 `json:"ibRms"`
	IcRMS      float64 `json:"icRms"`
	InRMS      float64 `json:"inRms"`
	IaPhaseDeg float64 `json:"iaPhaseDeg"`
	IbPhaseDeg float64 `json:"ibPhaseDeg"`
	IcPhaseDeg float64 `json:"icPhaseDeg"`
	InPhaseDeg float64 `json:"inPhaseDeg"`

	VaRMS      float64 `json:"vaRms"`
	VbRMS      float64 `json:"vbRms"`
	VcRMS      float64 `json:"vcRms"`
	VnRMS      float64 `json:"vnRms"`
	VaPhaseDeg float64 `json:"vaPhaseDeg"`
	VbPhaseDeg float64 `json:"vbPhaseDeg"`
	VcPhaseDeg float64 `json:"vcPhaseDeg"`
	VnPhaseDeg float64 `json:"vnPhaseDeg"`
}

// QualityConfig configures IEC 61850 Quality bit injection on the publisher.
type QualityConfig struct {
	Validity        string `json:"validity"` // "good" | "invalid_bw" | "invalid" | "questionable"
	Overflow        bool   `json:"overflow"`
	OutOfRange      bool   `json:"outOfRange"`
	BadReference    bool   `json:"badReference"`
	Oscillatory     bool   `json:"oscillatory"`
	Failure         bool   `json:"failure"`
	OldData         bool   `json:"oldData"`
	Inconsistent    bool   `json:"inconsistent"`
	Inaccurate      bool   `json:"inaccurate"`
	Substituted     bool   `json:"substituted"`
	Test            bool   `json:"test"`
	OperatorBlocked bool   `json:"operatorBlocked"`
	Derived         bool   `json:"derived"`
}

// Bitfield compiles QualityConfig into a 32-bit IEC 61850 Quality mask.
func (q QualityConfig) Bitfield() uint32 {
	var out uint32
	switch strings.ToLower(strings.TrimSpace(q.Validity)) {
	case "invalid_bw":
		out |= QualValidityInvalidBW
	case "invalid":
		out |= QualValidityInvalid
	case "questionable":
		out |= QualValidityQuestionable
	default:
		out |= QualValidityGood
	}
	if q.Overflow {
		out |= QualOverflow
	}
	if q.OutOfRange {
		out |= QualOutOfRange
	}
	if q.BadReference {
		out |= QualBadReference
	}
	if q.Oscillatory {
		out |= QualOscillatory
	}
	if q.Failure {
		out |= QualFailure
	}
	if q.OldData {
		out |= QualOldData
	}
	if q.Inconsistent {
		out |= QualInconsistent
	}
	if q.Inaccurate {
		out |= QualInaccurate
	}
	if q.Substituted {
		out |= QualSourceSubstituted
	}
	if q.Test {
		out |= QualTest
	}
	if q.OperatorBlocked {
		out |= QualOperatorBlocked
	}
	if q.Derived {
		out |= QualDerived
	}
	return out
}

// ServerConfig persists SV Publisher (Merging Unit) configuration.
type ServerConfig struct {
	Host            string                `json:"host"`
	Transport       string                `json:"transport"` // "l2" (standard 0x88BA) | "udp-sim" (optional loopback sim)
	UDPPort         int                   `json:"udpPort"`
	UDPTarget       string                `json:"udpTarget"` // optional fixed peer host:port in udp-sim mode
	L2Adapter       string                `json:"l2Adapter"`
	L2MAC           string                `json:"l2Mac"`
	DstMAC          string                `json:"dstMac"`
	UseVLAN         bool                  `json:"useVlan"`
	VLANPrio        int                   `json:"vlanPrio"`
	VLANID          int                   `json:"vlanId"`
	APPID           int                   `json:"appId"` // decimal 0x4000=16384 .. 0x7FFF=32767
	SvID            string                `json:"svId"`
	DatSet          string                `json:"datSet"`
	IncludeDatSet   bool                  `json:"includeDatSet"`
	IncludeRefrTm   bool                  `json:"includeRefrTm"`
	IncludeSmpRate  bool                  `json:"includeSmpRate"`
	IncludeSmpMod   bool                  `json:"includeSmpMod"`
	ConfRev         uint32                `json:"confRev"`
	SmpSynch        int                   `json:"smpSynch"` // 0=none, 1=local, 2=global
	SmpMod          int                   `json:"smpMod"`   // 0=samplesPerNormalPeriod, 1=samplesPerSecond, 2=secondsPerSample
	NoASDU          int                   `json:"noAsdu"`   // 1 or 8 (clamped 1..16)
	FrequencyHz     int                   `json:"frequencyHz"`
	SamplesPerCycle int                   `json:"samplesPerCycle"` // 80 or 256
	FrameRateHz     int                   `json:"frameRateHz"`     // Software wall-clock publish cap (default 50 fps; max 4000)
	LogSampleEveryN int                   `json:"logSampleEveryN"` // Log 1 of every N frames (default 10; 1 = log all)
	SimulatedBit    bool                  `json:"simulatedBit"`    // Reserved1 bit 15 (S)
	SmpCntJump      int                   `json:"smpCntJump"`      // One-shot or continuous jump offset (triggered via invoke or fault rule)
	ForceSmpSynch0  bool                  `json:"forceSmpSynch0"`  // Fault toggle: force smpSynch=0 (loss of sync)
	Waveform        WaveformConfig        `json:"waveform"`
	Quality         QualityConfig         `json:"quality"`
	Governance      core.GovernanceConfig `json:"governance"`
}

func DefaultWaveformConfig() WaveformConfig {
	return WaveformConfig{
		IaRMS:      100.0,
		IbRMS:      100.0,
		IcRMS:      100.0,
		InRMS:      0.0,
		IaPhaseDeg: 0.0,
		IbPhaseDeg: -120.0,
		IcPhaseDeg: 120.0,
		InPhaseDeg: 0.0,
		VaRMS:      57.735, // 100V line-to-line / sqrt(3) standard PT secondary
		VbRMS:      57.735,
		VcRMS:      57.735,
		VnRMS:      0.0,
		VaPhaseDeg: 0.0,
		VbPhaseDeg: -120.0,
		VcPhaseDeg: 120.0,
		VnPhaseDeg: 0.0,
	}
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "127.0.0.1",
		Transport:       TransportL2,
		UDPPort:         DefaultUDPPort,
		DstMAC:          core.FormatMAC(DefaultDstMAC),
		UseVLAN:         true,
		VLANPrio:        int(DefaultVLANPrio),
		VLANID:          0,
		APPID:           int(DefaultAPPID),
		SvID:            "MU01_SV01",
		DatSet:          "MU01_LD0/LLN0$PhsMeas1",
		IncludeDatSet:   false,
		IncludeRefrTm:   false,
		IncludeSmpRate:  false,
		IncludeSmpMod:   false,
		ConfRev:         1,
		SmpSynch:        int(SmpSynchGlobal),
		SmpMod:          int(SmpModPerNormalPeriod),
		NoASDU:          1,
		FrequencyHz:     50,
		SamplesPerCycle: 80,
		FrameRateHz:     50, // Gentle default for Windows non-RT OS & UI responsiveness
		LogSampleEveryN: 10,
		SimulatedBit:    false,
		Waveform:        DefaultWaveformConfig(),
		Quality:         QualityConfig{Validity: "good"},
		Governance:      core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDPSim, "udp":
		c.Transport = TransportUDPSim
	default:
		c.Transport = TransportL2
	}
	if c.UDPPort < 0 || c.UDPPort > 65535 {
		c.UDPPort = DefaultUDPPort
	}
	c.DstMAC = strings.TrimSpace(c.DstMAC)
	if _, err := core.ParseMAC(c.DstMAC); err != nil {
		c.DstMAC = core.FormatMAC(DefaultDstMAC)
	}
	if c.VLANPrio < 0 {
		c.VLANPrio = 0
	} else if c.VLANPrio > 7 {
		c.VLANPrio = 7
	}
	if c.VLANID < 0 {
		c.VLANID = 0
	} else if c.VLANID > 4095 {
		c.VLANID = 4095
	}
	if c.APPID < 0 || c.APPID > 0xFFFF {
		c.APPID = int(DefaultAPPID)
	}
	if strings.TrimSpace(c.SvID) == "" {
		c.SvID = "MU01_SV01"
	}
	if len(c.SvID) > 65 {
		c.SvID = c.SvID[:65]
	}
	if c.ConfRev == 0 {
		c.ConfRev = 1
	}
	if c.SmpSynch < 0 {
		c.SmpSynch = 0
	} else if c.SmpSynch > 255 {
		c.SmpSynch = 255
	}
	if c.SmpMod < 0 || c.SmpMod > 2 {
		c.SmpMod = 0
	}
	if c.NoASDU <= 0 {
		c.NoASDU = 1
	} else if c.NoASDU > 16 {
		c.NoASDU = 16
	}
	if c.FrequencyHz != 60 {
		c.FrequencyHz = 50
	}
	if c.SamplesPerCycle != 256 {
		c.SamplesPerCycle = 80
	}
	if c.FrameRateHz <= 0 {
		c.FrameRateHz = 50
	} else if c.FrameRateHz > 4000 {
		c.FrameRateHz = 4000
	}
	if c.LogSampleEveryN <= 0 {
		c.LogSampleEveryN = 10
	}
	if strings.TrimSpace(c.Quality.Validity) == "" {
		c.Quality.Validity = "good"
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) sampleRateHz() int {
	return c.FrequencyHz * c.SamplesPerCycle
}

func (c ServerConfig) smpCntLimit() uint16 {
	sr := c.sampleRateHz()
	if sr <= 0 || sr > 65535 {
		return 4000
	}
	return uint16(sr)
}

// ClientConfig holds SV Subscriber configuration.
type ClientConfig struct {
	Transport       string `json:"transport"` // "l2" | "udp-sim"
	Host            string `json:"host"`      // Publisher IP for udp-sim
	UDPPort         int    `json:"udpPort"`   // Publisher port for udp-sim
	L2Adapter       string `json:"l2Adapter"`
	L2MAC           string `json:"l2Mac"`           // Own MAC for optional self-echo filtering
	FilterAPPID     int    `json:"filterAppId"`     // -1 = accept all, >=0 = match APPID
	FilterDstMAC    string `json:"filterDstMac"`    // Empty = accept all
	ExpectedConfRev uint32 `json:"expectedConfRev"` // 0 = auto-lock to first received confRev
	SamplesPerCycle int    `json:"samplesPerCycle"` // 80 or 256 for RMS window
	FrequencyHz     int    `json:"frequencyHz"`     // 50 or 60
	LogSampleEveryN int    `json:"logSampleEveryN"` // 1 = log every frame; default 10
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Transport:       TransportL2,
		Host:            "127.0.0.1",
		UDPPort:         DefaultUDPPort,
		FilterAPPID:     int(DefaultAPPID),
		FilterDstMAC:    "",
		ExpectedConfRev: 0,
		SamplesPerCycle: 80,
		FrequencyHz:     50,
		LogSampleEveryN: 10,
	}
}

func (c *ClientConfig) normalize() {
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDPSim, "udp":
		c.Transport = TransportUDPSim
	default:
		c.Transport = TransportL2
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.UDPPort < 0 || c.UDPPort > 65535 {
		c.UDPPort = DefaultUDPPort
	}
	if c.FilterAPPID < -1 || c.FilterAPPID > 0xFFFF {
		c.FilterAPPID = -1
	}
	if c.SamplesPerCycle != 256 {
		c.SamplesPerCycle = 80
	}
	if c.FrequencyHz != 60 {
		c.FrequencyHz = 50
	}
	if c.LogSampleEveryN <= 0 {
		c.LogSampleEveryN = 10
	}
}

func (c ClientConfig) smpCntLimit() uint16 {
	sr := c.FrequencyHz * c.SamplesPerCycle
	if sr <= 0 || sr > 65535 {
		return 4000
	}
	return uint16(sr)
}

func loadServerConfig(path string) (ServerConfig, error) {
	cfg := DefaultServerConfig()
	if err := core.ReadJSONFile(path, &cfg); err != nil {
		return cfg, err
	}
	cfg.normalize()
	return cfg, nil
}

func saveServerConfig(path string, cfg ServerConfig) error {
	cfg.normalize()
	return core.WriteJSONFileAtomic(path, cfg)
}

func appIDHex(id int) string {
	return fmt.Sprintf("0x%04X", id&0xFFFF)
}
