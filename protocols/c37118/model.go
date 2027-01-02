package c37118

import (
	"fmt"
	"strings"

	"protosim/core"
)

const (
	DataFmtFloatPolar = "float32_polar"
	DataFmtFloatRect  = "float32_rect"
	DataFmtIntPolar   = "int16_polar"
	DataFmtIntRect    = "int16_rect"
)

// PhasorChannelConfig configures one simulated phasor channel on a PMU.
type PhasorChannelConfig struct {
	Name        string  `json:"name"`
	IsCurrent   bool    `json:"isCurrent"`   // false=V, true=A
	Magnitude   float64 `json:"magnitude"`   // Nominal magnitude in V or A
	AngleDeg    float64 `json:"angleDeg"`    // Nominal angle in degrees
	ScaleFactor uint32  `json:"scaleFactor"` // CFG-2 PHUNIT factor in 10^-5 per bit (e.g. 1000=0.01)
}

// AnalogChannelConfig configures one simulated analog channel on a PMU.
type AnalogChannelConfig struct {
	Name     string  `json:"name"`
	TypeCode uint8   `json:"typeCode"` // 0=point, 1=RMS, 2=peak, 65..255=user
	Value    float64 `json:"value"`
}

// PMUSimConfig configures one simulated PMU inside the C37.118 server.
type PMUSimConfig struct {
	StationName string                `json:"stationName"`
	IDCode      uint16                `json:"idCode"`
	FNomHz      uint16                `json:"fNomHz"` // 50 or 60
	CfgCount    uint16                `json:"cfgCount"`
	FreqDriftHz float64               `json:"freqDriftHz"` // Sinusoidal frequency wobble amplitude (Hz)
	Phasors     []PhasorChannelConfig `json:"phasors"`
	Analogs     []AnalogChannelConfig `json:"analogs"`
	Digitals    []uint16              `json:"digitals"`
}

// ServerConfig holds transport, streaming, PMU list, and governance settings.
type ServerConfig struct {
	Transport           string                `json:"transport"` // "tcp" | "udp" | "both"
	Host                string                `json:"host"`
	Port                int                   `json:"port"`    // TCP port (or UDP port when transport=="udp")
	UDPPort             int                   `json:"udpPort"` // UDP port when transport=="both"
	IDCode              uint16                `json:"idCode"`  // Stream source IDCODE
	HeaderText          string                `json:"headerText"`
	TimeBase            uint32                `json:"timeBase"`
	DataRate            int16                 `json:"dataRate"`   // >0 fps, <0 sec per frame
	DataFormat          string                `json:"dataFormat"` // float32_polar | float32_rect | int16_polar | int16_rect
	AutoStreamOnConnect bool                  `json:"autoStreamOnConnect"`
	LogDataEveryN       int                   `json:"logDataEveryN"` // Log 1 of every N normal Data frames (default 1)
	PMUs                []PMUSimConfig        `json:"pmus"`
	Governance          core.GovernanceConfig `json:"governance"`
}

// ServerFileConfig is persisted in protocolSim/c37118-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// ClientConfig holds PDC client connection and streaming preferences.
type ClientConfig struct {
	Transport           string `json:"transport"` // "tcp" | "udp"
	Host                string `json:"host"`
	Port                int    `json:"port"`
	IDCode              uint16 `json:"idCode"`
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	AutoRequestCfg2     bool   `json:"autoRequestCfg2"`
	AutoStartStream     bool   `json:"autoStartStream"`
	LogDataEveryN       int    `json:"logDataEveryN"`
}

// --- JSON-safe view models (zero raw []byte slices) ---

type LivePhasorView struct {
	Name      string  `json:"name"`
	Unit      string  `json:"unit"`
	Mag       float64 `json:"mag"`
	AngleDeg  float64 `json:"angleDeg"`
	Real      float64 `json:"real"`
	Imag      float64 `json:"imag"`
	Absent    bool    `json:"absent"`
}

type LiveAnalogView struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
}

type LiveDigitalView struct {
	Index  int    `json:"index"`
	RawHex string `json:"rawHex"`
	Binary string `json:"binary"`
	Value  uint16 `json:"value"`
}

type LivePMUView struct {
	StationName string            `json:"stationName"`
	IDCode      uint16            `json:"idCode"`
	FNomHz      uint16            `json:"fNomHz"`
	Stat        uint16            `json:"stat"`
	StatHex     string            `json:"statHex"`
	StatText    string            `json:"statText"`
	IsError     bool              `json:"isError"`
	FreqHz      float64           `json:"freqHz"`
	DFreqHzS    float64           `json:"dfreqHzS"`
	Timestamp   string            `json:"timestamp"`
	Phasors     []LivePhasorView  `json:"phasors"`
	Analogs     []LiveAnalogView  `json:"analogs"`
	Digitals    []LiveDigitalView `json:"digitals"`
}

type CFGPhasorView struct {
	Name        string  `json:"name"`
	Unit        string  `json:"unit"`
	ScaleFactor uint32  `json:"scaleFactor"`
	ScaleEng    float64 `json:"scaleEng"`
}

type CFGAnalogView struct {
	Name     string `json:"name"`
	TypeCode uint8  `json:"typeCode"`
	TypeName string `json:"typeName"`
	ScaleInt int32  `json:"scaleInt"`
}

type CFGPMUView struct {
	StationName string          `json:"stationName"`
	IDCode      uint16          `json:"idCode"`
	FormatHex   string          `json:"formatHex"`
	FormatText  string          `json:"formatText"`
	FNomHz      uint16          `json:"fNomHz"`
	CfgCount    uint16          `json:"cfgCount"`
	PhasorCount int             `json:"phasorCount"`
	AnalogCount int             `json:"analogCount"`
	DigitalCnt  int             `json:"digitalCount"`
	Phasors     []CFGPhasorView `json:"phasors"`
	Analogs     []CFGAnalogView `json:"analogs"`
}

type ConfigFrameView struct {
	FrameType string       `json:"frameType"`
	IDCode    uint16       `json:"idCode"`
	TimeBase  uint32       `json:"timeBase"`
	DataRate  int16        `json:"dataRate"`
	PMUs      []CFGPMUView `json:"pmus"`
}

// --- Defaults & Normalization ---

func FormatWordFromMode(mode string) uint16 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case DataFmtFloatRect:
		return FormatPhasorF32 | FormatAnalogF32 | FormatFreqF32
	case DataFmtIntPolar:
		return FormatPolar
	case DataFmtIntRect:
		return 0
	default: // float32_polar
		return FormatPolar | FormatPhasorF32 | FormatAnalogF32 | FormatFreqF32
	}
}

func NormalizeDataFormat(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case DataFmtFloatRect:
		return DataFmtFloatRect
	case DataFmtIntPolar:
		return DataFmtIntPolar
	case DataFmtIntRect:
		return DataFmtIntRect
	default:
		return DataFmtFloatPolar
	}
}

func NormalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TransportUDP:
		return TransportUDP
	case TransportBoth:
		return TransportBoth
	default:
		return TransportTCP
	}
}

func DefaultPMUs() []PMUSimConfig {
	return []PMUSimConfig{
		{
			StationName: "PMU_SUB1",
			IDCode:      1,
			FNomHz:      50,
			CfgCount:    1,
			FreqDriftHz: 0.015,
			Phasors: []PhasorChannelConfig{
				{Name: "Va", IsCurrent: false, Magnitude: 220.0, AngleDeg: 0.0, ScaleFactor: 1000},
				{Name: "Vb", IsCurrent: false, Magnitude: 220.0, AngleDeg: -120.0, ScaleFactor: 1000},
				{Name: "Vc", IsCurrent: false, Magnitude: 220.0, AngleDeg: 120.0, ScaleFactor: 1000},
				{Name: "Ia", IsCurrent: true, Magnitude: 5.0, AngleDeg: -15.0, ScaleFactor: 100},
			},
			Analogs: []AnalogChannelConfig{
				{Name: "P_ACTIVE", TypeCode: 1, Value: 3180.0},
				{Name: "Q_REACTIVE", TypeCode: 1, Value: 852.0},
			},
			Digitals: []uint16{0x0001},
		},
	}
}

func DefaultSecondPMU() PMUSimConfig {
	return PMUSimConfig{
		StationName: "PMU_SUB2",
		IDCode:      2,
		FNomHz:      50,
		CfgCount:    1,
		FreqDriftHz: 0.012,
		Phasors: []PhasorChannelConfig{
			{Name: "Va", IsCurrent: false, Magnitude: 110.0, AngleDeg: -2.0, ScaleFactor: 1000},
			{Name: "Vb", IsCurrent: false, Magnitude: 110.0, AngleDeg: -122.0, ScaleFactor: 1000},
			{Name: "Vc", IsCurrent: false, Magnitude: 110.0, AngleDeg: 118.0, ScaleFactor: 1000},
			{Name: "Ia", IsCurrent: true, Magnitude: 3.5, AngleDeg: -20.0, ScaleFactor: 100},
		},
		Analogs: []AnalogChannelConfig{
			{Name: "P_ACTIVE", TypeCode: 1, Value: 1085.0},
			{Name: "Q_REACTIVE", TypeCode: 1, Value: 394.0},
		},
		Digitals: []uint16{0x0003},
	}
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Transport:           TransportTCP,
		Host:                "0.0.0.0",
		Port:                DefaultTCPPort,
		UDPPort:             DefaultUDPPort,
		IDCode:              1,
		HeaderText:          "ProtoSim IEEE C37.118.2-2011 PMU/PDC Simulator",
		TimeBase:            DefaultTimeBase,
		DataRate:            10,
		DataFormat:          DataFmtFloatPolar,
		AutoStreamOnConnect: false,
		LogDataEveryN:       1,
		PMUs:                DefaultPMUs(),
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Transport = NormalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == TransportUDP {
			c.Port = DefaultUDPPort
		} else {
			c.Port = DefaultTCPPort
		}
	}
	if c.UDPPort <= 0 || c.UDPPort > 65535 {
		c.UDPPort = DefaultUDPPort
	}
	if c.IDCode == 0 || c.IDCode == 0xFFFF {
		c.IDCode = 1
	}
	if strings.TrimSpace(c.HeaderText) == "" {
		c.HeaderText = "ProtoSim IEEE C37.118.2-2011 PMU/PDC Simulator"
	}
	if c.TimeBase == 0 || c.TimeBase > 0x00FFFFFF {
		c.TimeBase = DefaultTimeBase
	}
	if c.DataRate == 0 {
		c.DataRate = 10
	} else if c.DataRate > 120 {
		c.DataRate = 120
	} else if c.DataRate < -60 {
		c.DataRate = -60
	}
	c.DataFormat = NormalizeDataFormat(c.DataFormat)
	if c.LogDataEveryN < 1 {
		c.LogDataEveryN = 1
	} else if c.LogDataEveryN > 1000 {
		c.LogDataEveryN = 1000
	}
	if len(c.PMUs) == 0 {
		c.PMUs = DefaultPMUs()
	}
	if len(c.PMUs) > 2 {
		c.PMUs = c.PMUs[:2]
	}
	for i := range c.PMUs {
		p := &c.PMUs[i]
		p.StationName = strings.TrimSpace(p.StationName)
		if p.StationName == "" {
			p.StationName = fmt.Sprintf("PMU_SUB%d", i+1)
		}
		if p.IDCode == 0 || p.IDCode == 0xFFFF {
			p.IDCode = uint16(i + 1)
		}
		if p.FNomHz != 60 {
			p.FNomHz = 50
		}
		if p.CfgCount == 0 {
			p.CfgCount = 1
		}
		if p.FreqDriftHz < 0 {
			p.FreqDriftHz = 0
		}
		for j := range p.Phasors {
			ph := &p.Phasors[j]
			ph.Name = strings.TrimSpace(ph.Name)
			if ph.Name == "" {
				ph.Name = fmt.Sprintf("PH%d", j+1)
			}
			if ph.ScaleFactor == 0 {
				if ph.IsCurrent {
					ph.ScaleFactor = 100
				} else {
					ph.ScaleFactor = 1000
				}
			}
		}
		for j := range p.Analogs {
			an := &p.Analogs[j]
			an.Name = strings.TrimSpace(an.Name)
			if an.Name == "" {
				an.Name = fmt.Sprintf("AN%d", j+1)
			}
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func clonePMUs(src []PMUSimConfig) []PMUSimConfig {
	out := make([]PMUSimConfig, len(src))
	for i, p := range src {
		p.Phasors = append([]PhasorChannelConfig(nil), p.Phasors...)
		p.Analogs = append([]AnalogChannelConfig(nil), p.Analogs...)
		p.Digitals = append([]uint16(nil), p.Digitals...)
		out[i] = p
	}
	return out
}

func (c ServerConfig) BuildConfigFrame(frameType uint8) *ConfigFrame {
	fmtWord := FormatWordFromMode(c.DataFormat)
	cf := &ConfigFrame{
		Header:   Header{FrameType: frameType, Version: Version2005, IDCode: c.IDCode},
		TimeBase: c.TimeBase,
		DataRate: c.DataRate,
		PMUs:     make([]PMUConfig, 0, len(c.PMUs)),
	}
	for _, p := range c.PMUs {
		pmu := PMUConfig{
			StationName: p.StationName,
			IDCode:      p.IDCode,
			Format:      fmtWord,
			FNomHz:      p.FNomHz,
			CfgCount:    p.CfgCount,
			SvcClass:    'M',
			WindowUs:    40000,
			GroupDlyUs:  20000,
			Phasors:     make([]PhasorDef, len(p.Phasors)),
			Analogs:     make([]AnalogDef, len(p.Analogs)),
			Digitals:    make([]DigitalDef, len(p.Digitals)),
		}
		pmu.GlobalPMUID[15] = byte(p.IDCode)
		for j, ph := range p.Phasors {
			sc := ph.ScaleFactor
			if sc == 0 {
				if ph.IsCurrent {
					sc = 100
				} else {
					sc = 1000
				}
			}
			pmu.Phasors[j] = PhasorDef{
				Name:        ph.Name,
				IsCurrent:   ph.IsCurrent,
				ScaleFactor: sc,
				ScaleF32:    float32(sc) * 1e-5,
			}
		}
		for j, an := range p.Analogs {
			pmu.Analogs[j] = AnalogDef{
				Name:     an.Name,
				TypeCode: an.TypeCode,
				ScaleInt: 1,
				ScaleF32: 1,
			}
		}
		for j := range p.Digitals {
			var dg DigitalDef
			dg.NormalMask = 0x0000
			dg.ValidMask = 0xFFFF
			for b := 0; b < 16; b++ {
				dg.Labels[b] = fmt.Sprintf("DIG%d_B%02d", j+1, b)
			}
			pmu.Digitals[j] = dg
		}
		cf.PMUs = append(cf.PMUs, pmu)
	}
	return cf
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Transport:           TransportTCP,
		Host:                "127.0.0.1",
		Port:                DefaultTCPPort,
		IDCode:              1,
		TimeoutMs:           3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		AutoRequestCfg2:     false,
		AutoStartStream:     false,
		LogDataEveryN:       1,
	}
}

func (c *ClientConfig) normalize() {
	if strings.ToLower(strings.TrimSpace(c.Transport)) == TransportUDP {
		c.Transport = TransportUDP
	} else {
		c.Transport = TransportTCP
	}
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == TransportUDP {
			c.Port = DefaultUDPPort
		} else {
			c.Port = DefaultTCPPort
		}
	}
	if c.IDCode == 0 || c.IDCode == 0xFFFF {
		c.IDCode = 1
	}
	if c.TimeoutMs < 300 {
		c.TimeoutMs = 3000
	} else if c.TimeoutMs > 60000 {
		c.TimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.LogDataEveryN < 1 {
		c.LogDataEveryN = 1
	} else if c.LogDataEveryN > 1000 {
		c.LogDataEveryN = 1000
	}
}

func BuildConfigFrameView(cf *ConfigFrame) *ConfigFrameView {
	if cf == nil {
		return nil
	}
	v := &ConfigFrameView{
		FrameType: FrameTypeShort(cf.Header.FrameType),
		IDCode:    cf.Header.IDCode,
		TimeBase:  cf.TimeBase,
		DataRate:  cf.DataRate,
		PMUs:      make([]CFGPMUView, 0, len(cf.PMUs)),
	}
	for _, p := range cf.PMUs {
		pv := CFGPMUView{
			StationName: p.StationName,
			IDCode:      p.IDCode,
			FormatHex:   fmt.Sprintf("0x%04X", p.Format),
			FormatText:  FormatBitsSummary(p.Format),
			FNomHz:      p.FNomHz,
			CfgCount:    p.CfgCount,
			PhasorCount: len(p.Phasors),
			AnalogCount: len(p.Analogs),
			DigitalCnt:  len(p.Digitals),
			Phasors:     make([]CFGPhasorView, 0, len(p.Phasors)),
			Analogs:     make([]CFGAnalogView, 0, len(p.Analogs)),
		}
		for _, ph := range p.Phasors {
			u := "V"
			if ph.IsCurrent {
				u = "A"
			}
			sc := float64(ph.ScaleFactor) * 1e-5
			if cf.Header.FrameType == FrameTypeCFG3 && ph.ScaleF32 > 0 {
				sc = float64(ph.ScaleF32)
			}
			pv.Phasors = append(pv.Phasors, CFGPhasorView{
				Name:        ph.Name,
				Unit:        u,
				ScaleFactor: ph.ScaleFactor,
				ScaleEng:    sc,
			})
		}
		for _, an := range p.Analogs {
			pv.Analogs = append(pv.Analogs, CFGAnalogView{
				Name:     an.Name,
				TypeCode: an.TypeCode,
				TypeName: AnalogTypeName(an.TypeCode),
				ScaleInt: an.ScaleInt,
			})
		}
		v.PMUs = append(v.PMUs, pv)
	}
	return v
}
