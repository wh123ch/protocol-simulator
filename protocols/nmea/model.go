package nmea

import (
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "nmea"
	ProtocolName         = "NMEA 0183 / AIS"
	DefaultPort          = 10110
	ServerConfigFileName = "nmea-server.json"

	TransportTCP    = "tcp"
	TransportUDP    = "udp"
	TransportSerial = "serial"

	// MaxSentenceLen is the NMEA 0183 maximum sentence length including '$'/'!' and CRLF.
	MaxSentenceLen = 82
	// MaxRxLineLen guards the receive accumulator against unbounded non-terminated noise.
	MaxRxLineLen = 256
)

// GPSState stores the transmitter's own-ship simulated GNSS parameters.
type GPSState struct {
	Talker         string  `json:"talker"`         // "GP" or "GN" (default "GP")
	HeadingTalker  string  `json:"headingTalker"`  // "HE" (default "HE")
	Lat            float64 `json:"lat"`            // Decimal degrees, North positive
	Lon            float64 `json:"lon"`            // Decimal degrees, East positive
	SOG            float64 `json:"sog"`            // Knots
	COG            float64 `json:"cog"`            // True degrees (0..360)
	HDT            float64 `json:"hdt"`            // True heading degrees (0..360)
	MagVar         float64 `json:"magVar"`         // Magnetic variation (+ East, - West)
	Altitude       float64 `json:"altitude"`       // Meters MSL
	GeoidSep       float64 `json:"geoidSep"`       // Meters
	FixQuality     int     `json:"fixQuality"`     // 0=invalid, 1=GPS, 2=DGPS, 4=RTK
	FixType        int     `json:"fixType"`        // 1=no fix, 2=2D, 3=3D
	SatsUsed       int     `json:"satsUsed"`       // Active satellites (0..12)
	PDOP           float64 `json:"pdop"`           // Position DOP
	HDOP           float64 `json:"hdop"`           // Horizontal DOP
	VDOP           float64 `json:"vdop"`           // Vertical DOP
	SimulateMotion bool    `json:"simulateMotion"` // Advance lat/lon along COG/SOG on each tick
	EmitGGA        bool    `json:"emitGga"`
	EmitRMC        bool    `json:"emitRmc"`
	EmitGSA        bool    `json:"emitGsa"`
	EmitGSV        bool    `json:"emitGsv"`
	EmitVTG        bool    `json:"emitVtg"`
	EmitGLL        bool    `json:"emitGll"`
	EmitZDA        bool    `json:"emitZda"`
	EmitHDT        bool    `json:"emitHdt"`
}

func DefaultGPSState() GPSState {
	return GPSState{
		Talker:         "GP",
		HeadingTalker:  "HE",
		Lat:            31.230416,  // Shanghai outer Yangtze estuary approach
		Lon:            121.673701,
		SOG:            12.4,
		COG:            085.5,
		HDT:            086.0,
		MagVar:         -5.2,
		Altitude:       12.5,
		GeoidSep:       11.3,
		FixQuality:     1,
		FixType:        3,
		SatsUsed:       8,
		PDOP:           1.7,
		HDOP:           0.9,
		VDOP:           1.4,
		SimulateMotion: true,
		EmitGGA:        true,
		EmitRMC:        true,
		EmitGSA:        true,
		EmitGSV:        true,
		EmitVTG:        true,
		EmitGLL:        true,
		EmitZDA:        true,
		EmitHDT:        true,
	}
}

func (g *GPSState) normalize() {
	g.Talker = strings.ToUpper(strings.TrimSpace(g.Talker))
	if len(g.Talker) != 2 {
		g.Talker = "GP"
	}
	g.HeadingTalker = strings.ToUpper(strings.TrimSpace(g.HeadingTalker))
	if len(g.HeadingTalker) != 2 {
		g.HeadingTalker = "HE"
	}
	if g.Lat < -90 {
		g.Lat = -90
	} else if g.Lat > 90 {
		g.Lat = 90
	}
	if g.Lon < -180 {
		g.Lon = -180
	} else if g.Lon > 180 {
		g.Lon = 180
	}
	if g.SOG < 0 {
		g.SOG = 0
	} else if g.SOG > 102.2 {
		g.SOG = 102.2
	}
	g.COG = normalizeDeg(g.COG)
	g.HDT = normalizeDeg(g.HDT)
	if g.FixQuality < 0 || g.FixQuality > 8 {
		g.FixQuality = 1
	}
	if g.FixType < 1 || g.FixType > 3 {
		g.FixType = 3
	}
	if g.SatsUsed < 0 {
		g.SatsUsed = 0
	} else if g.SatsUsed > 12 {
		g.SatsUsed = 12
	}
	if g.HDOP < 0 {
		g.HDOP = 0
	}
	if g.PDOP < 0 {
		g.PDOP = 0
	}
	if g.VDOP < 0 {
		g.VDOP = 0
	}
}

func normalizeDeg(d float64) float64 {
	for d < 0 {
		d += 360
	}
	for d >= 360 {
		d -= 360
	}
	return d
}

// SatInfo describes one satellite in view (used by GSV and UI).
type SatInfo struct {
	PRN  int `json:"prn"`
	Elev int `json:"elev"` // 0..90 deg
	Azim int `json:"azim"` // 0..359 deg
	SNR  int `json:"snr"`  // 0..99 dB-Hz (-1 = not tracking)
}

// DefaultSatellites provides 8 representative GPS satellites for GSV/GSA generation.
func DefaultSatellites() []SatInfo {
	return []SatInfo{
		{PRN: 3, Elev: 62, Azim: 45, SNR: 44},
		{PRN: 8, Elev: 41, Azim: 118, SNR: 39},
		{PRN: 14, Elev: 28, Azim: 205, SNR: 36},
		{PRN: 16, Elev: 55, Azim: 290, SNR: 42},
		{PRN: 21, Elev: 19, Azim: 332, SNR: 31},
		{PRN: 23, Elev: 74, Azim: 160, SNR: 46},
		{PRN: 27, Elev: 35, Azim: 78, SNR: 38},
		{PRN: 31, Elev: 22, Azim: 248, SNR: 34},
	}
}

// AISVessel configures a virtual AIS target simulated by the server.
type AISVessel struct {
	MMSI           uint32  `json:"mmsi"`
	Class          string  `json:"class"`          // "A" (Type 1 + Type 5) | "B" (Type 18 + Type 24 A/B)
	OwnShip        bool    `json:"ownShip"`        // true -> !AIVDO, false -> !AIVDM
	Channel        string  `json:"channel"`        // "A" or "B"
	Name           string  `json:"name"`           // max 20 uppercase 6-bit chars
	Callsign       string  `json:"callsign"`       // max 7 uppercase 6-bit chars
	IMO            uint32  `json:"imo"`            // Class A IMO number
	ShipType       uint8   `json:"shipType"`       // 0..99
	NavStatus      uint8   `json:"navStatus"`      // Class A 0..15
	ROT            float64 `json:"rot"`            // deg/min (Class A)
	Lat            float64 `json:"lat"`            // Decimal degrees
	Lon            float64 `json:"lon"`            // Decimal degrees
	SOG            float64 `json:"sog"`            // Knots
	COG            float64 `json:"cog"`            // Degrees
	Heading        int     `json:"heading"`        // 0..359 or 511=N/A
	Accuracy       bool    `json:"accuracy"`       // true = DGPS <10m
	ToBow          uint16  `json:"toBow"`          // meters
	ToStern        uint16  `json:"toStern"`        // meters
	ToPort         uint8   `json:"toPort"`         // meters
	ToStarboard    uint8   `json:"toStarboard"`    // meters
	Draught        float64 `json:"draught"`        // meters (0.1 resolution)
	Dest           string  `json:"dest"`           // max 20 chars (Class A Type 5)
	VendorID       string  `json:"vendorId"`       // 3 chars (Class B Type 24B)
	Model          uint8   `json:"model"`          // 0..15 (Class B Type 24B)
	Serial         uint32  `json:"serial"`         // 0..1048575 (Class B Type 24B)
	Enabled        bool    `json:"enabled"`
	SimulateMotion bool    `json:"simulateMotion"`
}

func DefaultAISVessels() []AISVessel {
	return []AISVessel{
		{
			MMSI:           412345678,
			Class:          "A",
			OwnShip:        false,
			Channel:        "A",
			Name:           "PROTOSIM STAR",
			Callsign:       "BPS001",
			IMO:            9876543,
			ShipType:       70, // Cargo
			NavStatus:      0,  // Under way using engine
			ROT:            0,
			Lat:            31.245200,
			Lon:            121.698400,
			SOG:            14.2,
			COG:            112.3,
			Heading:        113,
			Accuracy:       true,
			ToBow:          140,
			ToStern:        40,
			ToPort:         14,
			ToStarboard:    14,
			Draught:        9.5,
			Dest:           "CNSHA",
			Enabled:        true,
			SimulateMotion: true,
		},
		{
			MMSI:           412987654,
			Class:          "A",
			OwnShip:        false,
			Channel:        "B",
			Name:           "ORIENTAL WAVE",
			Callsign:       "BOW002",
			IMO:            9123456,
			ShipType:       80, // Tanker
			NavStatus:      1,  // At anchor
			ROT:            0,
			Lat:            31.218500,
			Lon:            121.712800,
			SOG:            0.2,
			COG:            220.0,
			Heading:        215,
			Accuracy:       false,
			ToBow:          180,
			ToStern:        45,
			ToPort:         18,
			ToStarboard:    18,
			Draught:        12.1,
			Dest:           "CNTXG",
			Enabled:        true,
			SimulateMotion: false,
		},
		{
			MMSI:           412555123,
			Class:          "B",
			OwnShip:        false,
			Channel:        "A",
			Name:           "HARBOR PILOT",
			Callsign:       "BHP003",
			IMO:            0,
			ShipType:       50, // Pilot vessel
			NavStatus:      0,
			ROT:            0,
			Lat:            31.236900,
			Lon:            121.662100,
			SOG:            18.6,
			COG:            42.8,
			Heading:        44,
			Accuracy:       true,
			ToBow:          12,
			ToStern:        6,
			ToPort:         3,
			ToStarboard:    3,
			Draught:        2.4,
			Dest:           "",
			VendorID:       "PSI",
			Model:          1,
			Serial:         10203,
			Enabled:        true,
			SimulateMotion: true,
		},
	}
}

func (v *AISVessel) normalize() {
	if v.MMSI > 999999999 {
		v.MMSI = v.MMSI % 1000000000
	}
	v.Class = strings.ToUpper(strings.TrimSpace(v.Class))
	if v.Class != "B" {
		v.Class = "A"
	}
	v.Channel = strings.ToUpper(strings.TrimSpace(v.Channel))
	if v.Channel != "A" && v.Channel != "B" && v.Channel != "1" && v.Channel != "2" {
		v.Channel = "A"
	}
	v.Name = sanitizeSixbitInput(v.Name, 20)
	v.Callsign = sanitizeSixbitInput(v.Callsign, 7)
	v.Dest = sanitizeSixbitInput(v.Dest, 20)
	v.VendorID = sanitizeSixbitInput(v.VendorID, 3)
	if v.ShipType > 99 {
		v.ShipType = 0
	}
	if v.NavStatus > 15 {
		v.NavStatus = 15
	}
	if v.Lat < -90 {
		v.Lat = -90
	} else if v.Lat > 90 {
		v.Lat = 90
	}
	if v.Lon < -180 {
		v.Lon = -180
	} else if v.Lon > 180 {
		v.Lon = 180
	}
	if v.SOG < 0 {
		v.SOG = 0
	} else if v.SOG > 102.2 {
		v.SOG = 102.2
	}
	v.COG = normalizeDeg(v.COG)
	if v.Heading != 511 && (v.Heading < 0 || v.Heading > 359) {
		v.Heading = 511
	}
	if v.ToBow > 511 {
		v.ToBow = 511
	}
	if v.ToStern > 511 {
		v.ToStern = 511
	}
	if v.ToPort > 63 {
		v.ToPort = 63
	}
	if v.ToStarboard > 63 {
		v.ToStarboard = 63
	}
	if v.Draught < 0 {
		v.Draught = 0
	} else if v.Draught > 25.5 {
		v.Draught = 25.5
	}
	if v.Model > 15 {
		v.Model = 15
	}
	if v.Serial > 0xFFFFF {
		v.Serial = 0xFFFFF
	}
}

func cloneVessels(src []AISVessel) []AISVessel {
	out := make([]AISVessel, len(src))
	copy(out, src)
	return out
}

// ServerConfig configures the NMEA 0183 / AIS GPS & AIS Transmitter server.
type ServerConfig struct {
	core.SerialConfig
	Transport        string                `json:"transport"`        // "tcp" (default) | "udp" | "serial"
	Host             string                `json:"host"`             // TCP/UDP bind address
	Port             int                   `json:"port"`             // TCP/UDP port (default 10110)
	UDPTargetAddr    string                `json:"udpTargetAddr"`    // Optional fixed UDP broadcast/unicast target (e.g. "127.0.0.1:10111")
	AutoBroadcast    bool                  `json:"autoBroadcast"`    // Periodic NMEA/AIS emission
	IntervalMs       int                   `json:"intervalMs"`       // GPS emission interval (ms, min 200)
	StaticEveryTicks int                   `json:"staticEveryTicks"` // Emit Type 5 / 24 every N ticks (default 3)
	EmitAIS          bool                  `json:"emitAis"`          // Include !AIVDM/!AIVDO in periodic broadcast
	Governance       core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:     core.DefaultSerialConfig(4800, 8, "N", "1", 1000),
		Transport:        TransportTCP,
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		UDPTargetAddr:    "",
		AutoBroadcast:    true,
		IntervalMs:       1000,
		StaticEveryTicks: 3,
		EmitAIS:          true,
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TransportUDP:
		return TransportUDP
	case TransportSerial:
		return TransportSerial
	default:
		return TransportTCP
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 4800, 8, "N", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.UDPTargetAddr = strings.TrimSpace(c.UDPTargetAddr)
	if c.IntervalMs < 200 {
		c.IntervalMs = 1000
	} else if c.IntervalMs > 60000 {
		c.IntervalMs = 60000
	}
	if c.StaticEveryTicks < 1 {
		c.StaticEveryTicks = 3
	} else if c.StaticEveryTicks > 100 {
		c.StaticEveryTicks = 100
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ServerFileConfig is persisted in protocolSim/nmea-server.json.
type ServerFileConfig struct {
	Version    int          `json:"version"`
	Server     ServerConfig `json:"server"`
	GPS        GPSState     `json:"gps"`
	Satellites []SatInfo    `json:"satellites"`
	Vessels    []AISVessel  `json:"vessels"`
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version:    1,
		Server:     DefaultServerConfig(),
		GPS:        DefaultGPSState(),
		Satellites: DefaultSatellites(),
		Vessels:    DefaultAISVessels(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	fc.GPS.normalize()
	if len(fc.Satellites) == 0 {
		fc.Satellites = DefaultSatellites()
	}
	if fc.Vessels == nil {
		fc.Vessels = DefaultAISVessels()
	}
	for i := range fc.Vessels {
		fc.Vessels[i].normalize()
	}
}

// ClientConfig configures the NMEA 0183 / AIS Chartplotter receiver client.
type ClientConfig struct {
	core.SerialConfig
	Transport           string `json:"transport"`           // "tcp" (default) | "udp" | "serial"
	Host                string `json:"host"`                // TCP remote host or UDP local listen host
	Port                int    `json:"port"`                // TCP remote port or UDP local listen port
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`    // Dial timeout (ms)
	AutoReconnect       bool   `json:"autoReconnect"`       // TCP auto-reconnect (default true)
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"` // TCP reconnect interval (default 3000ms)
	StrictChecksum      bool   `json:"strictChecksum"`      // Ignore position updates from bad-checksum sentences (default true)
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:        core.DefaultSerialConfig(4800, 8, "N", "1", 1000),
		Transport:           TransportTCP,
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		ConnectTimeoutMs:    3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		StrictChecksum:      true,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 4800, 8, "N", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.ConnectTimeoutMs < 200 {
		c.ConnectTimeoutMs = 3000
	} else if c.ConnectTimeoutMs > 30000 {
		c.ConnectTimeoutMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// GPSFixView is the JSON-friendly live GPS fix shown by the client UI.
type GPSFixView struct {
	HasFix      bool      `json:"hasFix"`
	Valid       bool      `json:"valid"`
	Talker      string    `json:"talker"`
	UTCTime     string    `json:"utcTime"`
	UTCDate     string    `json:"utcDate"`
	Lat         float64   `json:"lat"`
	Lon         float64   `json:"lon"`
	SOG         float64   `json:"sog"`
	SpeedKmh    float64   `json:"speedKmh"`
	COG         float64   `json:"cog"`
	MagCourse   float64   `json:"magCourse"`
	HDT         float64   `json:"hdt"`
	MagVar      float64   `json:"magVar"`
	Altitude    float64   `json:"altitude"`
	GeoidSep    float64   `json:"geoidSep"`
	FixQuality  int       `json:"fixQuality"`
	FixQualName string    `json:"fixQualName"`
	FixType     int       `json:"fixType"`
	FixTypeName string    `json:"fixTypeName"`
	FAAMode     string    `json:"faaMode"`
	SatsUsed    int       `json:"satsUsed"`
	SatsInView  int       `json:"satsInView"`
	PDOP        float64   `json:"pdop"`
	HDOP        float64   `json:"hdop"`
	VDOP        float64   `json:"vdop"`
	ActivePRNs  []int     `json:"activePrns"`
	Satellites  []SatInfo `json:"satellites"`
	UpdatedAt   string    `json:"updatedAt"`
}

// AISVesselView is the merged live vessel row shown in the client AIS table.
type AISVesselView struct {
	MMSI           uint32   `json:"mmsi"`
	OwnShip        bool     `json:"ownShip"`
	Class          string   `json:"class"` // "A", "B", or ""
	Channel        string   `json:"channel"`
	Name           string   `json:"name"`
	Callsign       string   `json:"callsign"`
	IMO            uint32   `json:"imo"`
	ShipType       uint8    `json:"shipType"`
	ShipTypeName   string   `json:"shipTypeName"`
	NavStatus      uint8    `json:"navStatus"`
	NavStatusName  string   `json:"navStatusName"`
	HasPosition    bool     `json:"hasPosition"`
	Lat            float64  `json:"lat"`
	Lon            float64  `json:"lon"`
	SOG            float64  `json:"sog"`
	COG            float64  `json:"cog"`
	Heading        int      `json:"heading"`
	ROT            float64  `json:"rot"`
	Draught        float64  `json:"draught"`
	Dest           string   `json:"dest"`
	ETA            string   `json:"eta"`
	ToBow          uint16   `json:"toBow"`
	ToStern        uint16   `json:"toStern"`
	ToPort         uint8    `json:"toPort"`
	ToStarboard    uint8    `json:"toStarboard"`
	MothershipMMSI uint32   `json:"mothershipMmsi"`
	VendorID       string   `json:"vendorId"`
	MsgTypes       []int    `json:"msgTypes"`
	MsgCount       uint64   `json:"msgCount"`
	UpdatedAt      string   `json:"updatedAt"`
	LastRaw        string   `json:"lastRaw"`
}

// SentenceItem is a compact decoded sentence history record for the client UI.
type SentenceItem struct {
	Time       string `json:"time"`
	Direction  string `json:"direction"`
	Header     string `json:"header"`
	Summary    string `json:"summary"`
	Raw        string `json:"raw"`
	ChecksumOK bool   `json:"checksumOk"`
	IsError    bool   `json:"isError"`
}

// NavStatusName returns the bilingual label for an AIS Class A navigation status (0..15).
func NavStatusName(s uint8) string {
	switch s {
	case 0:
		return core.Tr("机动航行", "Under way using engine")
	case 1:
		return core.Tr("锚泊", "At anchor")
	case 2:
		return core.Tr("失控", "Not under command")
	case 3:
		return core.Tr("操纵受限", "Restricted manoeuverability")
	case 4:
		return core.Tr("吃水受限", "Constrained by draught")
	case 5:
		return core.Tr("系泊", "Moored")
	case 6:
		return core.Tr("搁浅", "Aground")
	case 7:
		return core.Tr("捕捞作业", "Engaged in fishing")
	case 8:
		return core.Tr("帆航", "Under way sailing")
	case 11:
		return core.Tr("拖带(尾)", "Towing astern")
	case 12:
		return core.Tr("顶推/旁拖", "Pushing ahead/alongside")
	case 14:
		return core.Tr("AIS-SART 报警", "AIS-SART active")
	default:
		return core.Tr("未定义", "Undefined")
	}
}

// ShipTypeName returns the bilingual category name for AIS Ship Type codes (0..99).
func ShipTypeName(t uint8) string {
	switch {
	case t == 0:
		return core.Tr("未知", "Not available")
	case t >= 20 && t <= 29:
		return core.Tr("地效翼船", "WIG")
	case t == 30:
		return core.Tr("渔船", "Fishing")
	case t == 31 || t == 32:
		return core.Tr("拖船/拖带", "Towing")
	case t == 33:
		return core.Tr("疏浚/水下作业", "Dredging/Underwater")
	case t == 34:
		return core.Tr("潜水作业", "Diving ops")
	case t == 35:
		return core.Tr("军用船", "Military ops")
	case t == 36:
		return core.Tr("帆船", "Sailing")
	case t == 37:
		return core.Tr("游艇", "Pleasure craft")
	case t >= 40 && t <= 49:
		return core.Tr("高速船", "High speed craft")
	case t == 50:
		return core.Tr("引航船", "Pilot vessel")
	case t == 51:
		return core.Tr("搜救船", "Search & rescue")
	case t == 52:
		return core.Tr("拖轮", "Tug")
	case t == 53:
		return core.Tr("港务船", "Port tender")
	case t == 55:
		return core.Tr("执法船", "Law enforcement")
	case t == 58:
		return core.Tr("医疗船", "Medical transport")
	case t >= 60 && t <= 69:
		return core.Tr("客船", "Passenger")
	case t >= 70 && t <= 79:
		return core.Tr("货船", "Cargo")
	case t >= 80 && t <= 89:
		return core.Tr("油轮/化学品船", "Tanker")
	case t >= 90 && t <= 99:
		return core.Tr("其他", "Other")
	default:
		return core.Tr("保留", "Reserved")
	}
}

// FixQualityName returns a bilingual GGA fix quality description.
func FixQualityName(q int) string {
	switch q {
	case 0:
		return core.Tr("无效定位", "Invalid")
	case 1:
		return core.Tr("GPS 单点定位", "GPS fix (SPS)")
	case 2:
		return core.Tr("DGPS 差分定位", "DGPS fix")
	case 3:
		return core.Tr("PPS 精密定位", "PPS fix")
	case 4:
		return core.Tr("RTK 固定解", "RTK Fixed")
	case 5:
		return core.Tr("RTK 浮点解", "RTK Float")
	case 6:
		return core.Tr("航位推算", "Estimated (DR)")
	case 7:
		return core.Tr("手动输入", "Manual input")
	case 8:
		return core.Tr("模拟模式", "Simulation")
	default:
		return core.Tr("未知", "Unknown")
	}
}

// FixTypeName returns a bilingual GSA fix type description.
func FixTypeName(ft int) string {
	switch ft {
	case 1:
		return core.Tr("无定位", "No fix")
	case 2:
		return core.Tr("2D 定位", "2D fix")
	case 3:
		return core.Tr("3D 定位", "3D fix")
	default:
		return core.Tr("未知", "Unknown")
	}
}

func nowStr() string {
	return time.Now().Format("15:04:05")
}
