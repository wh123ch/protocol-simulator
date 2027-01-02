package nmea

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// FormatLatNMEA converts signed decimal degrees to NMEA ddmm.mmmm + N/S hemisphere.
func FormatLatNMEA(lat float64) (coord, hemi string) {
	hemi = "N"
	if lat < 0 {
		hemi = "S"
		lat = -lat
	}
	deg := int(lat)
	min := (lat - float64(deg)) * 60.0
	if min >= 59.99995 {
		deg++
		min = 0
	}
	return fmt.Sprintf("%02d%07.4f", deg, min), hemi
}

// FormatLonNMEA converts signed decimal degrees to NMEA dddmm.mmmm + E/W hemisphere.
func FormatLonNMEA(lon float64) (coord, hemi string) {
	hemi = "E"
	if lon < 0 {
		hemi = "W"
		lon = -lon
	}
	deg := int(lon)
	min := (lon - float64(deg)) * 60.0
	if min >= 59.99995 {
		deg++
		min = 0
	}
	return fmt.Sprintf("%03d%07.4f", deg, min), hemi
}

// ParseCoordNMEA converts NMEA ddmm.mmmm / dddmm.mmmm + hemisphere into signed decimal degrees.
func ParseCoordNMEA(coord, hemi string, isLon bool) (float64, bool, error) {
	c := strings.TrimSpace(coord)
	h := strings.ToUpper(strings.TrimSpace(hemi))
	if c == "" || h == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseFloat(c, 64)
	if err != nil {
		return 0, false, fmt.Errorf(core.Tr("无效经纬度数值 %q", "Invalid coordinate value %q"), c)
	}
	deg := math.Floor(v / 100.0)
	min := v - deg*100.0
	if min < 0 || min >= 60.0 {
		return 0, false, fmt.Errorf(core.Tr("经纬度分钟越界 %q", "Coordinate minutes out of range %q"), c)
	}
	dec := deg + min/60.0
	maxDeg := 90.0
	if isLon {
		maxDeg = 180.0
		if h != "E" && h != "W" {
			return 0, false, fmt.Errorf(core.Tr("无效经度半球 %q", "Invalid longitude hemisphere %q"), h)
		}
		if h == "W" {
			dec = -dec
		}
	} else {
		if h != "N" && h != "S" {
			return 0, false, fmt.Errorf(core.Tr("无效纬度半球 %q", "Invalid latitude hemisphere %q"), h)
		}
		if h == "S" {
			dec = -dec
		}
	}
	if math.Abs(dec) > maxDeg+1e-9 {
		return 0, false, fmt.Errorf(core.Tr("经纬度超出有效范围: %.6f", "Coordinate out of bounds: %.6f"), dec)
	}
	return dec, true, nil
}

// FormatUTCTime formats t as hhmmss.ss (UTC).
func FormatUTCTime(t time.Time) string {
	u := t.UTC()
	return fmt.Sprintf("%02d%02d%02d.%02d", u.Hour(), u.Minute(), u.Second(), u.Nanosecond()/1e7)
}

// FormatUTCDate formats t as ddmmyy (UTC).
func FormatUTCDate(t time.Time) string {
	u := t.UTC()
	return fmt.Sprintf("%02d%02d%02d", u.Day(), int(u.Month()), u.Year()%100)
}

// FormatPrettyUTCTime converts hhmmss(.sss) to HH:MM:SS(.ss).
func FormatPrettyUTCTime(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 6 {
		return s
	}
	out := s[0:2] + ":" + s[2:4] + ":" + s[4:6]
	if len(s) > 6 {
		out += s[6:]
	}
	return out
}

// FormatPrettyUTCDate converts ddmmyy to YYYY-MM-DD (pivot 1980..2079).
func FormatPrettyUTCDate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) != 6 {
		return s
	}
	yy, err := strconv.Atoi(s[4:6])
	if err != nil {
		return s
	}
	year := 2000 + yy
	if yy >= 80 {
		year = 1900 + yy
	}
	return fmt.Sprintf("%04d-%s-%s", year, s[2:4], s[0:2])
}

func fieldAt(fields []string, idx int) string {
	if idx < 0 || idx >= len(fields) {
		return ""
	}
	return strings.TrimSpace(fields[idx])
}

func parseOptFloat(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseOptInt(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ---- GGA ----

type GGAData struct {
	Talker      string
	UTCTime     string
	Lat         float64
	HasLat      bool
	Lon         float64
	HasLon      bool
	FixQuality  int
	SatsUsed    int
	HDOP        float64
	Altitude    float64
	HasAlt      bool
	GeoidSep    float64
	HasGeoid    bool
	DGPSAge     string
	DGPSStation string
}

func EncodeGGA(d GGAData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "GP"
	}
	latStr, latH := "", ""
	if d.HasLat {
		latStr, latH = FormatLatNMEA(d.Lat)
	}
	lonStr, lonH := "", ""
	if d.HasLon {
		lonStr, lonH = FormatLonNMEA(d.Lon)
	}
	altStr, altU := "", ""
	if d.HasAlt {
		altStr, altU = fmt.Sprintf("%.1f", d.Altitude), "M"
	}
	geoStr, geoU := "", ""
	if d.HasGeoid {
		geoStr, geoU = fmt.Sprintf("%.1f", d.GeoidSep), "M"
	}
	body := fmt.Sprintf("%sGGA,%s,%s,%s,%s,%s,%d,%02d,%.1f,%s,%s,%s,%s,%s,%s",
		strings.ToUpper(talker), d.UTCTime, latStr, latH, lonStr, lonH,
		d.FixQuality, d.SatsUsed, d.HDOP, altStr, altU, geoStr, geoU, d.DGPSAge, d.DGPSStation)
	return WrapSentence('$', body)
}

func DecodeGGA(s *Sentence) (*GGAData, error) {
	if s == nil || len(s.Fields) < 10 {
		return nil, errors.New(core.Tr("GGA 字段数不足", "GGA sentence has too few fields"))
	}
	lat, hasLat, err := ParseCoordNMEA(fieldAt(s.Fields, 2), fieldAt(s.Fields, 3), false)
	if err != nil {
		return nil, err
	}
	lon, hasLon, err := ParseCoordNMEA(fieldAt(s.Fields, 4), fieldAt(s.Fields, 5), true)
	if err != nil {
		return nil, err
	}
	fq, _ := parseOptInt(fieldAt(s.Fields, 6))
	sats, _ := parseOptInt(fieldAt(s.Fields, 7))
	hdop, _ := parseOptFloat(fieldAt(s.Fields, 8))
	alt, hasAlt := parseOptFloat(fieldAt(s.Fields, 9))
	geo, hasGeo := parseOptFloat(fieldAt(s.Fields, 11))
	return &GGAData{
		Talker:      s.Talker,
		UTCTime:     fieldAt(s.Fields, 1),
		Lat:         lat,
		HasLat:      hasLat,
		Lon:         lon,
		HasLon:      hasLon,
		FixQuality:  fq,
		SatsUsed:    sats,
		HDOP:        hdop,
		Altitude:    alt,
		HasAlt:      hasAlt,
		GeoidSep:    geo,
		HasGeoid:    hasGeo,
		DGPSAge:     fieldAt(s.Fields, 13),
		DGPSStation: fieldAt(s.Fields, 14),
	}, nil
}

// ---- RMC ----

type RMCData struct {
	Talker    string
	UTCTime   string
	Status    string // "A" valid, "V" warning
	Lat       float64
	HasLat    bool
	Lon       float64
	HasLon    bool
	SOG       float64
	HasSOG    bool
	COG       float64
	HasCOG    bool
	UTCDate   string // ddmmyy
	MagVar    float64
	HasMagVar bool
	FAAMode   string // optional NMEA 2.3+
	NavStatus string // optional NMEA 4.1+
}

func EncodeRMC(d RMCData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "GP"
	}
	status := strings.ToUpper(d.Status)
	if status != "V" {
		status = "A"
	}
	latStr, latH := "", ""
	if d.HasLat {
		latStr, latH = FormatLatNMEA(d.Lat)
	}
	lonStr, lonH := "", ""
	if d.HasLon {
		lonStr, lonH = FormatLonNMEA(d.Lon)
	}
	sogStr := ""
	if d.HasSOG {
		sogStr = fmt.Sprintf("%.1f", d.SOG)
	}
	cogStr := ""
	if d.HasCOG {
		cogStr = fmt.Sprintf("%.1f", normalizeDeg(d.COG))
	}
	mvStr, mvH := "", ""
	if d.HasMagVar {
		mv := d.MagVar
		mvH = "E"
		if mv < 0 {
			mvH = "W"
			mv = -mv
		}
		mvStr = fmt.Sprintf("%.1f", mv)
	}
	faa := strings.ToUpper(strings.TrimSpace(d.FAAMode))
	if faa == "" {
		faa = "A"
	}
	body := fmt.Sprintf("%sRMC,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s",
		strings.ToUpper(talker), d.UTCTime, status, latStr, latH, lonStr, lonH,
		sogStr, cogStr, d.UTCDate, mvStr, mvH, faa)
	if d.NavStatus != "" {
		body += "," + strings.ToUpper(strings.TrimSpace(d.NavStatus))
	}
	return WrapSentence('$', body)
}

func DecodeRMC(s *Sentence) (*RMCData, error) {
	if s == nil || len(s.Fields) < 10 {
		return nil, errors.New(core.Tr("RMC 字段数不足", "RMC sentence has too few fields"))
	}
	lat, hasLat, err := ParseCoordNMEA(fieldAt(s.Fields, 3), fieldAt(s.Fields, 4), false)
	if err != nil {
		return nil, err
	}
	lon, hasLon, err := ParseCoordNMEA(fieldAt(s.Fields, 5), fieldAt(s.Fields, 6), true)
	if err != nil {
		return nil, err
	}
	sog, hasSOG := parseOptFloat(fieldAt(s.Fields, 7))
	cog, hasCOG := parseOptFloat(fieldAt(s.Fields, 8))
	mv, hasMV := parseOptFloat(fieldAt(s.Fields, 10))
	if hasMV && strings.EqualFold(fieldAt(s.Fields, 11), "W") {
		mv = -mv
	}
	return &RMCData{
		Talker:    s.Talker,
		UTCTime:   fieldAt(s.Fields, 1),
		Status:    strings.ToUpper(fieldAt(s.Fields, 2)),
		Lat:       lat,
		HasLat:    hasLat,
		Lon:       lon,
		HasLon:    hasLon,
		SOG:       sog,
		HasSOG:    hasSOG,
		COG:       cog,
		HasCOG:    hasCOG,
		UTCDate:   fieldAt(s.Fields, 9),
		MagVar:    mv,
		HasMagVar: hasMV,
		FAAMode:   strings.ToUpper(fieldAt(s.Fields, 12)),
		NavStatus: strings.ToUpper(fieldAt(s.Fields, 13)),
	}, nil
}

// ---- GSA ----

type GSAData struct {
	Talker   string
	ModeSel  string // "A" auto, "M" manual
	FixType  int    // 1=no fix, 2=2D, 3=3D
	PRNs     []int  // up to 12 active PRNs
	PDOP     float64
	HDOP     float64
	VDOP     float64
	SystemID string // optional NMEA 4.10+
}

func EncodeGSA(d GSAData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "GP"
	}
	modeSel := strings.ToUpper(d.ModeSel)
	if modeSel != "M" {
		modeSel = "A"
	}
	prnFields := make([]string, 12)
	for i := 0; i < 12 && i < len(d.PRNs); i++ {
		if d.PRNs[i] > 0 {
			prnFields[i] = fmt.Sprintf("%02d", d.PRNs[i])
		}
	}
	body := fmt.Sprintf("%sGSA,%s,%d,%s,%.1f,%.1f,%.1f",
		strings.ToUpper(talker), modeSel, d.FixType, strings.Join(prnFields, ","), d.PDOP, d.HDOP, d.VDOP)
	if d.SystemID != "" {
		body += "," + strings.TrimSpace(d.SystemID)
	}
	return WrapSentence('$', body)
}

func DecodeGSA(s *Sentence) (*GSAData, error) {
	if s == nil || len(s.Fields) < 18 {
		return nil, errors.New(core.Tr("GSA 字段数不足", "GSA sentence has too few fields"))
	}
	ft, _ := parseOptInt(fieldAt(s.Fields, 2))
	prns := make([]int, 0, 12)
	dopStart := len(s.Fields) - 3
	sysID := ""
	// Support optional NMEA 4.10 SystemID at index 18 (19 fields total) and variable PRN counts.
	if len(s.Fields) >= 19 && fieldAt(s.Fields, len(s.Fields)-1) != "" && len(fieldAt(s.Fields, len(s.Fields)-1)) <= 2 {
		if !strings.Contains(fieldAt(s.Fields, len(s.Fields)-1), ".") {
			sysID = fieldAt(s.Fields, len(s.Fields)-1)
			dopStart = len(s.Fields) - 4
		}
	}
	for i := 3; i < dopStart; i++ {
		if p, ok := parseOptInt(fieldAt(s.Fields, i)); ok && p > 0 {
			prns = append(prns, p)
		}
	}
	pdop, _ := parseOptFloat(fieldAt(s.Fields, dopStart))
	hdop, _ := parseOptFloat(fieldAt(s.Fields, dopStart+1))
	vdop, _ := parseOptFloat(fieldAt(s.Fields, dopStart+2))
	return &GSAData{
		Talker:   s.Talker,
		ModeSel:  strings.ToUpper(fieldAt(s.Fields, 1)),
		FixType:  ft,
		PRNs:     prns,
		PDOP:     pdop,
		HDOP:     hdop,
		VDOP:     vdop,
		SystemID: sysID,
	}, nil
}

// ---- GSV ----

type GSVData struct {
	Talker         string
	TotalSentences int
	SentenceNum    int
	SatsInView     int
	Sats           []SatInfo
	SignalID       string // optional NMEA 4.10+
}

// EncodeGSVSentences splits sats into chunks of up to 4 satellites per GSV sentence.
func EncodeGSVSentences(talker string, sats []SatInfo) []string {
	if len(talker) != 2 {
		talker = "GP"
	}
	talker = strings.ToUpper(talker)
	if len(sats) == 0 {
		return []string{WrapSentence('$', fmt.Sprintf("%sGSV,1,1,00", talker))}
	}
	total := (len(sats) + 3) / 4
	out := make([]string, 0, total)
	for i := 0; i < total; i++ {
		start := i * 4
		end := start + 4
		if end > len(sats) {
			end = len(sats)
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%sGSV,%d,%d,%02d", talker, total, i+1, len(sats))
		for _, sat := range sats[start:end] {
			snr := ""
			if sat.SNR >= 0 {
				snr = fmt.Sprintf("%02d", sat.SNR)
			}
			fmt.Fprintf(&sb, ",%02d,%02d,%03d,%s", sat.PRN, sat.Elev, sat.Azim, snr)
		}
		out = append(out, WrapSentence('$', sb.String()))
	}
	return out
}

func DecodeGSV(s *Sentence) (*GSVData, error) {
	if s == nil || len(s.Fields) < 4 {
		return nil, errors.New(core.Tr("GSV 字段数不足", "GSV sentence has too few fields"))
	}
	total, _ := parseOptInt(fieldAt(s.Fields, 1))
	num, _ := parseOptInt(fieldAt(s.Fields, 2))
	inView, _ := parseOptInt(fieldAt(s.Fields, 3))
	sigID := ""
	satEnd := len(s.Fields)
	if (satEnd-4)%4 == 1 {
		sigID = fieldAt(s.Fields, satEnd-1)
		satEnd--
	}
	var sats []SatInfo
	for i := 4; i+3 < satEnd; i += 4 {
		prn, ok := parseOptInt(fieldAt(s.Fields, i))
		if !ok || prn <= 0 {
			continue
		}
		elev, _ := parseOptInt(fieldAt(s.Fields, i+1))
		azim, _ := parseOptInt(fieldAt(s.Fields, i+2))
		snr, okSNR := parseOptInt(fieldAt(s.Fields, i+3))
		if !okSNR {
			snr = -1
		}
		sats = append(sats, SatInfo{PRN: prn, Elev: elev, Azim: azim, SNR: snr})
	}
	return &GSVData{
		Talker:         s.Talker,
		TotalSentences: total,
		SentenceNum:    num,
		SatsInView:     inView,
		Sats:           sats,
		SignalID:       sigID,
	}, nil
}

// ---- VTG ----

type VTGData struct {
	Talker      string
	TrueTrack   float64
	HasTrue     bool
	MagTrack    float64
	HasMag      bool
	SpeedKnots  float64
	HasKnots    bool
	SpeedKmh    float64
	HasKmh      bool
	FAAMode     string
}

func EncodeVTG(d VTGData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "GP"
	}
	tStr, mStr, nStr, kStr := "", "", "", ""
	if d.HasTrue {
		tStr = fmt.Sprintf("%.1f", normalizeDeg(d.TrueTrack))
	}
	if d.HasMag {
		mStr = fmt.Sprintf("%.1f", normalizeDeg(d.MagTrack))
	}
	if d.HasKnots {
		nStr = fmt.Sprintf("%.1f", d.SpeedKnots)
	}
	if d.HasKmh {
		kStr = fmt.Sprintf("%.1f", d.SpeedKmh)
	}
	faa := strings.ToUpper(strings.TrimSpace(d.FAAMode))
	if faa == "" {
		faa = "A"
	}
	body := fmt.Sprintf("%sVTG,%s,T,%s,M,%s,N,%s,K,%s",
		strings.ToUpper(talker), tStr, mStr, nStr, kStr, faa)
	return WrapSentence('$', body)
}

func DecodeVTG(s *Sentence) (*VTGData, error) {
	if s == nil || len(s.Fields) < 9 {
		return nil, errors.New(core.Tr("VTG 字段数不足", "VTG sentence has too few fields"))
	}
	tt, hasT := parseOptFloat(fieldAt(s.Fields, 1))
	mt, hasM := parseOptFloat(fieldAt(s.Fields, 3))
	kn, hasN := parseOptFloat(fieldAt(s.Fields, 5))
	kmh, hasK := parseOptFloat(fieldAt(s.Fields, 7))
	return &VTGData{
		Talker:     s.Talker,
		TrueTrack:  tt,
		HasTrue:    hasT,
		MagTrack:   mt,
		HasMag:     hasM,
		SpeedKnots: kn,
		HasKnots:   hasN,
		SpeedKmh:   kmh,
		HasKmh:     hasK,
		FAAMode:    strings.ToUpper(fieldAt(s.Fields, 9)),
	}, nil
}

// ---- GLL ----

type GLLData struct {
	Talker  string
	Lat     float64
	HasLat  bool
	Lon     float64
	HasLon  bool
	UTCTime string
	Status  string // "A" or "V"
	FAAMode string
}

func EncodeGLL(d GLLData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "GP"
	}
	latStr, latH := "", ""
	if d.HasLat {
		latStr, latH = FormatLatNMEA(d.Lat)
	}
	lonStr, lonH := "", ""
	if d.HasLon {
		lonStr, lonH = FormatLonNMEA(d.Lon)
	}
	status := strings.ToUpper(d.Status)
	if status != "V" {
		status = "A"
	}
	faa := strings.ToUpper(strings.TrimSpace(d.FAAMode))
	if faa == "" {
		faa = "A"
	}
	body := fmt.Sprintf("%sGLL,%s,%s,%s,%s,%s,%s,%s",
		strings.ToUpper(talker), latStr, latH, lonStr, lonH, d.UTCTime, status, faa)
	return WrapSentence('$', body)
}

func DecodeGLL(s *Sentence) (*GLLData, error) {
	if s == nil || len(s.Fields) < 7 {
		return nil, errors.New(core.Tr("GLL 字段数不足", "GLL sentence has too few fields"))
	}
	lat, hasLat, err := ParseCoordNMEA(fieldAt(s.Fields, 1), fieldAt(s.Fields, 2), false)
	if err != nil {
		return nil, err
	}
	lon, hasLon, err := ParseCoordNMEA(fieldAt(s.Fields, 3), fieldAt(s.Fields, 4), true)
	if err != nil {
		return nil, err
	}
	return &GLLData{
		Talker:  s.Talker,
		Lat:     lat,
		HasLat:  hasLat,
		Lon:     lon,
		HasLon:  hasLon,
		UTCTime: fieldAt(s.Fields, 5),
		Status:  strings.ToUpper(fieldAt(s.Fields, 6)),
		FAAMode: strings.ToUpper(fieldAt(s.Fields, 7)),
	}, nil
}

// ---- ZDA ----

type ZDAData struct {
	Talker        string
	UTCTime       string
	Day           int
	Month         int
	Year          int
	LocalZoneHour int
	LocalZoneMin  int
}

func EncodeZDA(d ZDAData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "GP"
	}
	body := fmt.Sprintf("%sZDA,%s,%02d,%02d,%04d,%02d,%02d",
		strings.ToUpper(talker), d.UTCTime, d.Day, d.Month, d.Year, d.LocalZoneHour, d.LocalZoneMin)
	return WrapSentence('$', body)
}

func DecodeZDA(s *Sentence) (*ZDAData, error) {
	if s == nil || len(s.Fields) < 5 {
		return nil, errors.New(core.Tr("ZDA 字段数不足", "ZDA sentence has too few fields"))
	}
	day, _ := parseOptInt(fieldAt(s.Fields, 2))
	mon, _ := parseOptInt(fieldAt(s.Fields, 3))
	year, _ := parseOptInt(fieldAt(s.Fields, 4))
	zh, _ := parseOptInt(fieldAt(s.Fields, 5))
	zm, _ := parseOptInt(fieldAt(s.Fields, 6))
	return &ZDAData{
		Talker:        s.Talker,
		UTCTime:       fieldAt(s.Fields, 1),
		Day:           day,
		Month:         mon,
		Year:          year,
		LocalZoneHour: zh,
		LocalZoneMin:  zm,
	}, nil
}

// ---- HDT ----

type HDTData struct {
	Talker  string
	Heading float64
	Valid   bool
}

func EncodeHDT(d HDTData) string {
	talker := d.Talker
	if len(talker) != 2 {
		talker = "HE"
	}
	hStr := ""
	if d.Valid {
		hStr = fmt.Sprintf("%.1f", normalizeDeg(d.Heading))
	}
	body := fmt.Sprintf("%sHDT,%s,T", strings.ToUpper(talker), hStr)
	return WrapSentence('$', body)
}

func DecodeHDT(s *Sentence) (*HDTData, error) {
	if s == nil || len(s.Fields) < 3 {
		return nil, errors.New(core.Tr("HDT 字段数不足", "HDT sentence has too few fields"))
	}
	h, ok := parseOptFloat(fieldAt(s.Fields, 1))
	if ok && (h < 0 || h > 360) {
		return nil, fmt.Errorf(core.Tr("真航向越界: %.2f", "True heading out of range: %.2f"), h)
	}
	return &HDTData{
		Talker:  s.Talker,
		Heading: h,
		Valid:   ok,
	}, nil
}

// BuildGPSBurst generates all enabled NMEA 0183 sentences for one epoch.
func BuildGPSBurst(g GPSState, sats []SatInfo, now time.Time) []string {
	u := now.UTC()
	utcTime := FormatUTCTime(u)
	utcDate := FormatUTCDate(u)
	hasFix := g.FixQuality > 0
	status := "A"
	faa := "A"
	if !hasFix {
		status = "V"
		faa = "N"
	} else if g.FixQuality == 2 {
		faa = "D"
	}
	magCourse := normalizeDeg(g.COG - g.MagVar)
	kmh := g.SOG * 1.852

	var out []string
	if g.EmitGGA {
		out = append(out, EncodeGGA(GGAData{
			Talker: g.Talker, UTCTime: utcTime,
			Lat: g.Lat, HasLat: hasFix, Lon: g.Lon, HasLon: hasFix,
			FixQuality: g.FixQuality, SatsUsed: g.SatsUsed, HDOP: g.HDOP,
			Altitude: g.Altitude, HasAlt: hasFix, GeoidSep: g.GeoidSep, HasGeoid: hasFix,
		}))
	}
	if g.EmitRMC {
		out = append(out, EncodeRMC(RMCData{
			Talker: g.Talker, UTCTime: utcTime, Status: status,
			Lat: g.Lat, HasLat: hasFix, Lon: g.Lon, HasLon: hasFix,
			SOG: g.SOG, HasSOG: hasFix, COG: g.COG, HasCOG: hasFix,
			UTCDate: utcDate, MagVar: g.MagVar, HasMagVar: true, FAAMode: faa,
		}))
	}
	if g.EmitGSA {
		prns := make([]int, 0, len(sats))
		for i := 0; i < len(sats) && i < g.SatsUsed && i < 12; i++ {
			prns = append(prns, sats[i].PRN)
		}
		out = append(out, EncodeGSA(GSAData{
			Talker: g.Talker, ModeSel: "A", FixType: g.FixType,
			PRNs: prns, PDOP: g.PDOP, HDOP: g.HDOP, VDOP: g.VDOP,
		}))
	}
	if g.EmitGSV {
		out = append(out, EncodeGSVSentences(g.Talker, sats)...)
	}
	if g.EmitVTG {
		out = append(out, EncodeVTG(VTGData{
			Talker: g.Talker, TrueTrack: g.COG, HasTrue: hasFix,
			MagTrack: magCourse, HasMag: hasFix, SpeedKnots: g.SOG, HasKnots: hasFix,
			SpeedKmh: kmh, HasKmh: hasFix, FAAMode: faa,
		}))
	}
	if g.EmitGLL {
		out = append(out, EncodeGLL(GLLData{
			Talker: g.Talker, Lat: g.Lat, HasLat: hasFix, Lon: g.Lon, HasLon: hasFix,
			UTCTime: utcTime, Status: status, FAAMode: faa,
		}))
	}
	if g.EmitZDA {
		out = append(out, EncodeZDA(ZDAData{
			Talker: g.Talker, UTCTime: utcTime,
			Day: u.Day(), Month: int(u.Month()), Year: u.Year(),
			LocalZoneHour: 0, LocalZoneMin: 0,
		}))
	}
	if g.EmitHDT {
		out = append(out, EncodeHDT(HDTData{
			Talker: g.HeadingTalker, Heading: g.HDT, Valid: hasFix,
		}))
	}
	return out
}
