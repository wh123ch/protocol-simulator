package nmea

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeSentenceFields builds localized summary, FC badge, and guaranteed non-empty
// FieldDetail list for every TX / RX NMEA 0183 or AIS sentence (including fragments,
// checksum mismatches, oversized lines, and raw malformed bytes).
func DescribeSentenceFields(raw []byte, s *Sentence, aisMsg *AISMessage, reasmNote string, parseErr error) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	rawText := strings.TrimRight(string(raw), "\r\n")
	if len(raw) == 0 {
		return core.Tr("空 NMEA 语句 (0B)", "Empty NMEA sentence (0B)"), "ERR", []core.FieldDetail{
			{Name: "NMEA.Error", Raw: "", Value: core.Tr("0 字节空语句", "0-byte empty sentence")},
		}, true
	}

	if s == nil {
		var err error
		s, err = ParseSentence(raw)
		if parseErr == nil {
			parseErr = err
		}
	}
	if s == nil {
		return core.Tr("无法解析的 NMEA 数据: ", "Unparseable NMEA data: ") + rawText, "ERR", []core.FieldDetail{
			{Name: "NMEA.Raw", Raw: rawText, Value: fmt.Sprintf(core.Tr("%d 字节", "%d byte(s)"), len(raw))},
			{Name: "NMEA.Error", Raw: "BAD", Value: errString(parseErr)},
		}, true
	}

	prefixDesc := core.Tr("参数语句 ($)", "Parametric ($)")
	if s.Prefix == '!' {
		prefixDesc = core.Tr("封装语句 (!)", "Encapsulation (!)")
	}
	fields = []core.FieldDetail{
		{Name: "NMEA.Prefix", Raw: string(s.Prefix), Value: prefixDesc},
		{Name: "NMEA.Header", Raw: s.Header, Value: fmt.Sprintf(core.Tr("Talker=%s Type=%s", "Talker=%s Type=%s"), s.Talker, s.Type)},
		{Name: "NMEA.Length", Raw: fmt.Sprintf("%dB", s.RawLen), Value: boolText(s.LenExceeded, core.Tr("超过 82B NMEA 规范上限", "Exceeds 82B NMEA limit"), core.Tr("符合 <=82B 规范", "Within <=82B limit"))},
	}

	csVal := core.Tr("校验通过", "Checksum OK")
	if !s.HasChecksum {
		csVal = fmt.Sprintf(core.Tr("缺少校验和 (期望 *%s)", "Missing checksum (expected *%s)"), s.CalcChecksum)
	} else if !s.ChecksumOK {
		csVal = fmt.Sprintf(core.Tr("校验失败 (收到 *%s / 期望 *%s)", "Mismatch (got *%s / expected *%s)"), s.GotChecksum, s.CalcChecksum)
	}
	fields = append(fields, core.FieldDetail{
		Name:  "NMEA.Checksum",
		Raw:   boolText(s.HasChecksum, "*"+s.GotChecksum, "(none)"),
		Value: csVal,
	})

	fc = s.Type
	if fc == "" {
		fc = s.Header
	}
	if parseErr != nil || !s.ChecksumOK {
		isErr = true
	}

	switch s.Type {
	case "GGA":
		if g, err := DecodeGGA(s); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "GGA.UTC", Raw: g.UTCTime, Value: FormatPrettyUTCTime(g.UTCTime)},
				core.FieldDetail{Name: "GGA.Lat", Raw: fieldAt(s.Fields, 2) + "," + fieldAt(s.Fields, 3), Value: fmtCoord(g.Lat, g.HasLat)},
				core.FieldDetail{Name: "GGA.Lon", Raw: fieldAt(s.Fields, 4) + "," + fieldAt(s.Fields, 5), Value: fmtCoord(g.Lon, g.HasLon)},
				core.FieldDetail{Name: "GGA.Quality", Raw: fmt.Sprintf("%d", g.FixQuality), Value: FixQualityName(g.FixQuality)},
				core.FieldDetail{Name: "GGA.Sats", Raw: fmt.Sprintf("%d", g.SatsUsed), Value: fmt.Sprintf(core.Tr("%d 颗定位卫星", "%d satellite(s)"), g.SatsUsed)},
				core.FieldDetail{Name: "GGA.HDOP", Raw: fmt.Sprintf("%.1f", g.HDOP), Value: fmt.Sprintf("%.1f", g.HDOP)},
				core.FieldDetail{Name: "GGA.Alt", Raw: fmtOpt(g.Altitude, g.HasAlt, "m"), Value: fmtOpt(g.Altitude, g.HasAlt, "m MSL")},
			)
			summary = fmt.Sprintf("$%s %s %s Q=%d Sats=%d Alt=%s", s.Header, fmtCoord(g.Lat, g.HasLat), fmtCoord(g.Lon, g.HasLon), g.FixQuality, g.SatsUsed, fmtOpt(g.Altitude, g.HasAlt, "m"))
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "RMC":
		if r, err := DecodeRMC(s); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "RMC.UTC", Raw: r.UTCTime, Value: FormatPrettyUTCTime(r.UTCTime)},
				core.FieldDetail{Name: "RMC.Status", Raw: r.Status, Value: boolText(r.Status == "A", core.Tr("有效 (A)", "Active (A)"), core.Tr("警告/无效 (V)", "Void (V)"))},
				core.FieldDetail{Name: "RMC.Lat", Raw: fieldAt(s.Fields, 3) + "," + fieldAt(s.Fields, 4), Value: fmtCoord(r.Lat, r.HasLat)},
				core.FieldDetail{Name: "RMC.Lon", Raw: fieldAt(s.Fields, 5) + "," + fieldAt(s.Fields, 6), Value: fmtCoord(r.Lon, r.HasLon)},
				core.FieldDetail{Name: "RMC.SOG", Raw: fmtOpt(r.SOG, r.HasSOG, "kt"), Value: fmtOpt(r.SOG, r.HasSOG, "knots")},
				core.FieldDetail{Name: "RMC.COG", Raw: fmtOpt(r.COG, r.HasCOG, "°"), Value: fmtOpt(r.COG, r.HasCOG, "°T")},
				core.FieldDetail{Name: "RMC.Date", Raw: r.UTCDate, Value: FormatPrettyUTCDate(r.UTCDate)},
			)
			summary = fmt.Sprintf("$%s [%s] %s %s SOG=%s COG=%s", s.Header, r.Status, fmtCoord(r.Lat, r.HasLat), fmtCoord(r.Lon, r.HasLon), fmtOpt(r.SOG, r.HasSOG, "kt"), fmtOpt(r.COG, r.HasCOG, "°"))
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "GSA":
		if g, err := DecodeGSA(s); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "GSA.Mode", Raw: g.ModeSel, Value: boolText(g.ModeSel == "A", core.Tr("自动 (A)", "Auto (A)"), core.Tr("手动 (M)", "Manual (M)"))},
				core.FieldDetail{Name: "GSA.FixType", Raw: fmt.Sprintf("%d", g.FixType), Value: FixTypeName(g.FixType)},
				core.FieldDetail{Name: "GSA.PRNs", Raw: fmtInts(g.PRNs), Value: fmt.Sprintf(core.Tr("参与解算 %d 颗", "%d active PRN(s)"), len(g.PRNs))},
				core.FieldDetail{Name: "GSA.DOP", Raw: fmt.Sprintf("%.1f/%.1f/%.1f", g.PDOP, g.HDOP, g.VDOP), Value: fmt.Sprintf("PDOP=%.1f HDOP=%.1f VDOP=%.1f", g.PDOP, g.HDOP, g.VDOP)},
			)
			summary = fmt.Sprintf("$%s %s PRNs=%d PDOP=%.1f HDOP=%.1f VDOP=%.1f", s.Header, FixTypeName(g.FixType), len(g.PRNs), g.PDOP, g.HDOP, g.VDOP)
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "GSV":
		if g, err := DecodeGSV(s); err == nil {
			var parts []string
			for _, sat := range g.Sats {
				parts = append(parts, fmt.Sprintf("PRN%02d(%d°/%d°/%ddB)", sat.PRN, sat.Elev, sat.Azim, sat.SNR))
			}
			fields = append(fields,
				core.FieldDetail{Name: "GSV.Part", Raw: fmt.Sprintf("%d/%d", g.SentenceNum, g.TotalSentences), Value: fmt.Sprintf(core.Tr("第 %d 条/共 %d 条", "Part %d of %d"), g.SentenceNum, g.TotalSentences)},
				core.FieldDetail{Name: "GSV.InView", Raw: fmt.Sprintf("%d", g.SatsInView), Value: fmt.Sprintf(core.Tr("可见 %d 颗卫星", "%d satellites in view"), g.SatsInView)},
				core.FieldDetail{Name: "GSV.Sats", Raw: fmt.Sprintf("%d", len(g.Sats)), Value: strings.Join(parts, ", ")},
			)
			summary = fmt.Sprintf("$%s %d/%d InView=%d (%d sats)", s.Header, g.SentenceNum, g.TotalSentences, g.SatsInView, len(g.Sats))
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "VTG":
		if v, err := DecodeVTG(s); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "VTG.TrueTrack", Raw: fmtOpt(v.TrueTrack, v.HasTrue, "°T"), Value: fmtOpt(v.TrueTrack, v.HasTrue, "°")},
				core.FieldDetail{Name: "VTG.MagTrack", Raw: fmtOpt(v.MagTrack, v.HasMag, "°M"), Value: fmtOpt(v.MagTrack, v.HasMag, "°")},
				core.FieldDetail{Name: "VTG.SpeedKt", Raw: fmtOpt(v.SpeedKnots, v.HasKnots, "N"), Value: fmtOpt(v.SpeedKnots, v.HasKnots, "knots")},
				core.FieldDetail{Name: "VTG.SpeedKmh", Raw: fmtOpt(v.SpeedKmh, v.HasKmh, "K"), Value: fmtOpt(v.SpeedKmh, v.HasKmh, "km/h")},
			)
			summary = fmt.Sprintf("$%s COG=%s SOG=%s (%s)", s.Header, fmtOpt(v.TrueTrack, v.HasTrue, "°T"), fmtOpt(v.SpeedKnots, v.HasKnots, "kt"), fmtOpt(v.SpeedKmh, v.HasKmh, "km/h"))
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "GLL":
		if g, err := DecodeGLL(s); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "GLL.Lat", Raw: fieldAt(s.Fields, 1) + "," + fieldAt(s.Fields, 2), Value: fmtCoord(g.Lat, g.HasLat)},
				core.FieldDetail{Name: "GLL.Lon", Raw: fieldAt(s.Fields, 3) + "," + fieldAt(s.Fields, 4), Value: fmtCoord(g.Lon, g.HasLon)},
				core.FieldDetail{Name: "GLL.UTC", Raw: g.UTCTime, Value: FormatPrettyUTCTime(g.UTCTime)},
				core.FieldDetail{Name: "GLL.Status", Raw: g.Status, Value: boolText(g.Status == "A", core.Tr("有效 (A)", "Active (A)"), core.Tr("无效 (V)", "Void (V)"))},
			)
			summary = fmt.Sprintf("$%s [%s] %s %s", s.Header, g.Status, fmtCoord(g.Lat, g.HasLat), fmtCoord(g.Lon, g.HasLon))
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "ZDA":
		if z, err := DecodeZDA(s); err == nil {
			dt := fmt.Sprintf("%04d-%02d-%02d %s UTC", z.Year, z.Month, z.Day, FormatPrettyUTCTime(z.UTCTime))
			fields = append(fields,
				core.FieldDetail{Name: "ZDA.UTC", Raw: z.UTCTime, Value: FormatPrettyUTCTime(z.UTCTime)},
				core.FieldDetail{Name: "ZDA.Date", Raw: fmt.Sprintf("%02d/%02d/%04d", z.Day, z.Month, z.Year), Value: dt},
				core.FieldDetail{Name: "ZDA.Zone", Raw: fmt.Sprintf("%+03d:%02d", z.LocalZoneHour, z.LocalZoneMin), Value: core.Tr("本地时区偏移", "Local zone offset")},
			)
			summary = fmt.Sprintf("$%s %s", s.Header, dt)
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "HDT":
		if h, err := DecodeHDT(s); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "HDT.Heading", Raw: fmtOpt(h.Heading, h.Valid, "°T"), Value: core.Tr("真航向 (True)", "True Heading")},
			)
			summary = fmt.Sprintf("$%s HDT=%s", s.Header, fmtOpt(h.Heading, h.Valid, "°T"))
		} else {
			summary = fmt.Sprintf("$%s %s", s.Header, err.Error())
			isErr = true
		}

	case "VDM", "VDO":
		fc = s.Type
		fragInfo := fmt.Sprintf("%s/%s", fieldAt(s.Fields, 2), fieldAt(s.Fields, 1))
		seqID := fieldAt(s.Fields, 3)
		ch := fieldAt(s.Fields, 4)
		payload := fieldAt(s.Fields, 5)
		fill := fieldAt(s.Fields, 6)
		fields = append(fields,
			core.FieldDetail{Name: "AIS.Frag", Raw: fragInfo, Value: fmt.Sprintf("seq=%q ch=%s fill=%s", seqID, ch, fill)},
			core.FieldDetail{Name: "AIS.Armor", Raw: payload, Value: fmt.Sprintf(core.Tr("%d 个 6-bit 字符", "%d 6-bit chars"), len(payload))},
		)
		if reasmNote != "" {
			fields = append(fields, core.FieldDetail{Name: "AIS.Reasm", Raw: fragInfo, Value: reasmNote})
		}
		if aisMsg != nil {
			fc = fmt.Sprintf("AIS%d", aisMsg.Type)
			fields = append(fields,
				core.FieldDetail{Name: "AIS.Type", Raw: fmt.Sprintf("%d", aisMsg.Type), Value: aisTypeLabel(aisMsg)},
				core.FieldDetail{Name: "AIS.MMSI", Raw: fmt.Sprintf("%09d", aisMsg.MMSI), Value: fmt.Sprintf("%09d", aisMsg.MMSI)},
			)
			switch aisMsg.Type {
			case 1, 2, 3:
				fields = append(fields,
					core.FieldDetail{Name: "AIS.NavStatus", Raw: fmt.Sprintf("%d", aisMsg.NavStatus), Value: NavStatusName(aisMsg.NavStatus)},
					core.FieldDetail{Name: "AIS.Pos", Raw: fmt.Sprintf("%.5f,%.5f", aisMsg.Lat, aisMsg.Lon), Value: boolText(aisMsg.HasLat && aisMsg.HasLon, fmt.Sprintf("Lat=%.5f Lon=%.5f", aisMsg.Lat, aisMsg.Lon), "N/A")},
					core.FieldDetail{Name: "AIS.SOG/COG/HDG", Raw: fmt.Sprintf("%.1f/%.1f/%d", aisMsg.SOG, aisMsg.COG, aisMsg.Heading), Value: fmt.Sprintf("SOG=%.1fkt COG=%.1f° HDG=%d°", aisMsg.SOG, aisMsg.COG, aisMsg.Heading)},
					core.FieldDetail{Name: "AIS.ROT", Raw: fmt.Sprintf("%d", aisMsg.ROTRaw), Value: boolText(aisMsg.HasROT, fmt.Sprintf("%.1f°/min", aisMsg.ROT), "N/A")},
				)
				summary = fmt.Sprintf("!%s T%d MMSI=%09d %s SOG=%.1fkt COG=%.1f°", s.Header, aisMsg.Type, aisMsg.MMSI, fmtPosShort(aisMsg.Lat, aisMsg.Lon, aisMsg.HasLat && aisMsg.HasLon), aisMsg.SOG, aisMsg.COG)
			case 5:
				fields = append(fields,
					core.FieldDetail{Name: "AIS.IMO", Raw: fmt.Sprintf("%d", aisMsg.IMO), Value: fmt.Sprintf("IMO %d", aisMsg.IMO)},
					core.FieldDetail{Name: "AIS.Callsign", Raw: aisMsg.Callsign, Value: aisMsg.Callsign},
					core.FieldDetail{Name: "AIS.Name", Raw: aisMsg.VesselName, Value: aisMsg.VesselName},
					core.FieldDetail{Name: "AIS.ShipType", Raw: fmt.Sprintf("%d", aisMsg.ShipType), Value: ShipTypeName(aisMsg.ShipType)},
					core.FieldDetail{Name: "AIS.Dim", Raw: fmt.Sprintf("%d/%d/%d/%d", aisMsg.ToBow, aisMsg.ToStern, aisMsg.ToPort, aisMsg.ToStarboard), Value: fmt.Sprintf(core.Tr("长 %dm 宽 %dm 吃水 %.1fm", "L=%dm W=%dm Draught=%.1fm"), aisMsg.ToBow+aisMsg.ToStern, int(aisMsg.ToPort)+int(aisMsg.ToStarboard), aisMsg.Draught)},
					core.FieldDetail{Name: "AIS.Dest", Raw: aisMsg.Destination, Value: aisMsg.Destination},
				)
				summary = fmt.Sprintf("!%s T5 MMSI=%09d %q (%s) -> %s", s.Header, aisMsg.MMSI, aisMsg.VesselName, aisMsg.Callsign, aisMsg.Destination)
			case 18:
				fields = append(fields,
					core.FieldDetail{Name: "AIS.Pos", Raw: fmt.Sprintf("%.5f,%.5f", aisMsg.Lat, aisMsg.Lon), Value: boolText(aisMsg.HasLat && aisMsg.HasLon, fmt.Sprintf("Lat=%.5f Lon=%.5f", aisMsg.Lat, aisMsg.Lon), "N/A")},
					core.FieldDetail{Name: "AIS.SOG/COG/HDG", Raw: fmt.Sprintf("%.1f/%.1f/%d", aisMsg.SOG, aisMsg.COG, aisMsg.Heading), Value: fmt.Sprintf("SOG=%.1fkt COG=%.1f° HDG=%d°", aisMsg.SOG, aisMsg.COG, aisMsg.Heading)},
					core.FieldDetail{Name: "AIS.ClassB", Raw: boolText(aisMsg.CSUnit, "CS", "SOTDMA"), Value: fmt.Sprintf("Disp=%v DSC=%v Band=%v", aisMsg.Display, aisMsg.DSC, aisMsg.Band)},
				)
				summary = fmt.Sprintf("!%s T18(B) MMSI=%09d %s SOG=%.1fkt COG=%.1f°", s.Header, aisMsg.MMSI, fmtPosShort(aisMsg.Lat, aisMsg.Lon, aisMsg.HasLat && aisMsg.HasLon), aisMsg.SOG, aisMsg.COG)
			case 24:
				if aisMsg.PartNo == 0 {
					fields = append(fields,
						core.FieldDetail{Name: "AIS.Part", Raw: "0 (Part A)", Value: core.Tr("Class B 静态 Part A (船名)", "Class B Static Part A (Name)")},
						core.FieldDetail{Name: "AIS.Name", Raw: aisMsg.VesselName, Value: aisMsg.VesselName},
					)
					summary = fmt.Sprintf("!%s T24A MMSI=%09d %q", s.Header, aisMsg.MMSI, aisMsg.VesselName)
				} else {
					fields = append(fields,
						core.FieldDetail{Name: "AIS.Part", Raw: "1 (Part B)", Value: core.Tr("Class B 静态 Part B (呼号/船型/尺寸)", "Class B Static Part B (Callsign/Type/Dim)")},
						core.FieldDetail{Name: "AIS.ShipType", Raw: fmt.Sprintf("%d", aisMsg.ShipType), Value: ShipTypeName(aisMsg.ShipType)},
						core.FieldDetail{Name: "AIS.Callsign", Raw: aisMsg.Callsign, Value: aisMsg.Callsign},
						core.FieldDetail{Name: "AIS.Vendor", Raw: aisMsg.VendorID, Value: fmt.Sprintf("%s model=%d sn=%d", aisMsg.VendorID, aisMsg.Model, aisMsg.Serial)},
					)
					if aisMsg.MothershipMMSI > 0 {
						fields = append(fields, core.FieldDetail{Name: "AIS.Mothership", Raw: fmt.Sprintf("%09d", aisMsg.MothershipMMSI), Value: core.Tr("母船 MMSI", "Mothership MMSI")})
					} else {
						fields = append(fields, core.FieldDetail{Name: "AIS.Dim", Raw: fmt.Sprintf("%d/%d/%d/%d", aisMsg.ToBow, aisMsg.ToStern, aisMsg.ToPort, aisMsg.ToStarboard), Value: fmt.Sprintf("L=%dm W=%dm", aisMsg.ToBow+aisMsg.ToStern, int(aisMsg.ToPort)+int(aisMsg.ToStarboard))})
					}
					summary = fmt.Sprintf("!%s T24B MMSI=%09d %s (%s)", s.Header, aisMsg.MMSI, aisMsg.Callsign, ShipTypeName(aisMsg.ShipType))
				}
			default:
				summary = fmt.Sprintf("!%s T%d MMSI=%09d (%d bits)", s.Header, aisMsg.Type, aisMsg.MMSI, aisMsg.BitLen)
			}
		} else if reasmNote != "" {
			summary = fmt.Sprintf("!%s [%s] %s", s.Header, fragInfo, reasmNote)
		} else {
			summary = fmt.Sprintf("!%s [%s] ch=%s len=%d", s.Header, fragInfo, ch, len(payload))
		}

	default:
		for i := 1; i < len(s.Fields) && i <= 12; i++ {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Field[%d]", i),
				Raw:   s.Fields[i],
				Value: s.Fields[i],
			})
		}
		summary = rawText
	}

	if parseErr != nil {
		fields = append(fields, core.FieldDetail{Name: "NMEA.Error", Raw: "ERR", Value: parseErr.Error()})
		summary = core.Tr("[异常] ", "[ERR] ") + summary + " (" + parseErr.Error() + ")"
	}
	return summary, fc, fields, isErr
}

func aisTypeLabel(m *AISMessage) string {
	switch m.Type {
	case 1, 2, 3:
		return core.Tr("Class A 位置报告", "Class A Position Report")
	case 5:
		return core.Tr("静态与航次数据 (双片)", "Static & Voyage Data (2-part)")
	case 18:
		return core.Tr("Class B 位置报告", "Class B CS Position Report")
	case 24:
		if m.PartNo == 0 {
			return core.Tr("Class B 静态报告 Part A", "Class B Static Data Part A")
		}
		return core.Tr("Class B 静态报告 Part B", "Class B Static Data Part B")
	default:
		return fmt.Sprintf(core.Tr("AIS 类型 %d (仅外层解析)", "AIS Type %d (header only)"), m.Type)
	}
}

func fmtCoord(v float64, ok bool) string {
	if !ok {
		return "N/A"
	}
	return fmt.Sprintf("%.6f°", v)
}

func fmtPosShort(lat, lon float64, ok bool) string {
	if !ok {
		return "(no pos)"
	}
	return fmt.Sprintf("(%.4f,%.4f)", lat, lon)
}

func fmtOpt(v float64, ok bool, unit string) string {
	if !ok {
		return "N/A"
	}
	return fmt.Sprintf("%.1f%s", v, unit)
}

func fmtInts(nums []int) string {
	if len(nums) == 0 {
		return "-"
	}
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = fmt.Sprintf("%d", n)
	}
	return strings.Join(parts, ",")
}

func boolText(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}

func errString(err error) string {
	if err == nil {
		return "unknown"
	}
	return err.Error()
}
