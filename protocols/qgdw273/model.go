package qgdw273

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"protosim/core"
)

// ServerConfig holds all persistent configuration for a Q/GDW 273-2009 substation server.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"` // Always "tcp" per Appendix A A.3.2
	T0               int                   `json:"t0"`
	T1               int                   `json:"t1"`
	T2               int                   `json:"t2"`
	T3               int                   `json:"t3"`
	K                int                   `json:"k"`
	W                int                   `json:"w"`
	AllowRemoteWrite bool                  `json:"allowRemoteWrite"` // A.5.5.1 recommends off in production
	StrictDevAddr    bool                  `json:"strictDevAddr"`
	FileStoreDir     string                `json:"fileStoreDir"`
	Devices          []DeviceModel         `json:"devices"`
	SubstationGroups []GenericGroupModel   `json:"substationGroups"`
	Governance       core.GovernanceConfig `json:"governance"`
}

// DeviceModel represents a secondary protection/DFR device or the substation itself (DevAddr=0).
type DeviceModel struct {
	DevAddr      byte                `json:"devAddr"`
	Name         string              `json:"name"`
	Identifier   string              `json:"identifier"` // 15-char identifier per Table A.65
	DeviceType   byte                `json:"deviceType"` // Table A.64: 0=子站, 3=线路保护, 8=故障录波器
	PrimaryEqID  uint16              `json:"primaryEqId"`
	Model        string              `json:"model"`
	Version      string              `json:"version"`
	CommOnline   bool                `json:"commOnline"`   // FUN=253
	RunStatus    byte                `json:"runStatus"`    // 0停用 1运行 2调试 3检修 (FUN=251; 3=>COT=0x07)
	ActiveGroup  byte                `json:"activeGroup"`  // 当前定值区号
	MinGroup     byte                `json:"minGroup"`
	MaxGroup     byte                `json:"maxGroup"`
	StatusPoints []StatusPointModel  `json:"statusPoints"` // 持续性状态量 (ASDU42/ASDU1)
	Groups       []GenericGroupModel `json:"groups"`       // 装置级通用分类组
}

// StatusPointModel represents one DPI point (FUN/INF/DPI) belonging to a device.
type StatusPointModel struct {
	FUN  byte   `json:"fun"`
	INF  byte   `json:"inf"`
	Name string `json:"name"`
	DPI  byte   `json:"dpi"`  // 1=OFF/开/复归, 2=ON/合/动作
	Kind byte   `json:"kind"` // 0=开关量/压板, 1=动作, 3=自检
}

// GenericGroupModel represents one generic classification group (Table A.63).
type GenericGroupModel struct {
	Group byte                `json:"group"`
	Title string              `json:"title"` // Feature string from Table A.63
	Items []GenericEntryModel `json:"items"`
}

// GenericEntryModel represents one entry inside a GenericGroupModel.
type GenericEntryModel struct {
	Entry       byte    `json:"entry"`
	Name        string  `json:"name"`
	ValueKind   string  `json:"valueKind"` // "float" | "uint" | "string" | "dpi" | "bitstr"
	FloatVal    float64 `json:"floatVal"`
	UintVal     uint32  `json:"uintVal"`
	StrVal      string  `json:"strVal"`
	Min         float64 `json:"min"`
	Max         float64 `json:"max"`
	Step        float64 `json:"step"`
	PrecisionN  byte    `json:"precisionN"`
	PrecisionM  byte    `json:"precisionM"`
	Unit        string  `json:"unit"`
	Ratio       float64 `json:"ratio"`
	FUN         byte    `json:"fun"`
	INF         byte    `json:"inf"`
	StatusType  byte    `json:"statusType"`
	SettingType byte    `json:"settingType"` // Table A.77: 0=float, 1=uint, 2=control word, 3=desc
	AttrKind    string  `json:"attrKind"`    // device|line|bus|breaker|xfmr|gen|reactor|cap|disc|analog|status|zone|setting|none
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		Transport:        "tcp",
		T0:               30,
		T1:               15,
		T2:               10,
		T3:               20,
		K:                12,
		W:                8,
		AllowRemoteWrite: true,
		StrictDevAddr:    true,
		FileStoreDir:     "",
		Devices:          defaultDevices(),
		SubstationGroups: defaultSubstationGroups(),
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func defaultSubstationGroups() []GenericGroupModel {
	return []GenericGroupModel{
		{
			Group: 1,
			Title: "装置配置",
			Items: []GenericEntryModel{
				{Entry: 1, Name: "220kV故障信息子站", ValueKind: "uint", UintVal: 0, AttrKind: "device", StrVal: "022020000001001"},
				{Entry: 2, Name: "大乙一线保护 CSL-101B", ValueKind: "uint", UintVal: 1, AttrKind: "device", StrVal: "022020302501001"},
				{Entry: 3, Name: "1号主变保护 RCS-978", ValueKind: "uint", UintVal: 2, AttrKind: "device", StrVal: "022020200001001"},
				{Entry: 4, Name: "故障录波器 ZH-5", ValueKind: "uint", UintVal: 3, AttrKind: "device", StrVal: "022021000001001"},
			},
		},
		{Group: 2, Title: "线路配置", Items: []GenericEntryModel{{Entry: 1, Name: "大乙一线", ValueKind: "uint", UintVal: 1, AttrKind: "line", FloatVal: 22.86, StrVal: "022010300001001"}}},
		{Group: 3, Title: "母线配置", Items: []GenericEntryModel{{Entry: 1, Name: "220kV I母", ValueKind: "uint", UintVal: 1, AttrKind: "bus", FloatVal: 220, StrVal: "022010100001001"}}},
		{Group: 4, Title: "开关配置", Items: []GenericEntryModel{{Entry: 1, Name: "2501断路器", ValueKind: "uint", UintVal: 1, AttrKind: "breaker", FloatVal: 220, StrVal: "022010502501001"}}},
		{Group: 5, Title: "变压器配置", Items: []GenericEntryModel{{Entry: 1, Name: "1号主变", ValueKind: "uint", UintVal: 1, AttrKind: "xfmr", FloatVal: 180, StrVal: "022010200001001"}}},
		{Group: 6, Title: "发电机配置", Items: []GenericEntryModel{{Entry: 1, Name: "1号机组", ValueKind: "uint", UintVal: 1, AttrKind: "gen", FloatVal: 300, StrVal: "022010400001001"}}},
		{Group: 7, Title: "电抗器配置", Items: []GenericEntryModel{{Entry: 1, Name: "1号高抗", ValueKind: "uint", UintVal: 1, AttrKind: "reactor", FloatVal: 60, StrVal: "022010600001001"}}},
		{Group: 8, Title: "电容器配置", Items: []GenericEntryModel{{Entry: 1, Name: "1号电容器", ValueKind: "uint", UintVal: 1, AttrKind: "cap", FloatVal: 30, StrVal: "022010800001001"}}},
		{Group: 9, Title: "刀闸配置", Items: []GenericEntryModel{{Entry: 1, Name: "25011刀闸", ValueKind: "uint", UintVal: 1, AttrKind: "disc", FloatVal: 220, StrVal: "022010525011001"}}},
	}
}

func defaultDevices() []DeviceModel {
	return []DeviceModel{
		{
			DevAddr:     1,
			Name:        "大乙一线保护 CSL-101B",
			Identifier:  "022020302501001",
			DeviceType:  3,
			PrimaryEqID: 1,
			Model:       "CSL-101B",
			Version:     "V1.4.2",
			CommOnline:  true,
			RunStatus:   1, // 正常
			ActiveGroup: 1,
			MinGroup:    1,
			MaxGroup:    8,
			StatusPoints: []StatusPointModel{
				{FUN: 178, INF: 1, Name: "距离I段压板", DPI: 2, Kind: 0},
				{FUN: 178, INF: 2, Name: "零序保护压板", DPI: 2, Kind: 0},
				{FUN: 178, INF: 3, Name: "断路器合位", DPI: 2, Kind: 0},
				{FUN: 178, INF: 4, Name: "装置通信中断告警", DPI: 1, Kind: 3},
			},
			Groups: []GenericGroupModel{
				{
					Group: 10,
					Title: "保护装置定值区号", // longest match -> 定值区号
					Items: []GenericEntryModel{
						{Entry: 1, Name: "当前运行定值区号", ValueKind: "uint", UintVal: 1, Min: 1, Max: 8, AttrKind: "zone"},
					},
				},
				{
					Group: 11,
					Title: "保护定值",
					Items: []GenericEntryModel{
						{Entry: 1, Name: "距离I段定值", ValueKind: "float", FloatVal: 3.45, Min: 0.1, Max: 100.0, Step: 0.05, PrecisionN: 3, PrecisionM: 2, Unit: "Ohm", SettingType: 0, AttrKind: "setting"},
						{Entry: 2, Name: "距离II段延时", ValueKind: "float", FloatVal: 0.50, Min: 0.1, Max: 10.0, Step: 0.05, PrecisionN: 2, PrecisionM: 2, Unit: "s", SettingType: 0, AttrKind: "setting"},
						{Entry: 3, Name: "过流动作整定值", ValueKind: "uint", UintVal: 1200, Min: 100, Max: 5000, Step: 10, Unit: "A", SettingType: 1, AttrKind: "setting"},
						{Entry: 4, Name: "保护控制字1", ValueKind: "bitstr", UintVal: 0x000F, SettingType: 2, AttrKind: "setting"},
						{Entry: 5, Name: "被保护线路名称", ValueKind: "string", StrVal: "大乙一线", SettingType: 3, AttrKind: "setting"},
					},
				},
				{
					Group: 12,
					Title: "模拟量",
					Items: []GenericEntryModel{
						{Entry: 1, Name: "保护电流 Ia", ValueKind: "float", FloatVal: 4.50, Min: 0, Max: 10.0, Ratio: 1000.0 / 5.0, Unit: "A", AttrKind: "analog"},
						{Entry: 2, Name: "保护电流 Ib", ValueKind: "float", FloatVal: 4.48, Min: 0, Max: 10.0, Ratio: 1000.0 / 5.0, Unit: "A", AttrKind: "analog"},
						{Entry: 3, Name: "保护电压 Uab", ValueKind: "float", FloatVal: 100.2, Min: 0, Max: 120.0, Ratio: 220000.0 / 100.0, Unit: "V", AttrKind: "analog"},
						{Entry: 4, Name: "系统频率 Freq", ValueKind: "float", FloatVal: 50.01, Min: 45.0, Max: 55.0, Ratio: 1.0, Unit: "Hz", AttrKind: "analog"},
					},
				},
				{
					Group: 13,
					Title: "软压板", // Per A.7.16 KOD=0x67 must return COT=43 no-data
					Items: []GenericEntryModel{
						{Entry: 1, Name: "纵联差动软压板", ValueKind: "dpi", UintVal: 2, AttrKind: "none"},
						{Entry: 2, Name: "重合闸软压板", ValueKind: "dpi", UintVal: 2, AttrKind: "none"},
					},
				},
				{
					Group: 14,
					Title: "状态量",
					Items: []GenericEntryModel{
						{Entry: 1, Name: "距离I段压板", ValueKind: "dpi", UintVal: 2, FUN: 178, INF: 1, StatusType: 0, AttrKind: "status"},
						{Entry: 2, Name: "断路器合位", ValueKind: "dpi", UintVal: 2, FUN: 178, INF: 3, StatusType: 0, AttrKind: "status"},
					},
				},
				{
					Group: 15,
					Title: "故障量", // Per A.7.16 KOD=0x67 must return COT=43 no-data
					Items: []GenericEntryModel{
						{Entry: 1, Name: "故障测距", ValueKind: "float", FloatVal: 12.64, Unit: "km", AttrKind: "none"},
						{Entry: 2, Name: "最大故障电流", ValueKind: "float", FloatVal: 18.75, Unit: "A", AttrKind: "none"},
					},
				},
			},
		},
		{
			DevAddr:     2,
			Name:        "1号主变保护 RCS-978",
			Identifier:  "022020200001001",
			DeviceType:  2,
			PrimaryEqID: 1,
			Model:       "RCS-978",
			Version:     "V2.1.0",
			CommOnline:  true,
			RunStatus:   1,
			ActiveGroup: 1,
			MinGroup:    1,
			MaxGroup:    4,
			StatusPoints: []StatusPointModel{
				{FUN: 176, INF: 1, Name: "差动保护压板", DPI: 2, Kind: 0},
				{FUN: 176, INF: 2, Name: "重瓦斯跳闸压板", DPI: 2, Kind: 0},
			},
			Groups: []GenericGroupModel{
				{Group: 10, Title: "主变定值区号", Items: []GenericEntryModel{{Entry: 1, Name: "当前定值区号", ValueKind: "uint", UintVal: 1, Min: 1, Max: 4, AttrKind: "zone"}}},
				{Group: 11, Title: "主变定值", Items: []GenericEntryModel{{Entry: 1, Name: "差动启动电流", ValueKind: "float", FloatVal: 0.50, Min: 0.2, Max: 2.0, Step: 0.05, PrecisionN: 1, PrecisionM: 2, Unit: "Ie", SettingType: 0, AttrKind: "setting"}}},
				{Group: 12, Title: "模拟量", Items: []GenericEntryModel{{Entry: 1, Name: "高压侧电流 Ia", ValueKind: "float", FloatVal: 3.12, Min: 0, Max: 10.0, Ratio: 600.0 / 5.0, Unit: "A", AttrKind: "analog"}}},
			},
		},
		{
			DevAddr:     3,
			Name:        "故障录波器 ZH-5",
			Identifier:  "022021000001001",
			DeviceType:  8,
			PrimaryEqID: 0,
			Model:       "ZH-5",
			Version:     "V3.0.1",
			CommOnline:  true,
			RunStatus:   1,
			ActiveGroup: 1,
			MinGroup:    1,
			MaxGroup:    1,
			StatusPoints: []StatusPointModel{
				{FUN: 192, INF: 1, Name: "录波装置启动允许", DPI: 2, Kind: 0},
			},
			Groups: []GenericGroupModel{
				{Group: 12, Title: "模拟量", Items: []GenericEntryModel{{Entry: 1, Name: "母线电压 Ua", ValueKind: "float", FloatVal: 57.74, Min: 0, Max: 75.0, Ratio: 220000.0 / 100.0, Unit: "V", AttrKind: "analog"}}},
			},
		},
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if c.T0 < 1 {
		c.T0 = 30
	}
	if c.T1 < 1 {
		c.T1 = 15
	}
	if c.T2 < 1 {
		c.T2 = 10
	}
	if c.T2 >= c.T1 && c.T1 > 1 {
		c.T2 = c.T1 - 1
	}
	if c.T3 < 1 {
		c.T3 = 20
	}
	if c.K < 1 || c.K > 32767 {
		c.K = 12
	}
	if c.W < 1 || c.W > c.K {
		c.W = 8
		if c.W > c.K {
			c.W = c.K
		}
	}
	if len(c.Devices) == 0 {
		c.Devices = defaultDevices()
	}
	if len(c.SubstationGroups) == 0 {
		c.SubstationGroups = defaultSubstationGroups()
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func encodeEntryValueItem(group byte, e GenericEntryModel, kod byte) GenericItem {
	it := GenericItem{Group: group, Entry: e.Entry, KOD: kod}
	switch e.ValueKind {
	case "float":
		it.DataType = DTR3223
		it.DataSize = 4
		it.DataNum = 1
		it.GID = encodeF32(float32(e.FloatVal))
	case "uint":
		sz := byte(2)
		if e.UintVal <= 255 && (e.AttrKind == "zone" || e.AttrKind == "device") {
			sz = 1
		}
		it.DataType = DTUI
		it.DataSize = sz
		it.DataNum = 1
		it.GID = encodeUI(e.UintVal, int(sz))
	case "bitstr":
		it.DataType = DTUI
		it.DataSize = 2
		it.DataNum = 1
		it.GID = encodeUI(e.UintVal, 2)
	case "dpi":
		it.DataType = DTUI
		it.DataSize = 1
		it.DataNum = 1
		it.GID = []byte{byte(e.UintVal)}
	default:
		b := []byte(e.StrVal)
		it.DataType = DTOs8ASCII
		it.DataSize = byte(len(b))
		it.DataNum = 1
		it.GID = b
	}
	return it
}

func encodeEntryDescItem(group byte, e GenericEntryModel) GenericItem {
	b := []byte(e.Name)
	return GenericItem{
		Group:    group,
		Entry:    e.Entry,
		KOD:      KODDesc,
		DataType: DTOs8ASCII,
		DataSize: byte(len(b)),
		DataNum:  1,
		GID:      b,
	}
}

func encodeEntryAttrItem(group byte, e GenericEntryModel) (GenericItem, bool) {
	if e.AttrKind == "none" || e.AttrKind == "" {
		return GenericItem{}, false
	}
	var nested []byte
	switch e.AttrKind {
	case "analog":
		nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.Ratio)))...)
		nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.Min)))...)
		nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.Max)))...)
		var unit [10]byte
		putFixedStr(unit[:], e.Unit)
		nested = append(nested, encodeNestedGDD(DTOs8ASCII, unit[:])...)
	case "status":
		nested = append(nested, encodeNestedGDD(DTUI, []byte{e.FUN})...)
		nested = append(nested, encodeNestedGDD(DTUI, []byte{e.INF})...)
		nested = append(nested, encodeNestedGDD(DTUI, []byte{e.StatusType})...)
	case "zone":
		nested = append(nested, encodeNestedGDD(DTUI, []byte{byte(e.Min)})...)
		nested = append(nested, encodeNestedGDD(DTUI, []byte{byte(e.Max)})...)
	case "setting":
		nested = append(nested, encodeNestedGDD(DTUI, []byte{e.SettingType})...)
		switch e.SettingType {
		case 0: // float
			nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.Min)))...)
			nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.Max)))...)
			nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.Step)))...)
			nested = append(nested, encodeNestedGDD(DTUI, []byte{e.PrecisionN})...)
			nested = append(nested, encodeNestedGDD(DTUI, []byte{e.PrecisionM})...)
			var unit [10]byte
			putFixedStr(unit[:], e.Unit)
			nested = append(nested, encodeNestedGDD(DTOs8ASCII, unit[:])...)
		case 1: // uint
			nested = append(nested, encodeNestedGDD(DTUI, encodeUI(uint32(e.Min), 2))...)
			nested = append(nested, encodeNestedGDD(DTUI, encodeUI(uint32(e.Max), 2))...)
			nested = append(nested, encodeNestedGDD(DTUI, encodeUI(uint32(e.Step), 2))...)
			var unit [10]byte
			putFixedStr(unit[:], e.Unit)
			nested = append(nested, encodeNestedGDD(DTOs8ASCII, unit[:])...)
		case 2: // control word
			nested = append(nested, encodeNestedGDD(DTUI, []byte{16})...)
			nested = append(nested, encodeNestedGDD(DTOs8ASCII, []byte("过流I段投入"))...)
		}
	default: // device/line/bus/breaker/xfmr/gen/reactor/cap/disc
		nested = append(nested, encodeNestedGDD(DTUI, encodeUI(e.UintVal, 2))...)
		nested = append(nested, encodeNestedGDD(DTR3223, encodeF32(float32(e.FloatVal)))...)
		nested = append(nested, encodeNestedGDD(DTOs8ASCII, []byte(e.StrVal))...)
	}
	return GenericItem{
		Group:    group,
		Entry:    e.Entry,
		KOD:      KODAttr,
		DataType: DTStruct,
		DataSize: byte(len(nested)),
		DataNum:  1,
		GID:      nested,
	}, true
}

func defaultHistoryRecords() []HistoryRecord {
	now := time.Now().Truncate(time.Second)
	return []HistoryRecord{
		{
			DevAddr:   1,
			FaultType: 1,
			FUN:       178,
			INF:       104,
			DPI:       2,
			RETMs:     32,
			FAN:       101,
			FaultTime: now.Add(-15 * time.Minute),
			RecvTime:  now.Add(-15 * time.Minute).Add(45 * time.Millisecond),
			FaultQties: []HistoryFaultQty{
				{Group: 15, Item: 1, KOD: KODActual, DataType: DTR3223, Value: 12.64},
				{Group: 15, Item: 2, KOD: KODActual, DataType: DTR3223, Value: 18.75},
			},
		},
		{
			DevAddr:   1,
			FaultType: 2,
			FUN:       178,
			INF:       201,
			DPI:       2,
			RETMs:     0,
			FAN:       102,
			FaultTime: now.Add(-10 * time.Minute),
			RecvTime:  now.Add(-10 * time.Minute).Add(20 * time.Millisecond),
		},
		{
			DevAddr:   1,
			FaultType: 3,
			FUN:       178,
			INF:       3,
			DPI:       1,
			RETMs:     0,
			FAN:       103,
			FaultTime: now.Add(-5 * time.Minute),
			RecvTime:  now.Add(-5 * time.Minute).Add(18 * time.Millisecond),
		},
	}
}

// FileInfo describes a stored disturbance or general file for UI display.
type FileInfo struct {
	Category string `json:"category"` // "disturbance" | "general"
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	ModTime  string `json:"modTime"`
}

func resolveSafePath(root, rel string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(rel))
	if clean == "" || clean == "." || strings.Contains(clean, "..") || filepath.IsAbs(clean) || strings.ContainsRune(clean, ':') {
		return "", fmt.Errorf("非法文件名/路径: %q", rel)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(absRoot, clean)
	r, err := filepath.Rel(absRoot, full)
	if err != nil || strings.HasPrefix(r, "..") {
		return "", fmt.Errorf("路径越界: %q", rel)
	}
	return full, nil
}

func ensureSampleFiles(baseDir string) error {
	distDir := filepath.Join(baseDir, "disturbance")
	genDir := filepath.Join(baseDir, "general")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		return err
	}
	const sampleBase = "20260416143025123"
	samples := map[string]string{
		filepath.Join(distDir, sampleBase+".cfg"): "DY_LINE1,ZH5,1999\n2,1A,1V\n1,Ia,A,DY_LINE1,A,1.0,0.0,0.0,-32767,32767,1000,5,S\n1,Ua,A,DY_LINE1,V,1.0,0.0,0.0,-32767,32767,220000,100,S\n50\n1\n1000,4\n16/04/2026,14:30:25.123000\n16/04/2026,14:30:25.123000\nASCII\n1.0\n",
		filepath.Join(distDir, sampleBase+".dat"): "1,0,100,5774\n2,1000,12000,1200\n3,2000,15000,900\n4,3000,400,5700\n",
		filepath.Join(distDir, sampleBase+".hdr"): "Q/GDW 273-2009 故障录波头文件示例\n间隔: 大乙一线\n故障相别: A相接地\n测距: 12.64 km\n",
		filepath.Join(distDir, sampleBase+".rpt"): "保护动作简报: 距离I段动作, 跳闸相别 A相, 重合闸成功(620ms)\n",
		filepath.Join(genDir, "fault_report_01.txt"): "Q/GDW 273-2009 故障归档报告示例\n发生时间: 2026-04-16 14:30:25.123\n装置: CSL-101B\n",
		filepath.Join(genDir, "setting_backup.xml"):  "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Settings device=\"CSL-101B\" group=\"1\">\n  <Item name=\"Z1\" value=\"3.45\" unit=\"Ohm\"/>\n</Settings>\n",
		filepath.Join(genDir, "line_param.csv"):      "line,length_km,r1_ohm,x1_ohm,r0_ohm,x0_ohm\n大乙一线,22.86,1.25,7.13,6.31,26.56\n",
	}
	for p, content := range samples {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func listDistEntries(baseDir string, inf byte, start, end time.Time) []DistFileEntry {
	distDir := filepath.Join(baseDir, "disturbance")
	des, err := os.ReadDir(distDir)
	if err != nil {
		return nil
	}
	type agg struct {
		size uint32
		mod  time.Time
	}
	groups := make(map[string]*agg)
	for _, de := range des {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		ext := filepath.Ext(name)
		if ext == "" {
			continue
		}
		base := strings.TrimSuffix(name, ext)
		info, err := de.Info()
		if err != nil {
			continue
		}
		g, ok := groups[base]
		if !ok {
			g = &agg{mod: info.ModTime()}
			groups[base] = g
		}
		g.size += uint32(info.Size())
		if info.ModTime().After(g.mod) {
			g.mod = info.ModTime()
		}
	}
	var keys []string
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []DistFileEntry
	for idx, k := range keys {
		g := groups[k]
		if !start.IsZero() && g.mod.Before(start) {
			continue
		}
		if !end.IsZero() && g.mod.After(end) {
			continue
		}
		summary := "A相接地故障 12.64km"
		if inf == INFDistSimple {
			summary = "简化录波(前1后3周波)"
		}
		devNo := uint32(0)
		if inf == INFDistDevice {
			devNo = uint32(idx + 1)
		}
		out = append(out, DistFileEntry{
			FileName:     k,
			FaultTime:    g.mod,
			FileSize:     g.size,
			DeviceFileNo: devNo,
			FaultSummary: summary,
		})
	}
	return out
}

func loadDistBundle(baseDir, baseName string) ([]byte, error) {
	if strings.Contains(baseName, "..") || strings.ContainsAny(baseName, `/\:`) || strings.TrimSpace(baseName) == "" {
		return nil, fmt.Errorf("非法录波文件名: %q", baseName)
	}
	distDir := filepath.Join(baseDir, "disturbance")
	des, err := os.ReadDir(distDir)
	if err != nil {
		return nil, err
	}
	var parts []DistSubFile
	var ft time.Time
	for _, de := range des {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		ext := filepath.Ext(name)
		if strings.TrimSuffix(name, ext) != baseName {
			continue
		}
		data, err := os.ReadFile(filepath.Join(distDir, name))
		if err != nil {
			return nil, err
		}
		if info, err := de.Info(); err == nil && info.ModTime().After(ft) {
			ft = info.ModTime()
		}
		parts = append(parts, DistSubFile{Ext: strings.ToLower(ext), Data: data})
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("未找到录波文件 %q", baseName)
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Ext < parts[j].Ext })
	return PackDisturbanceBundle(baseName, ft, parts), nil
}

func listGenEntries(baseDir, pattern string, start, end time.Time) []GenFileEntry {
	genDir := filepath.Join(baseDir, "general")
	var out []GenFileEntry
	_ = filepath.Walk(genDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(genDir, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !matchWildcard(pattern, rel) && !matchWildcard(pattern, info.Name()) {
			return nil
		}
		if !start.IsZero() && info.ModTime().Before(start) {
			return nil
		}
		if !end.IsZero() && info.ModTime().After(end) {
			return nil
		}
		out = append(out, GenFileEntry{
			FileName: rel,
			ModTime:  info.ModTime(),
			FileSize: uint32(info.Size()),
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].FileName < out[j].FileName })
	return out
}

func loadGenBundle(baseDir, relName string) ([]byte, error) {
	genDir := filepath.Join(baseDir, "general")
	full, err := resolveSafePath(genDir, relName)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		return nil, fmt.Errorf("未找到一般文件 %q", relName)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	return PackGeneralFileBundle(filepath.ToSlash(relName), info.ModTime(), data), nil
}
