package dali2

import (
	"fmt"
	"strings"
)

// LuminaireState holds the persisted and runtime state of a virtual IEC 62386-102 control gear.
// Note: no raw []byte slices are exposed in JSON structs bound to Wails/GUI.
type LuminaireState struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	ShortAddr          int    `json:"shortAddr"` // 0..63, or -1 if unaddressed (missing short address)
	DeviceType         uint8  `json:"deviceType"`
	ActualLevel        uint8  `json:"actualLevel"`
	LastActiveLevel    uint8  `json:"lastActiveLevel"`
	MaxLevel           uint8  `json:"maxLevel"`
	MinLevel           uint8  `json:"minLevel"`
	PhysicalMin        uint8  `json:"physicalMin"`
	PowerOnLevel       uint8  `json:"powerOnLevel"`
	SystemFailureLevel uint8  `json:"systemFailureLevel"`
	FadeTime           uint8  `json:"fadeTime"`
	FadeRate           uint8  `json:"fadeRate"`
	OperatingMode      uint8  `json:"operatingMode"`
	Groups             []int  `json:"groups"` // group indices 0..15
	Scenes             []int  `json:"scenes"` // length 16; 0..254 or 255 (MASK)
	DTR0               uint8  `json:"dtr0"`
	DTR1               uint8  `json:"dtr1"`
	DTR2               uint8  `json:"dtr2"`
	RandomAddr         uint32 `json:"randomAddr"` // 24-bit search/random address
	LampOn             bool   `json:"lampOn"`
	LampFailure        bool   `json:"lampFailure"`
	BallastFailure     bool   `json:"ballastFailure"`
	LimitError         bool   `json:"limitError"`
	ResetState         bool   `json:"resetState"`
	PowerFailure       bool   `json:"powerFailure"`
	WriteEnabled       bool   `json:"writeEnabled"`
	Withdrawn          bool   `json:"withdrawn"`
	Identifying        bool   `json:"identifying"`
}

// LuminaireView adds computed presentation helpers for the GUI (zero raw []byte).
type LuminaireView struct {
	LuminaireState
	BrightnessPct    int    `json:"brightnessPct"`
	RandomAddrHex    string `json:"randomAddrHex"`
	StatusByteHex    string `json:"statusByteHex"`
	StatusText       string `json:"statusText"`
	MissingShortAddr bool   `json:"missingShortAddr"`
}

func (l *LuminaireState) normalize() {
	if strings.TrimSpace(l.ID) == "" {
		l.ID = fmt.Sprintf("lum-%d", l.ShortAddr)
	}
	if l.ShortAddr < -1 || l.ShortAddr > 63 {
		l.ShortAddr = -1
	}
	if l.PhysicalMin == 0 {
		l.PhysicalMin = 1
	}
	if l.MaxLevel == 0 || l.MaxLevel > 254 {
		l.MaxLevel = 254
	}
	if l.MinLevel < l.PhysicalMin {
		l.MinLevel = l.PhysicalMin
	}
	if l.MinLevel > l.MaxLevel {
		l.MinLevel = l.MaxLevel
	}
	if l.ActualLevel > 254 {
		l.ActualLevel = 254
	}
	if l.LastActiveLevel == 0 {
		if l.ActualLevel > 0 {
			l.LastActiveLevel = l.ActualLevel
		} else {
			l.LastActiveLevel = l.MaxLevel
		}
	}
	if l.PowerOnLevel > 254 {
		l.PowerOnLevel = 254
	}
	if l.SystemFailureLevel > 254 {
		l.SystemFailureLevel = 254
	}
	if l.FadeTime > 15 {
		l.FadeTime = 15
	}
	if l.FadeRate < 1 || l.FadeRate > 15 {
		l.FadeRate = 7
	}
	l.LampOn = l.ActualLevel > 0 && !l.LampFailure
	l.RandomAddr &= 0xFFFFFF

	// Normalize groups (dedup, 0..15).
	seen := make(map[int]bool, len(l.Groups))
	clean := make([]int, 0, len(l.Groups))
	for _, g := range l.Groups {
		if g >= 0 && g < MaxGroups && !seen[g] {
			seen[g] = true
			clean = append(clean, g)
		}
	}
	l.Groups = clean

	// Normalize scenes to length 16 filled with 255 (MASK).
	sc := make([]int, MaxScenes)
	for i := range sc {
		sc[i] = int(DALIMask)
		if i < len(l.Scenes) && l.Scenes[i] >= 0 && l.Scenes[i] <= 255 {
			sc[i] = l.Scenes[i]
		}
	}
	l.Scenes = sc
}

func (l LuminaireState) clone() LuminaireState {
	cp := l
	cp.Groups = append([]int(nil), l.Groups...)
	cp.Scenes = append([]int(nil), l.Scenes...)
	return cp
}

func (l LuminaireState) hasGroup(g int) bool {
	for _, v := range l.Groups {
		if v == g {
			return true
		}
	}
	return false
}

func (l *LuminaireState) addGroup(g int) {
	if g < 0 || g >= MaxGroups || l.hasGroup(g) {
		return
	}
	l.Groups = append(l.Groups, g)
}

func (l *LuminaireState) removeGroup(g int) {
	out := l.Groups[:0]
	for _, v := range l.Groups {
		if v != g {
			out = append(out, v)
		}
	}
	l.Groups = append([]int(nil), out...)
}

func (l LuminaireState) groupsMask(base int) byte {
	var m byte
	for _, g := range l.Groups {
		if g >= base && g < base+8 {
			m |= 1 << uint(g-base)
		}
	}
	return m
}

func (l LuminaireState) statusByte() byte {
	var s byte
	if l.BallastFailure {
		s |= StatusBallastFailure
	}
	if l.LampFailure {
		s |= StatusLampFailure
	}
	if l.LampOn && l.ActualLevel > 0 {
		s |= StatusLampPowerOn
	}
	if l.LimitError {
		s |= StatusLimitError
	}
	if l.ResetState {
		s |= StatusResetState
	}
	if l.ShortAddr < 0 || l.ShortAddr > 63 {
		s |= StatusMissingShortAddr
	}
	if l.PowerFailure {
		s |= StatusPowerFailure
	}
	return s
}

func (l LuminaireState) toView() LuminaireView {
	sb := l.statusByte()
	pct := 0
	if l.LampOn && l.ActualLevel > 0 {
		pct = int(l.ActualLevel) * 100 / 254
	}
	return LuminaireView{
		LuminaireState:   l.clone(),
		BrightnessPct:    pct,
		RandomAddrHex:    fmt.Sprintf("0x%06X", l.RandomAddr&0xFFFFFF),
		StatusByteHex:    fmt.Sprintf("0x%02X", sb),
		StatusText:       FormatStatusBitmap(sb),
		MissingShortAddr: l.ShortAddr < 0 || l.ShortAddr > 63,
	}
}

// ControlDeviceState models a minimal IEC 62386-103 input device (pushbutton/sensor).
type ControlDeviceState struct {
	ShortAddr         int    `json:"shortAddr"` // 0..63
	Name              string `json:"name"`
	Version           uint8  `json:"version"`
	NumberOfInstances uint8  `json:"numberOfInstances"`
	DTR0              uint8  `json:"dtr0"`
	DTR1              uint8  `json:"dtr1"`
	DTR2              uint8  `json:"dtr2"`
	RandomAddr        uint32 `json:"randomAddr"`
	ResetState        bool   `json:"resetState"`
	PowerCycleSeen    bool   `json:"powerCycleSeen"`
	InputError        bool   `json:"inputError"`
	AppCtrlError      bool   `json:"appCtrlError"`
}

func DefaultControlDevice() ControlDeviceState {
	return ControlDeviceState{
		ShortAddr:         0,
		Name:              "PushButton Panel (Part 103)",
		Version:           2,
		NumberOfInstances: 2,
		RandomAddr:        0x7A3C10,
		PowerCycleSeen:    true,
	}
}

func (d ControlDeviceState) statusByte() byte {
	var s byte
	if d.InputError {
		s |= 1 << 0
	}
	if d.ShortAddr < 0 || d.ShortAddr > 63 {
		s |= 1 << 2
	}
	if d.AppCtrlError {
		s |= 1 << 4
	}
	if d.PowerCycleSeen {
		s |= 1 << 5
	}
	if d.ResetState {
		s |= 1 << 6
	}
	return s
}

func newDefaultScenes(s0, s1, s2 int) []int {
	sc := make([]int, MaxScenes)
	for i := range sc {
		sc[i] = int(DALIMask)
	}
	sc[0] = s0
	sc[1] = s1
	sc[2] = s2
	return sc
}

// DefaultLuminaires returns 4 pre-seeded virtual LED luminaires (short addresses 0..3).
func DefaultLuminaires() []LuminaireState {
	list := []LuminaireState{
		{
			ID: "lum-0", Name: "主照明 A (Main A)", ShortAddr: 0, DeviceType: 6,
			ActualLevel: 200, LastActiveLevel: 200, MaxLevel: 254, MinLevel: 10, PhysicalMin: 1,
			PowerOnLevel: 200, SystemFailureLevel: 254, FadeTime: 3, FadeRate: 7,
			Groups: []int{0}, Scenes: newDefaultScenes(254, 128, 0),
			RandomAddr: 0x1A2B3C, LampOn: true,
		},
		{
			ID: "lum-1", Name: "主照明 B (Main B)", ShortAddr: 1, DeviceType: 6,
			ActualLevel: 160, LastActiveLevel: 160, MaxLevel: 254, MinLevel: 10, PhysicalMin: 1,
			PowerOnLevel: 160, SystemFailureLevel: 254, FadeTime: 3, FadeRate: 7,
			Groups: []int{0}, Scenes: newDefaultScenes(254, 128, 0),
			RandomAddr: 0x456789, LampOn: true,
		},
		{
			ID: "lum-2", Name: "走廊灯 (Corridor)", ShortAddr: 2, DeviceType: 6,
			ActualLevel: 100, LastActiveLevel: 100, MaxLevel: 240, MinLevel: 20, PhysicalMin: 1,
			PowerOnLevel: 120, SystemFailureLevel: 240, FadeTime: 4, FadeRate: 7,
			Groups: []int{1}, Scenes: newDefaultScenes(200, 80, 30),
			RandomAddr: 0x90ABCD, LampOn: true,
		},
		{
			ID: "lum-3", Name: "应急/氛围灯 (Accent)", ShortAddr: 3, DeviceType: 6,
			ActualLevel: 0, LastActiveLevel: 180, MaxLevel: 254, MinLevel: 1, PhysicalMin: 1,
			PowerOnLevel: 254, SystemFailureLevel: 254, FadeTime: 2, FadeRate: 7,
			Groups: []int{1, 2}, Scenes: newDefaultScenes(254, 60, 0),
			RandomAddr: 0xD0E1F2, LampOn: false,
		},
	}
	for i := range list {
		list[i].normalize()
	}
	return list
}

func cloneLuminaires(src []LuminaireState) []LuminaireState {
	out := make([]LuminaireState, len(src))
	for i, l := range src {
		out[i] = l.clone()
	}
	return out
}
