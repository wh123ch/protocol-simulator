package gbt28181

import (
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"

	"protosim/core"
)

const manscdpHeader = `<?xml version="1.0" encoding="UTF-8"?>` + "\r\n"

// Generic MANSCDP envelope for peeking root tag / CmdType / DeviceID / SN.
type manscdpEnvelope struct {
	XMLName  xml.Name
	CmdType  string `xml:"CmdType"`
	SN       int    `xml:"SN"`
	DeviceID string `xml:"DeviceID"`
	PTZCmd   string `xml:"PTZCmd"`
	Result   string `xml:"Result"`
	Status   string `xml:"Status"`
}

// PeekMANSCDP quickly extracts CmdType, DeviceID, and PTZCmd (if present) from an XML body.
func PeekMANSCDP(body string) (cmdType, deviceID, ptzCmd string) {
	var env manscdpEnvelope
	if err := xml.Unmarshal([]byte(body), &env); err != nil {
		return "", "", ""
	}
	return strings.TrimSpace(env.CmdType), strings.TrimSpace(env.DeviceID), strings.TrimSpace(env.PTZCmd)
}

// KeepaliveNotify represents <Notify><CmdType>Keepalive</CmdType>...</Notify>.
type KeepaliveNotify struct {
	XMLName  xml.Name `xml:"Notify"`
	CmdType  string   `xml:"CmdType"`
	SN       int      `xml:"SN"`
	DeviceID string   `xml:"DeviceID"`
	Status   string   `xml:"Status"`
}

func MarshalKeepalive(sn int, deviceID, status string) string {
	if status == "" {
		status = "OK"
	}
	b, _ := xml.MarshalIndent(KeepaliveNotify{
		CmdType: "Keepalive", SN: sn, DeviceID: deviceID, Status: status,
	}, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// CatalogQuery represents <Query><CmdType>Catalog</CmdType>...</Query>.
type CatalogQuery struct {
	XMLName  xml.Name `xml:"Query"`
	CmdType  string   `xml:"CmdType"`
	SN       int      `xml:"SN"`
	DeviceID string   `xml:"DeviceID"`
}

func MarshalQuery(cmdType string, sn int, deviceID string) string {
	b, _ := xml.MarshalIndent(CatalogQuery{
		CmdType: cmdType, SN: sn, DeviceID: deviceID,
	}, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// CatalogDeviceList wraps <DeviceList Num="N"><Item>...</Item></DeviceList>.
type CatalogDeviceList struct {
	Num   int           `xml:"Num,attr"`
	Items []ChannelInfo `xml:"Item"`
}

// CatalogResponse represents <Response><CmdType>Catalog</CmdType>...</Response>.
type CatalogResponse struct {
	XMLName    xml.Name          `xml:"Response"`
	CmdType    string            `xml:"CmdType"`
	SN         int               `xml:"SN"`
	DeviceID   string            `xml:"DeviceID"`
	SumNum     int               `xml:"SumNum"`
	DeviceList CatalogDeviceList `xml:"DeviceList"`
}

func MarshalCatalogResponse(sn int, deviceID string, sumNum int, items []ChannelInfo) string {
	resp := CatalogResponse{
		CmdType:  "Catalog",
		SN:       sn,
		DeviceID: deviceID,
		SumNum:   sumNum,
		DeviceList: CatalogDeviceList{
			Num:   len(items),
			Items: items,
		},
	}
	b, _ := xml.MarshalIndent(resp, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// DeviceInfoResponse represents <Response><CmdType>DeviceInfo</CmdType>...</Response>.
type DeviceInfoResponse struct {
	XMLName      xml.Name `xml:"Response"`
	CmdType      string   `xml:"CmdType"`
	SN           int      `xml:"SN"`
	DeviceID     string   `xml:"DeviceID"`
	DeviceName   string   `xml:"DeviceName"`
	Result       string   `xml:"Result"`
	Manufacturer string   `xml:"Manufacturer"`
	Model        string   `xml:"Model"`
	Firmware     string   `xml:"Firmware"`
	Channel      int      `xml:"Channel"`
}

func MarshalDeviceInfoResponse(r DeviceInfoResponse) string {
	r.CmdType = "DeviceInfo"
	if r.Result == "" {
		r.Result = "OK"
	}
	b, _ := xml.MarshalIndent(r, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// DeviceStatusResponse represents <Response><CmdType>DeviceStatus</CmdType>...</Response>.
type DeviceStatusResponse struct {
	XMLName    xml.Name `xml:"Response"`
	CmdType    string   `xml:"CmdType"`
	SN         int      `xml:"SN"`
	DeviceID   string   `xml:"DeviceID"`
	Result     string   `xml:"Result"`
	Online     string   `xml:"Online"`
	Status     string   `xml:"Status"`
	Encode     string   `xml:"Encode"`
	Record     string   `xml:"Record"`
	DeviceTime string   `xml:"DeviceTime"`
}

func MarshalDeviceStatusResponse(r DeviceStatusResponse) string {
	r.CmdType = "DeviceStatus"
	if r.Result == "" {
		r.Result = "OK"
	}
	if r.Online == "" {
		r.Online = "ONLINE"
	}
	if r.Status == "" {
		r.Status = "OK"
	}
	if r.Encode == "" {
		r.Encode = "ON"
	}
	if r.Record == "" {
		r.Record = "OFF"
	}
	b, _ := xml.MarshalIndent(r, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// DeviceControlInfo holds <Info><ControlPriority>5</ControlPriority></Info>.
type DeviceControlInfo struct {
	ControlPriority int `xml:"ControlPriority"`
}

// DeviceControlRequest represents <Control><CmdType>DeviceControl</CmdType>...</Control>.
type DeviceControlRequest struct {
	XMLName  xml.Name          `xml:"Control"`
	CmdType  string            `xml:"CmdType"`
	SN       int               `xml:"SN"`
	DeviceID string            `xml:"DeviceID"`
	PTZCmd   string            `xml:"PTZCmd"`
	Info     DeviceControlInfo `xml:"Info"`
}

func MarshalDeviceControlPTZ(sn int, channelID, ptzHex string, priority int) string {
	if priority <= 0 {
		priority = 5
	}
	b, _ := xml.MarshalIndent(DeviceControlRequest{
		CmdType:  "DeviceControl",
		SN:       sn,
		DeviceID: channelID,
		PTZCmd:   strings.ToUpper(strings.TrimSpace(ptzHex)),
		Info:     DeviceControlInfo{ControlPriority: priority},
	}, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// SimpleResponse represents <Response><CmdType>...</CmdType><SN>...</SN><DeviceID>...</DeviceID><Result>OK</Result></Response>.
type SimpleResponse struct {
	XMLName  xml.Name `xml:"Response"`
	CmdType  string   `xml:"CmdType"`
	SN       int      `xml:"SN"`
	DeviceID string   `xml:"DeviceID"`
	Result   string   `xml:"Result"`
}

func MarshalSimpleResponse(cmdType string, sn int, deviceID, result string) string {
	if result == "" {
		result = "OK"
	}
	b, _ := xml.MarshalIndent(SimpleResponse{
		CmdType: cmdType, SN: sn, DeviceID: deviceID, Result: result,
	}, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// AlarmNotify represents <Notify><CmdType>Alarm</CmdType>...</Notify>.
type AlarmNotify struct {
	XMLName          xml.Name `xml:"Notify"`
	CmdType          string   `xml:"CmdType"`
	SN               int      `xml:"SN"`
	DeviceID         string   `xml:"DeviceID"`
	AlarmPriority    string   `xml:"AlarmPriority"`
	AlarmMethod      string   `xml:"AlarmMethod"`
	AlarmTime        string   `xml:"AlarmTime"`
	AlarmDescription string   `xml:"AlarmDescription,omitempty"`
}

func MarshalAlarm(a AlarmNotify) string {
	a.CmdType = "Alarm"
	if a.AlarmPriority == "" {
		a.AlarmPriority = "2"
	}
	if a.AlarmMethod == "" {
		a.AlarmMethod = "5"
	}
	b, _ := xml.MarshalIndent(a, "", "  ")
	return manscdpHeader + string(b) + "\r\n"
}

// PTZCommand represents a decoded GB/T 28181 Annex A 8-byte PTZ instruction.
type PTZCommand struct {
	Header     byte
	VersionChk byte
	AddrLow    byte
	CmdCode    byte
	Param1     byte
	Param2     byte
	Combine2   byte
	Checksum   byte
	Hex        string
	Action     string
}

// BuildPTZCmd constructs an 8-byte GB/T 28181 PTZ command:
// [A5, 0F, addrLow, cmdCode, param1, param2, (combine2<<4)|addrHigh, sum%256].
func BuildPTZCmd(addrLow, cmdCode, param1, param2, zoomSpeed byte) PTZCommand {
	if addrLow == 0 {
		addrLow = 0x01
	}
	comb := (zoomSpeed & 0x0F) << 4
	raw := [8]byte{0xA5, 0x0F, addrLow, cmdCode, param1, param2, comb, 0}
	var sum byte
	for i := 0; i < 7; i++ {
		sum += raw[i]
	}
	raw[7] = sum
	hx := strings.ToUpper(hex.EncodeToString(raw[:]))
	return PTZCommand{
		Header:     raw[0],
		VersionChk: raw[1],
		AddrLow:    raw[2],
		CmdCode:    raw[3],
		Param1:     raw[4],
		Param2:     raw[5],
		Combine2:   raw[6],
		Checksum:   raw[7],
		Hex:        hx,
		Action:     DescribePTZCode(cmdCode, param1, param2, zoomSpeed),
	}
}

// BuildPTZAction builds an 8-byte PTZ command from a named action.
func BuildPTZAction(action string, hSpeed, vSpeed, zoomSpeed, presetID byte) PTZCommand {
	if hSpeed == 0 {
		hSpeed = 0x40
	}
	if vSpeed == 0 {
		vSpeed = 0x40
	}
	if zoomSpeed == 0 {
		zoomSpeed = 0x05
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "up":
		return BuildPTZCmd(0x01, 0x08, 0, vSpeed, 0)
	case "down":
		return BuildPTZCmd(0x01, 0x04, 0, vSpeed, 0)
	case "left":
		return BuildPTZCmd(0x01, 0x02, hSpeed, 0, 0)
	case "right":
		return BuildPTZCmd(0x01, 0x01, hSpeed, 0, 0)
	case "upleft":
		return BuildPTZCmd(0x01, 0x0A, hSpeed, vSpeed, 0)
	case "upright":
		return BuildPTZCmd(0x01, 0x09, hSpeed, vSpeed, 0)
	case "downleft":
		return BuildPTZCmd(0x01, 0x06, hSpeed, vSpeed, 0)
	case "downright":
		return BuildPTZCmd(0x01, 0x05, hSpeed, vSpeed, 0)
	case "zoomin", "zoom_in":
		return BuildPTZCmd(0x01, 0x10, 0, 0, zoomSpeed)
	case "zoomout", "zoom_out":
		return BuildPTZCmd(0x01, 0x20, 0, 0, zoomSpeed)
	case "preset_set":
		if presetID == 0 {
			presetID = 1
		}
		return BuildPTZCmd(0x01, 0x81, 0, presetID, 0)
	case "preset_call":
		if presetID == 0 {
			presetID = 1
		}
		return BuildPTZCmd(0x01, 0x82, 0, presetID, 0)
	case "preset_del":
		if presetID == 0 {
			presetID = 1
		}
		return BuildPTZCmd(0x01, 0x83, 0, presetID, 0)
	default: // "stop"
		return BuildPTZCmd(0x01, 0x00, 0, 0, 0)
	}
}

// ParsePTZCmd parses and checksum-verifies an 8-byte GB/T 28181 PTZ hex string.
func ParsePTZCmd(ptzHex string) (PTZCommand, error) {
	b, err := core.ParseHexString(ptzHex)
	if err != nil {
		return PTZCommand{}, fmt.Errorf(core.Tr("PTZ 指令 HEX 非法: %w", "Invalid PTZ hex: %w"), err)
	}
	if len(b) != 8 {
		return PTZCommand{}, fmt.Errorf(core.Tr("PTZ 指令长度必须为 8 字节，实际 %d 字节", "PTZ command must be 8 bytes, got %d"), len(b))
	}
	if b[0] != 0xA5 {
		return PTZCommand{}, fmt.Errorf(core.Tr("PTZ 指令帧头错误: 0x%02X (期望 0xA5)", "PTZ header invalid: 0x%02X (want 0xA5)"), b[0])
	}
	if (b[1] & 0x0F) != 0x0F {
		return PTZCommand{}, fmt.Errorf(core.Tr("PTZ 校验半字节错误: 0x%02X (低4位期望 0xF)", "PTZ version/check nibble invalid: 0x%02X (low nibble want 0xF)"), b[1])
	}
	var sum byte
	for i := 0; i < 7; i++ {
		sum += b[i]
	}
	if sum != b[7] {
		return PTZCommand{}, fmt.Errorf(core.Tr("PTZ 校验和错误: 收到 0x%02X, 期望 0x%02X", "PTZ checksum mismatch: got 0x%02X, want 0x%02X"), b[7], sum)
	}
	zoomSpd := (b[6] >> 4) & 0x0F
	return PTZCommand{
		Header:     b[0],
		VersionChk: b[1],
		AddrLow:    b[2],
		CmdCode:    b[3],
		Param1:     b[4],
		Param2:     b[5],
		Combine2:   b[6],
		Checksum:   b[7],
		Hex:        strings.ToUpper(hex.EncodeToString(b)),
		Action:     DescribePTZCode(b[3], b[4], b[5], zoomSpd),
	}, nil
}

// DescribePTZCode returns a bilingual human-readable description of a PTZ command.
func DescribePTZCode(cmdCode, param1, param2, zoomSpeed byte) string {
	switch cmdCode {
	case 0x00:
		return core.Tr("停止", "STOP")
	case 0x81:
		return fmt.Sprintf(core.Tr("设置预置位 %d", "SET_PRESET %d"), param2)
	case 0x82:
		return fmt.Sprintf(core.Tr("调用预置位 %d", "CALL_PRESET %d"), param2)
	case 0x83:
		return fmt.Sprintf(core.Tr("删除预置位 %d", "DEL_PRESET %d"), param2)
	}
	var parts []string
	if cmdCode&0x08 != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("上(v=%d)", "UP(v=%d)"), param2))
	}
	if cmdCode&0x04 != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("下(v=%d)", "DOWN(v=%d)"), param2))
	}
	if cmdCode&0x02 != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("左(h=%d)", "LEFT(h=%d)"), param1))
	}
	if cmdCode&0x01 != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("右(h=%d)", "RIGHT(h=%d)"), param1))
	}
	if cmdCode&0x10 != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("放大(z=%d)", "ZOOM_IN(z=%d)"), zoomSpeed))
	}
	if cmdCode&0x20 != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("缩小(z=%d)", "ZOOM_OUT(z=%d)"), zoomSpeed))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("CMD=0x%02X(p1=%d,p2=%d,z=%d)", cmdCode, param1, param2, zoomSpeed)
	}
	return strings.Join(parts, "+")
}
