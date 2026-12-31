package s7plus

import (
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// DefaultTags provides a rich symbolic DB/M/I/Q object tree for S7-1200/1500 simulation.
func DefaultTags() []TagConfig {
	return []TagConfig{
		{Name: "DB1.MotorRun", Area: "DB", DBNumber: 1, LID: 9, Offset: "0.0", DataType: "Bool", Value: "true", Comment: "主电机运行状态 / Motor running"},
		{Name: "DB1.Temp", Area: "DB", DBNumber: 1, LID: 12, Offset: "2.0", DataType: "Real", Value: "42.5", Comment: "反应釜温度(℃) / Reactor temperature"},
		{Name: "DB1.Pressure", Area: "DB", DBNumber: 1, LID: 13, Offset: "6.0", DataType: "Real", Value: "1.35", Comment: "管线压力(MPa) / Line pressure"},
		{Name: "DB1.Setpoint", Area: "DB", DBNumber: 1, LID: 14, Offset: "10.0", DataType: "Real", Value: "45.0", Comment: "温度设定值(℃) / Temp setpoint"},
		{Name: "DB1.Counter", Area: "DB", DBNumber: 1, LID: 15, Offset: "14.0", DataType: "DInt", Value: "1024", Comment: "生产计数 / Production counter"},
		{Name: "DB1.Label", Area: "DB", DBNumber: 1, LID: 16, Offset: "18.0", DataType: "WString", Value: "LINE-A-BATCH-01", Comment: "批次标签 / Batch label"},
		{Name: "DB1.StatusWord", Area: "DB", DBNumber: 1, LID: 17, Offset: "50.0", DataType: "Word", Value: "0x00A5", Comment: "设备状态字 / Status word"},
		{Name: "DB2.Mode", Area: "DB", DBNumber: 2, LID: 10, Offset: "0.0", DataType: "Int", Value: "2", Comment: "运行模式(1手动/2自动) / Operating mode"},
		{Name: "DB2.CycleMs", Area: "DB", DBNumber: 2, LID: 12, Offset: "2.0", DataType: "UDInt", Value: "500", Comment: "控制周期(ms) / Cycle time"},
		{Name: "M.Flag0", Area: "M", LID: 1, Offset: "0.0", DataType: "Bool", Value: "false", Comment: "标志位 M0.0 / Merker bit"},
		{Name: "M.MW100", Area: "M", LID: 100, Offset: "100.0", DataType: "Int", Value: "1001", Comment: "HMI 示例字 MW100 / Sample word"},
		{Name: "I.StartBtn", Area: "I", LID: 1, Offset: "0.0", DataType: "Bool", Value: "true", ReadOnly: true, Comment: "启动按钮输入 / Start button"},
		{Name: "Q.ValveOut", Area: "Q", LID: 1, Offset: "0.0", DataType: "Bool", Value: "false", Comment: "阀门控制输出 / Valve output"},
	}
}

// TagView is the live runtime view pushed to the GUI.
type TagView struct {
	Name      string `json:"name"`
	Area      string `json:"area"`
	DBNumber  int    `json:"dbNumber"`
	LID       uint32 `json:"lid"`
	CRC       uint32 `json:"crc"`
	CRCHex    string `json:"crcHex"`
	Offset    string `json:"offset"`
	DataType  string `json:"dataType"`
	Value     string `json:"value"`
	ReadOnly  bool   `json:"readOnly"`
	Comment   string `json:"comment"`
}

func normalizeAreaName(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DB", "I", "Q", "M", "C", "T":
		return strings.ToUpper(strings.TrimSpace(s))
	default:
		return "DB"
	}
}

func normalizeDataTypeName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "bool":
		return "Bool"
	case "usint":
		return "USInt"
	case "sint":
		return "SInt"
	case "byte":
		return "Byte"
	case "uint":
		return "UInt"
	case "int":
		return "Int"
	case "word":
		return "Word"
	case "udint":
		return "UDInt"
	case "dint":
		return "DInt"
	case "dword":
		return "DWord"
	case "ulint":
		return "ULInt"
	case "lint":
		return "LInt"
	case "lword":
		return "LWord"
	case "real", "float":
		return "Real"
	case "lreal", "double":
		return "LReal"
	case "wstring", "string", "s7string":
		return "WString"
	case "blob", "hex":
		return "Blob"
	default:
		return "DInt"
	}
}

// DataTypeCodeByName maps canonical type name to OMS+ wire datatype code.
func DataTypeCodeByName(s string) byte {
	switch normalizeDataTypeName(s) {
	case "Bool":
		return TypeBool
	case "USInt":
		return TypeUSInt
	case "SInt":
		return TypeSInt
	case "Byte":
		return TypeByte
	case "UInt":
		return TypeUInt
	case "Int":
		return TypeInt
	case "Word":
		return TypeWord
	case "UDInt":
		return TypeUDInt
	case "DInt":
		return TypeDInt
	case "DWord":
		return TypeDWord
	case "ULInt":
		return TypeULInt
	case "LInt":
		return TypeLInt
	case "LWord":
		return TypeLWord
	case "Real":
		return TypeReal
	case "LReal":
		return TypeLReal
	case "WString":
		return TypeWString
	case "Blob":
		return TypeBlob
	default:
		return TypeDInt
	}
}

// ParseTagValue converts a user/config string into a typed OMS+ Value.
func ParseTagValue(dtName, raw string) (Value, error) {
	dt := DataTypeCodeByName(dtName)
	s := strings.TrimSpace(raw)
	v := Value{DataType: dt}
	switch dt {
	case TypeBool:
		b, err := parseBool(s)
		if err != nil {
			return v, err
		}
		v.BoolVal = b
		if b {
			v.UintVal = 1
		}
	case TypeUSInt, TypeByte, TypeUInt, TypeWord, TypeUDInt, TypeDWord, TypeULInt, TypeLWord:
		u, err := strconv.ParseUint(s, 0, 64)
		if err != nil {
			return v, fmt.Errorf(core.Tr("无效无符号整数 %q: %w", "Invalid unsigned integer %q: %w"), raw, err)
		}
		v.UintVal = u
	case TypeSInt, TypeInt, TypeDInt, TypeLInt:
		iv, err := strconv.ParseInt(s, 0, 64)
		if err != nil {
			return v, fmt.Errorf(core.Tr("无效有符号整数 %q: %w", "Invalid signed integer %q: %w"), raw, err)
		}
		v.IntVal = iv
	case TypeReal, TypeLReal:
		fv, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return v, fmt.Errorf(core.Tr("无效浮点数 %q: %w", "Invalid float %q: %w"), raw, err)
		}
		v.FloatVal = fv
	case TypeWString:
		v.StrVal = raw
	case TypeBlob:
		b, err := core.ParseHexString(raw)
		if err != nil {
			return v, err
		}
		v.BytesVal = b
	default:
		iv, err := strconv.ParseInt(s, 0, 64)
		if err != nil {
			return v, err
		}
		v.IntVal = iv
	}
	return v, nil
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on", "yes":
		return true, nil
	case "0", "false", "off", "no":
		return false, nil
	default:
		return false, fmt.Errorf(core.Tr("无效布尔值 %q", "Invalid boolean value %q"), s)
	}
}

// NumericFromValue extracts a float64 representation for simLoop updates.
func NumericFromValue(v Value) float64 {
	switch v.DataType {
	case TypeBool:
		if v.BoolVal || v.UintVal != 0 {
			return 1
		}
		return 0
	case TypeReal, TypeLReal:
		return v.FloatVal
	case TypeSInt, TypeInt, TypeDInt, TypeLInt:
		return float64(v.IntVal)
	default:
		return float64(v.UintVal)
	}
}

// ValueFromNumeric converts a float64 generated by core.EvalSimValue back into a Value of dt.
func ValueFromNumeric(dtName string, x float64) Value {
	dt := DataTypeCodeByName(dtName)
	v := Value{DataType: dt}
	switch dt {
	case TypeBool:
		v.BoolVal = x >= 0.5
		if v.BoolVal {
			v.UintVal = 1
		}
	case TypeReal:
		v.FloatVal = float64(float32(x))
	case TypeLReal:
		v.FloatVal = x
	case TypeSInt, TypeInt, TypeDInt, TypeLInt:
		v.IntVal = int64(x)
	case TypeUSInt, TypeByte, TypeUInt, TypeWord, TypeUDInt, TypeDWord, TypeULInt, TypeLWord:
		if x < 0 {
			x = 0
		}
		v.UintVal = uint64(x)
	default:
		v.IntVal = int64(x)
	}
	return v
}

// ParseExploreAreaHex parses strings like "0x00000003", "92000001", "DB1", "I", "Q", "M".
func ParseExploreAreaHex(s string) uint32 {
	t := strings.ToUpper(strings.TrimSpace(s))
	switch t {
	case "", "ROOT", "ASROOT":
		return ExploreRootObj
	case "I":
		return 0x90010000
	case "Q":
		return 0x90020000
	case "M":
		return 0x90030000
	case "T":
		return 0x90050000
	case "C":
		return 0x90060000
	}
	if strings.HasPrefix(t, "DB") {
		if n, err := strconv.Atoi(strings.TrimPrefix(t, "DB")); err == nil && n > 0 && n <= 65535 {
			return (uint32(ExploreClassDB) << 24) | uint32(n)
		}
	}
	t = strings.TrimPrefix(t, "0X")
	if u, err := strconv.ParseUint(t, 16, 32); err == nil {
		return uint32(u)
	}
	return ExploreRootObj
}

// TagKey builds the canonical wire lookup key for (area, dbNum, lid).
func TagKey(area string, dbNum int, lid uint32) string {
	return fmt.Sprintf("%s:%d:%d", strings.ToUpper(area), dbNum, lid)
}
