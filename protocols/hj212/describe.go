package hj212

import (
	"fmt"

	"protosim/core"
)

// DescribeFields decodes an HJ 212 ASCII frame into structured FieldDetail rows.
func DescribeFields(rawLine string) []core.FieldDetail {
	p, err := DecodePacket(rawLine)
	if err != nil {
		return []core.FieldDetail{{Name: "HJ212.Error", Raw: rawLine, Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "Frame.Header", Raw: "##", Value: "起始符"},
		{Name: "QN", Raw: p.QN, Value: "请求时间戳"},
		{Name: "ST", Raw: p.ST, Value: "系统编码"},
		{Name: "CN", Raw: p.CN, Value: "命令编码"},
		{Name: "PW", Raw: p.PW, Value: "访问密码"},
		{Name: "MN", Raw: p.MN, Value: "设备唯一标识"},
		{Name: "Flag", Raw: p.Flag, Value: "分包/应答标志"},
		{Name: "CP", Raw: p.CP, Value: "指令参数数据区"},
		{Name: "CRC16", Raw: fmt.Sprintf("%04X", CRC16([]byte(fmt.Sprintf("QN=%s;ST=%s;CN=%s;PW=%s;MN=%s;Flag=%s;CP=&&%s&&", p.QN, p.ST, p.CN, p.PW, p.MN, p.Flag, p.CP)))), Value: "CRC-16/MODBUS (0xA001) 校验通过"},
	}
}
