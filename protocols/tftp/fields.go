package tftp

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func fmtHex(b []byte) string {
	if len(b) > 64 {
		return strings.ToUpper(hex.EncodeToString(b[:64])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeTFTPPacket decodes any raw TFTP UDP datagram (including malformed/short packets)
// into non-empty FieldDetail entries for the UI log inspector.
func DescribeTFTPPacket(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < 2 {
		return fmt.Sprintf(core.Tr("TFTP 异常短包 (%dB)", "TFTP malformed short packet (%dB)"), len(raw)), "ERR", []core.FieldDetail{
			{Name: "TFTP.Raw", Raw: fmtHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "TFTP.Error", Raw: "SHORT", Value: core.Tr("报文长度不足 2 字节 Opcode", "Packet shorter than 2-byte Opcode")},
		}, true
	}
	p, err := DecodePacket(raw)
	if err != nil {
		return core.Tr("TFTP 解析失败: ", "TFTP parse failed: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "TFTP.Opcode", Raw: fmt.Sprintf("0x%04X (%d)", p.Opcode, p.Opcode), Value: OpcodeName(p.Opcode)},
			{Name: "TFTP.Raw", Raw: fmtHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "TFTP.Error", Raw: "INVALID", Value: err.Error()},
		}, true
	}

	opField := core.FieldDetail{
		Name:  "TFTP.Opcode",
		Raw:   fmt.Sprintf("0x%04X (%d)", p.Opcode, p.Opcode),
		Value: OpcodeName(p.Opcode),
	}

	switch p.Opcode {
	case OpRRQ, OpWRQ:
		fc = "RRQ"
		if p.Opcode == OpWRQ {
			fc = "WRQ"
		}
		fields = []core.FieldDetail{
			opField,
			{Name: "TFTP.Filename", Raw: p.Filename, Value: p.Filename},
			{Name: "TFTP.Mode", Raw: p.Mode, Value: modeLabel(p.Mode)},
		}
		var optText []string
		for _, o := range p.Options {
			fields = append(fields, core.FieldDetail{
				Name:  "Option." + o.Key,
				Raw:   o.Value,
				Value: fmt.Sprintf("%s=%s", o.Key, o.Value),
			})
			optText = append(optText, o.Key+"="+o.Value)
		}
		sum := fmt.Sprintf("%s file=%s mode=%s", fc, p.Filename, p.Mode)
		if len(optText) > 0 {
			sum += " [" + strings.Join(optText, ", ") + "]"
		}
		return sum, fc, fields, false

	case OpDATA:
		fc = "DATA"
		fields = []core.FieldDetail{
			opField,
			{Name: "TFTP.Block", Raw: fmt.Sprintf("0x%04X", p.Block), Value: fmt.Sprintf(core.Tr("块号 #%d", "Block #%d"), p.Block)},
			{Name: "TFTP.DataLen", Raw: fmt.Sprintf("%d", len(p.Data)), Value: fmt.Sprintf(core.Tr("%d 字节载荷", "%d-byte payload"), len(p.Data))},
		}
		if len(p.Data) > 0 {
			fields = append(fields, core.FieldDetail{
				Name:  "TFTP.DataPreview",
				Raw:   fmtHex(p.Data),
				Value: fmt.Sprintf(core.Tr("总包长 %dB", "Total length %dB"), len(raw)),
			})
		}
		return fmt.Sprintf("DATA #%d (%dB)", p.Block, len(p.Data)), fc, fields, false

	case OpACK:
		fc = "ACK"
		fields = []core.FieldDetail{
			opField,
			{Name: "TFTP.Block", Raw: fmt.Sprintf("0x%04X", p.Block), Value: fmt.Sprintf(core.Tr("确认块号 #%d", "Ack block #%d"), p.Block)},
		}
		return fmt.Sprintf("ACK #%d", p.Block), fc, fields, false

	case OpERROR:
		fc = "ERROR"
		fields = []core.FieldDetail{
			opField,
			{Name: "TFTP.ErrorCode", Raw: fmt.Sprintf("%d", p.ErrCode), Value: ErrorCodeText(p.ErrCode)},
			{Name: "TFTP.ErrorMsg", Raw: p.ErrMsg, Value: p.ErrMsg},
		}
		return fmt.Sprintf("ERROR %s: %s", ErrorCodeText(p.ErrCode), p.ErrMsg), fc, fields, true

	case OpOACK:
		fc = "OACK"
		fields = []core.FieldDetail{opField}
		var optText []string
		for _, o := range p.Options {
			fields = append(fields, core.FieldDetail{
				Name:  "Option." + o.Key,
				Raw:   o.Value,
				Value: fmt.Sprintf("%s=%s", o.Key, o.Value),
			})
			optText = append(optText, o.Key+"="+o.Value)
		}
		return fmt.Sprintf("OACK [%s]", strings.Join(optText, ", ")), fc, fields, false

	default:
		return core.Tr("未知 TFTP 报文", "Unknown TFTP packet"), "ERR", []core.FieldDetail{opField}, true
	}
}

func modeLabel(mode string) string {
	switch strings.ToLower(mode) {
	case ModeOctet:
		return core.Tr("octet (二进制原始字节)", "octet (raw binary bytes)")
	case ModeNetASCII:
		return core.Tr("netascii (NVT 文本行转换)", "netascii (NVT ASCII line conversion)")
	case ModeMail:
		return core.Tr("mail (RFC 1350 已废弃)", "mail (deprecated in RFC 1350)")
	default:
		return mode
	}
}
