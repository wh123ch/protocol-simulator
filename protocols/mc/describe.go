package mc

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeCommandFields decodes an MC/SLMP binary command body into FieldDetail rows.
func DescribeCommandFields(req []byte) []core.FieldDetail {
	if len(req) < 4 {
		return nil
	}
	cmd := binary.LittleEndian.Uint16(req[0:2])
	sub := binary.LittleEndian.Uint16(req[2:4])
	fields := []core.FieldDetail{
		{Name: "MC.Command", Raw: fmt.Sprintf("0x%04X", cmd), Value: mcCmdName(cmd)},
		{Name: "MC.Subcommand", Raw: fmt.Sprintf("0x%04X", sub), Value: map[uint16]string{0: "Word", 1: "Bit"}[sub]},
	}
	if len(req) >= 10 && (cmd == 0x0401 || cmd == 0x1401) {
		head := int(req[4]) | int(req[5])<<8 | int(req[6])<<16
		pts := binary.LittleEndian.Uint16(req[8:10])
		fields = append(fields,
			core.FieldDetail{Name: "MC.HeadDevice", Raw: fmt.Sprintf("%02X%02X%02X", req[4], req[5], req[6]), Value: fmt.Sprintf("%d", head)},
			core.FieldDetail{Name: "MC.DeviceCode", Raw: fmt.Sprintf("0x%02X", req[7]), Value: mcDevName(req[7])},
			core.FieldDetail{Name: "MC.Points", Raw: fmt.Sprintf("%d", pts), Value: fmt.Sprintf(core.Tr("%d 点", "%d pts"), pts)},
		)
	}
	return fields
}

func mcCmdName(c uint16) string {
	switch c {
	case 0x0101:
		return "CPU Model Read"
	case 0x0401:
		return "Batch Read"
	case 0x1401:
		return "Batch Write"
	default:
		return fmt.Sprintf("0x%04X", c)
	}
}

func mcDevName(d byte) string {
	switch d {
	case DevM:
		return "M"
	case DevX:
		return "X"
	case DevY:
		return "Y"
	case DevB:
		return "B"
	case DevD:
		return "D"
	case DevR:
		return "R"
	case DevZR:
		return "ZR"
	case DevW:
		return "W"
	default:
		return fmt.Sprintf("0x%02X", d)
	}
}
