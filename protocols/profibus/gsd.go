package profibus

import (
	"strconv"
	"strings"
)

type GSDModule struct {
	Name   string `json:"name"`
	CfgHex string `json:"cfgHex"`
}

type GSDSummary struct {
	VendorName   string      `json:"vendorName"`
	ModelName    string      `json:"modelName"`
	IdentNumber  string      `json:"identNumber"`
	MaxInputLen  int         `json:"maxInputLen"`
	MaxOutputLen int         `json:"maxOutputLen"`
	DPV1Slave    bool        `json:"dpv1Slave"`
	FreezeSupp   bool        `json:"freezeSupp"`
	SyncSupp     bool        `json:"syncSupp"`
	Modules      []GSDModule `json:"modules"`
}

// ParseGSD extracts core metadata and module Chk_Cfg identifiers from a GSD text file
// (pyprofibus gsd_parser.py:61, 152-194).
func ParseGSD(text string) GSDSummary {
	var sum GSDSummary
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := raw
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		unq := strings.Trim(val, `"`)
		switch key {
		case "vendor_name":
			sum.VendorName = unq
		case "model_name":
			sum.ModelName = unq
		case "ident_number":
			sum.IdentNumber = unq
		case "max_input_len":
			sum.MaxInputLen, _ = strconv.Atoi(val)
		case "max_output_len":
			sum.MaxOutputLen, _ = strconv.Atoi(val)
		case "dpv1_slave":
			sum.DPV1Slave = val == "1"
		case "freeze_mode_supp":
			sum.FreezeSupp = val == "1"
		case "sync_mode_supp":
			sum.SyncSupp = val == "1"
		case "module":
			q1 := strings.Index(val, `"`)
			q2 := -1
			if q1 >= 0 {
				if rel := strings.Index(val[q1+1:], `"`); rel >= 0 {
					q2 = q1 + 1 + rel
				}
			}
			if q1 >= 0 && q2 > q1 {
				name := val[q1+1 : q2]
				rest := strings.ReplaceAll(strings.TrimSpace(val[q2+1:]), ",", " ")
				parts := strings.Fields(rest)
				var hexBytes []string
				for _, p := range parts {
					p = strings.TrimPrefix(strings.TrimPrefix(p, "0x"), "0X")
					if len(p) == 1 {
						p = "0" + p
					}
					if len(p) == 2 {
						hexBytes = append(hexBytes, strings.ToUpper(p))
					}
				}
				sum.Modules = append(sum.Modules, GSDModule{Name: name, CfgHex: strings.Join(hexBytes, " ")})
			}
		}
	}
	return sum
}
