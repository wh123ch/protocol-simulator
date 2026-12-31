package iccp

import (
	"fmt"

	"protosim/protocols/mms"
)

// Independent ISO 9506-2 TypeDescription builders for IEC 60870-6-503/-802:2014.
// Deliberately separate from protocols/mms/mms_types.go (which writes float32 formatWidth=24
// and hardcoded visible-string(64)) so protocols/mms stays untouched while ICCP emits exact
// ISO 9506-2 signatures (float32 formatWidth=32, exponentWidth=8, negative variable-length strings).

func tsBoolean() []byte {
	return mms.EncodeContext(3, false, nil)
}

func tsBitString(size int64) []byte {
	return mms.EncodeContext(4, false, mms.EncodeInt(size))
}

func tsInteger(bits uint64) []byte {
	return mms.EncodeContext(5, false, mms.EncodeUint(bits))
}

func tsUnsigned(bits uint64) []byte {
	return mms.EncodeContext(6, false, mms.EncodeUint(bits))
}

// tsFloatingPoint encodes ISO 9506-2 floating-point TypeDescription.
// Single precision IEEE 754: formatWidth=32, exponentWidth=8.
func tsFloatingPoint(formatWidth, exponentWidth uint64) []byte {
	return mms.EncodeContext(7, true, mms.EncodeConcat(
		mms.EncodeContext(0, false, mms.EncodeUint(formatWidth)),
		mms.EncodeContext(1, false, mms.EncodeUint(exponentWidth)),
	))
}

func tsOctetString(size int64) []byte {
	return mms.EncodeContext(9, false, mms.EncodeInt(size))
}

// tsVisibleString encodes ISO 9506-2 VisibleString TypeDescription.
// Negative size (e.g. -32, -255) denotes variable-length string with max length |size|.
func tsVisibleString(size int64) []byte {
	return mms.EncodeContext(10, false, mms.EncodeInt(size))
}

type tsComp struct {
	name string
	spec []byte
}

func tsStructure(comps ...tsComp) []byte {
	var encoded [][]byte
	for _, c := range comps {
		var parts [][]byte
		if c.name != "" {
			parts = append(parts, mms.EncodeContext(0, false, []byte(c.name)))
		}
		parts = append(parts, mms.EncodeContext(1, true, c.spec))
		encoded = append(encoded, mms.EncodeSeq(parts...))
	}
	return mms.EncodeContext(2, true, mms.EncodeConcat(
		mms.EncodeContext(0, false, mms.EncodeBool(false)), // packed = FALSE
		mms.EncodeContext(1, true, mms.EncodeConcat(encoded...)),
	))
}

func tsReal() []byte {
	return tsFloatingPoint(32, 8)
}

func tsTimestampExtended() []byte {
	return tsStructure(
		tsComp{name: "SecondSinceEpoch", spec: tsInteger(32)},
		tsComp{name: "Milliseconds", spec: tsInteger(16)},
	)
}

// EncodeObjectNameTypeSpec returns the exact 3-field (or compat 2-field) ObjectName TypeDescription.
func EncodeObjectNameTypeSpec(twoField bool) []byte {
	if twoField {
		return tsStructure(
			tsComp{name: "DomainID", spec: tsVisibleString(-32)},
			tsComp{name: "Name", spec: tsVisibleString(-32)},
		)
	}
	return tsStructure(
		tsComp{name: "Scope", spec: tsUnsigned(8)},
		tsComp{name: "DomainID", spec: tsVisibleString(-32)},
		tsComp{name: "Name", spec: tsVisibleString(-32)},
	)
}

// EncodePointTypeSpec returns the canonical IEC 60870-6-503/-802:2014 TypeDescription for all 20 Data_* types.
func EncodePointTypeSpec(pointType string) []byte {
	real := tsReal()
	int32s := tsInteger(32)
	uint16s := tsUnsigned(16)
	bits8 := tsBitString(8)
	tsExt := tsTimestampExtended()

	switch pointType {
	case TypeReal:
		return real
	case TypeDiscrete:
		return int32s
	case TypeState:
		return bits8
	case TypeStateSupplemental:
		return bits8

	case TypeRealQ:
		return tsStructure(tsComp{spec: real}, tsComp{spec: bits8})
	case TypeDiscreteQ:
		return tsStructure(tsComp{spec: int32s}, tsComp{spec: bits8})
	case TypeStateQ:
		return tsStructure(tsComp{spec: bits8}, tsComp{spec: bits8})
	case TypeStateSupplementalQ:
		return tsStructure(tsComp{spec: bits8}, tsComp{spec: bits8})

	case TypeRealQTimeTag:
		return tsStructure(tsComp{spec: real}, tsComp{spec: int32s}, tsComp{spec: bits8})
	case TypeDiscreteQTimeTag:
		return tsStructure(tsComp{spec: int32s}, tsComp{spec: int32s}, tsComp{spec: bits8})
	case TypeStateQTimeTag:
		return tsStructure(tsComp{spec: int32s}, tsComp{spec: bits8})
	case TypeStateSupplementalQTimeTag:
		return tsStructure(tsComp{spec: bits8}, tsComp{spec: int32s}, tsComp{spec: bits8})

	case TypeRealExtended:
		return tsStructure(tsComp{spec: real}, tsComp{spec: int32s}, tsComp{spec: bits8}, tsComp{spec: uint16s})
	case TypeDiscreteExtended:
		return tsStructure(tsComp{spec: int32s}, tsComp{spec: int32s}, tsComp{spec: bits8}, tsComp{spec: uint16s})
	case TypeStateExtended:
		return tsStructure(tsComp{spec: int32s}, tsComp{spec: bits8}, tsComp{spec: uint16s})
	case TypeStateSupplementalExtended:
		return tsStructure(tsComp{spec: bits8}, tsComp{spec: int32s}, tsComp{spec: bits8}, tsComp{spec: uint16s})

	case TypeRealQTimeTagExtended:
		return tsStructure(tsComp{spec: real}, tsComp{spec: tsExt}, tsComp{spec: bits8})
	case TypeDiscreteQTimeTagExtended:
		return tsStructure(tsComp{spec: int32s}, tsComp{spec: tsExt}, tsComp{spec: bits8})
	case TypeStateQTimeTagExtended:
		return tsStructure(tsComp{spec: tsExt}, tsComp{spec: bits8})
	case TypeStateSuppQTimeTagExtended:
		return tsStructure(tsComp{spec: bits8}, tsComp{spec: tsExt}, tsComp{spec: bits8})

	default:
		return real
	}
}

// EncodeDSTransferSetTypeSpec returns the 13-field DSTransferSet TypeDescription.
func EncodeDSTransferSetTypeSpec(twoField bool) []byte {
	return tsStructure(
		tsComp{name: "DataSetName", spec: EncodeObjectNameTypeSpec(twoField)},
		tsComp{name: "StartTime", spec: tsInteger(32)},
		tsComp{name: "Interval", spec: tsInteger(32)},
		tsComp{name: "TLE", spec: tsInteger(32)},
		tsComp{name: "BufferTime", spec: tsInteger(32)},
		tsComp{name: "IntegrityCheck", spec: tsInteger(32)},
		tsComp{name: "DSConditionsRequested", spec: tsBitString(5)},
		tsComp{name: "BlockData", spec: tsBoolean()},
		tsComp{name: "Critical", spec: tsBoolean()},
		tsComp{name: "RBE", spec: tsBoolean()},
		tsComp{name: "AllChangesReported", spec: tsBoolean()},
		tsComp{name: "Status", spec: tsBoolean()},
		tsComp{name: "EventCodeRequested", spec: tsInteger(16)},
	)
}

// EncodeSpecialVarTypeSpec returns the exact TypeDescription for TASE.2 special variables.
func EncodeSpecialVarTypeSpec(name string, twoField bool) ([]byte, bool) {
	switch name {
	case VarTASE2Version, VarLegacyTASE2Version:
		return tsStructure(
			tsComp{name: "MajorVersionNumber", spec: tsInteger(32)},
			tsComp{name: "MinorVersionNumber", spec: tsInteger(32)},
		), true
	case VarSupportedFeatures:
		return tsBitString(12), true
	case VarBilateralTableID:
		return tsVisibleString(-32), true
	case VarNextDSTransferSet, VarTransferSetName:
		return EncodeObjectNameTypeSpec(twoField), true
	case VarTransferSetTime:
		return tsInteger(32), true
	case VarDSConditionsDetect:
		return tsBitString(5), true
	case VarEventCodeDetected:
		return tsInteger(16), true
	case VarIMTransferSet:
		return tsBoolean(), true
	case VarInfoMessHeader:
		return tsStructure(
			tsComp{name: "InfoReference", spec: tsInteger(32)},
			tsComp{name: "LocalReference", spec: tsInteger(32)},
			tsComp{name: "MessageID", spec: tsInteger(32)},
			tsComp{name: "MessageSize", spec: tsInteger(32)},
		), true
	case VarTransferReportACK, VarTransferReportNACK:
		return tsStructure(
			tsComp{name: "TransferSetName", spec: EncodeObjectNameTypeSpec(twoField)},
			tsComp{name: "TransferSetTimeStamp", spec: tsInteger(32)},
		), true
	}
	if capBytes, ok := ParseInfoBuffCapacity(name); ok {
		return tsOctetString(int64(capBytes)), true
	}
	return nil, false
}

// EncodeDeviceTypeSpec returns TypeDescription for Block 5 control, SBO, and Tag objects.
func EncodeDeviceTypeSpec(devType string) []byte {
	switch devType {
	case DevTypeSetpointReal:
		return tsReal()
	default:
		return tsInteger(16)
	}
}

func EncodeSBOTypeSpec() []byte {
	return tsInteger(16)
}

func EncodeTagTypeSpec() []byte {
	return tsStructure(
		tsComp{name: "Flags", spec: tsBitString(3)},
		tsComp{name: "Reason", spec: tsVisibleString(-255)},
	)
}

// EncodeGetVarAccessAttrsRspExact builds a GetVariableAccessAttributes Confirmed-Response
// carrying an exact ISO 9506-2 TypeDescription TLV.
func EncodeGetVarAccessAttrsRspExact(invokeID uint32, deletable bool, typeSpec []byte) []byte {
	body := mms.EncodeConcat(
		mms.EncodeContext(0, false, mms.EncodeBool(deletable)),
		mms.EncodeContext(2, true, typeSpec),
	)
	return mms.EncodeConfirmedResponse(invokeID, mms.SvcGetVariableAccessAttributes, true, body)
}

// SummarizeTypeSpecTLV recursively formats a TypeDescription TLV for client display and logs.
func SummarizeTypeSpecTLV(tlv mms.TLV) string {
	switch tlv.Number {
	case 2: // structure
		sub, err := mms.DecodeAllTLVs(tlv.Value)
		if err != nil {
			return "structure"
		}
		var comps []string
		for _, f := range sub {
			if !f.Match(mms.ClassContext, 1) {
				continue
			}
			items, err := mms.DecodeAllTLVs(f.Value)
			if err != nil {
				continue
			}
			for _, it := range items {
				if !it.Match(mms.ClassUniversal, mms.TagSequence) {
					continue
				}
				cf, err := mms.DecodeAllTLVs(it.Value)
				if err != nil {
					continue
				}
				var cname string
				var cspec string
				for _, x := range cf {
					if x.Match(mms.ClassContext, 0) {
						cname = string(x.Value)
					} else if x.Match(mms.ClassContext, 1) {
						if inner, _, err := mms.DecodeTLV(x.Value); err == nil {
							cspec = SummarizeTypeSpecTLV(inner)
						}
					}
				}
				if cname != "" {
					comps = append(comps, cname+":"+cspec)
				} else if cspec != "" {
					comps = append(comps, cspec)
				}
			}
		}
		return "structure{" + joinComma(comps) + "}"
	case 3:
		return "boolean"
	case 4:
		return fmt.Sprintf("bit-string(%d)", mms.DecodeInt(tlv.Value))
	case 5:
		return fmt.Sprintf("integer(%d)", mms.DecodeUint(tlv.Value))
	case 6:
		return fmt.Sprintf("unsigned(%d)", mms.DecodeUint(tlv.Value))
	case 7:
		sub, _ := mms.DecodeAllTLVs(tlv.Value)
		var fw, ew uint64
		for _, f := range sub {
			if f.Match(mms.ClassContext, 0) {
				fw = mms.DecodeUint(f.Value)
			} else if f.Match(mms.ClassContext, 1) {
				ew = mms.DecodeUint(f.Value)
			}
		}
		return fmt.Sprintf("float(format=%d,exp=%d)", fw, ew)
	case 9:
		return fmt.Sprintf("octet-string(%d)", mms.DecodeInt(tlv.Value))
	case 10:
		return fmt.Sprintf("visible-string(%d)", mms.DecodeInt(tlv.Value))
	default:
		return mms.DecodeTypeSpec(tlv)
	}
}

func joinComma(items []string) string {
	if len(items) == 0 {
		return ""
	}
	out := items[0]
	for i := 1; i < len(items); i++ {
		out += ", " + items[i]
	}
	return out
}
