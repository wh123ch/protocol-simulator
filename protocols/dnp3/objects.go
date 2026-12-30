package dnp3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"protosim/core"
)

// DecodedObject represents a parsed static/event/time/delay object for client UI & logs.
type DecodedObject struct {
	Group     byte    `json:"group"`
	Variation byte    `json:"variation"`
	Kind      string  `json:"kind"` // "bi"|"dbi"|"bo"|"counter"|"ai"|"ao"|"time"|"delay"|"crob"|"aob"
	Index     uint16  `json:"index"`
	ValueText string  `json:"valueText"`
	BoolVal   bool    `json:"boolVal"`
	DbiVal    byte    `json:"dbiVal"`
	UintVal   uint32  `json:"uintVal"`
	FloatVal  float64 `json:"floatVal"`
	Flags     byte    `json:"flags"`
	TimeMs    int64   `json:"timeMs"`
	TimeText  string  `json:"timeText"`
}

func groupToKind(group byte) string {
	switch group {
	case 1, 2:
		return "bi"
	case 3, 4:
		return "dbi"
	case 10, 12:
		return "bo"
	case 20, 21, 22, 23:
		return "counter"
	case 30, 31, 32, 33:
		return "ai"
	case 40, 41:
		return "ao"
	default:
		return ""
	}
}

func staticGroupForKind(kind string) byte {
	switch kind {
	case "bi":
		return 1
	case "dbi":
		return 3
	case "bo":
		return 10
	case "counter":
		return 20
	case "ai":
		return 30
	case "ao":
		return 40
	default:
		return 0
	}
}

func eventGroupForKind(kind string, frozen bool) byte {
	switch kind {
	case "bi":
		return 2
	case "dbi":
		return 4
	case "counter":
		if frozen {
			return 23
		}
		return 22
	case "ai":
		if frozen {
			return 33
		}
		return 32
	default:
		return 0
	}
}

// EncodeStaticPointBytes serializes one static point value according to (group, variation).
func EncodeStaticPointBytes(group, variation byte, p PointDef) ([]byte, error) {
	switch group {
	case 1, 10: // BI / BO
		if variation == 0 {
			variation = 2
		}
		if variation == 2 {
			f := p.Flags &^ FlagStateBit
			if p.BoolVal {
				f |= FlagStateBit
			}
			return []byte{f}, nil
		}
		return nil, fmt.Errorf(core.Tr("请使用 packed 编码处理 G%dV%d", "Use packed encoding for G%dV%d"), group, variation)

	case 3: // DBI
		if variation == 0 {
			variation = 2
		}
		if variation == 2 {
			f := (p.Flags & 0x3F) | ((p.DbiVal & 0x03) << 6)
			return []byte{f}, nil
		}
		return nil, fmt.Errorf(core.Tr("请使用 packed 编码处理 G3V%d", "Use packed encoding for G3V%d"), variation)

	case 20: // Counter
		if variation == 0 {
			variation = p.StaticVar
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], p.UintVal)
			return b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(p.UintVal))
			return b, nil
		case 5:
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b[0:4], p.UintVal)
			return b, nil
		case 6:
			b := make([]byte, 2)
			binary.LittleEndian.PutUint16(b[0:2], uint16(p.UintVal))
			return b, nil
		}

	case 21: // Frozen Counter
		if variation == 0 {
			variation = 1
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], p.FrozenUint)
			return b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(p.FrozenUint))
			return b, nil
		case 5:
			b := make([]byte, 11)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], p.FrozenUint)
			copy(b[5:11], EncodeDNPTime(p.FrozenTimeMs))
			return b, nil
		case 6:
			b := make([]byte, 9)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(p.FrozenUint))
			copy(b[3:9], EncodeDNPTime(p.FrozenTimeMs))
			return b, nil
		case 9:
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b[0:4], p.FrozenUint)
			return b, nil
		case 10:
			b := make([]byte, 2)
			binary.LittleEndian.PutUint16(b[0:2], uint16(p.FrozenUint))
			return b, nil
		}

	case 30: // Analog Input
		if variation == 0 {
			variation = p.StaticVar
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], uint32(int32(p.FloatVal)))
			return b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(int16(p.FloatVal)))
			return b, nil
		case 3:
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b[0:4], uint32(int32(p.FloatVal)))
			return b, nil
		case 4:
			b := make([]byte, 2)
			binary.LittleEndian.PutUint16(b[0:2], uint16(int16(p.FloatVal)))
			return b, nil
		case 5:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], math.Float32bits(float32(p.FloatVal)))
			return b, nil
		case 6:
			b := make([]byte, 9)
			b[0] = p.Flags
			binary.LittleEndian.PutUint64(b[1:9], math.Float64bits(p.FloatVal))
			return b, nil
		}

	case 31: // Frozen Analog Input
		if variation == 0 {
			variation = 1
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], uint32(int32(p.FrozenFloat)))
			return b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(int16(p.FrozenFloat)))
			return b, nil
		case 3:
			b := make([]byte, 11)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], uint32(int32(p.FrozenFloat)))
			copy(b[5:11], EncodeDNPTime(p.FrozenTimeMs))
			return b, nil
		case 4:
			b := make([]byte, 9)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(int16(p.FrozenFloat)))
			copy(b[3:9], EncodeDNPTime(p.FrozenTimeMs))
			return b, nil
		case 5:
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b[0:4], uint32(int32(p.FrozenFloat)))
			return b, nil
		case 6:
			b := make([]byte, 2)
			binary.LittleEndian.PutUint16(b[0:2], uint16(int16(p.FrozenFloat)))
			return b, nil
		case 7:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], math.Float32bits(float32(p.FrozenFloat)))
			return b, nil
		}

	case 40: // Analog Output Status
		if variation == 0 {
			variation = p.StaticVar
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], uint32(int32(p.FloatVal)))
			return b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = p.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(int16(p.FloatVal)))
			return b, nil
		case 3:
			b := make([]byte, 5)
			b[0] = p.Flags
			binary.LittleEndian.PutUint32(b[1:5], math.Float32bits(float32(p.FloatVal)))
			return b, nil
		case 4:
			b := make([]byte, 9)
			b[0] = p.Flags
			binary.LittleEndian.PutUint64(b[1:9], math.Float64bits(p.FloatVal))
			return b, nil
		}
	}
	return nil, fmt.Errorf(core.Tr("不支持编码静态对象 G%dV%d", "Unsupported static object encoding G%dV%d"), group, variation)
}

// EncodeStaticGroup serializes a slice of static points as one DNP3 object block.
func EncodeStaticGroup(group, variation byte, pts []PointDef) []byte {
	if len(pts) == 0 {
		return nil
	}
	// Resolve variation=0 to the first point's preferred variation (or group default).
	if variation == 0 {
		variation = pts[0].StaticVar
		if variation == 0 {
			variation = 2
		}
		if group == 21 || group == 31 {
			variation = 1
		}
	}
	// Packed bit formats for G1V1, G10V1, G3V1 (contiguous start..stop only).
	if (group == 1 || group == 10) && variation == 1 {
		start := pts[0].Index
		stop := pts[len(pts)-1].Index
		nBits := int(stop - start + 1)
		packed := make([]byte, (nBits+7)/8)
		for _, p := range pts {
			if p.BoolVal {
				off := int(p.Index - start)
				packed[off/8] |= 1 << uint(off%8)
			}
		}
		hdr := EncodeObjHeader(group, 1, QualStartStop16, uint32(start), uint32(stop), 0)
		return append(hdr, packed...)
	}
	if group == 3 && variation == 1 {
		start := pts[0].Index
		stop := pts[len(pts)-1].Index
		n := int(stop - start + 1)
		packed := make([]byte, (n+3)/4)
		for _, p := range pts {
			off := int(p.Index - start)
			packed[off/4] |= (p.DbiVal & 0x03) << uint((off%4)*2)
		}
		hdr := EncodeObjHeader(3, 1, QualStartStop16, uint32(start), uint32(stop), 0)
		return append(hdr, packed...)
	}

	// Check contiguity so we can use compact Start/Stop 16-bit header or Index16+Count16.
	contiguous := true
	for i := 1; i < len(pts); i++ {
		if pts[i].Index != pts[i-1].Index+1 {
			contiguous = false
			break
		}
	}
	if contiguous {
		out := EncodeObjHeader(group, variation, QualStartStop16, uint32(pts[0].Index), uint32(pts[len(pts)-1].Index), 0)
		for _, p := range pts {
			b, err := EncodeStaticPointBytes(group, variation, p)
			if err != nil {
				return nil
			}
			out = append(out, b...)
		}
		return out
	}
	out := EncodeObjHeader(group, variation, QualIdx16Cnt16, 0, 0, uint32(len(pts)))
	for _, p := range pts {
		b, err := EncodeStaticPointBytes(group, variation, p)
		if err != nil {
			return nil
		}
		out = AppendIndex(out, QualIdx16Cnt16, uint32(p.Index))
		out = append(out, b...)
	}
	return out
}

// EncodeEventItem encodes a single event item using its group/variation with 2-byte index prefix.
func EncodeEventItem(ev EventItem, forceVar byte) (group, variation byte, payload []byte, err error) {
	group = eventGroupForKind(ev.Kind, ev.Frozen)
	variation = forceVar
	if variation == 0 {
		variation = ev.EventVar
	}
	switch group {
	case 2: // BI Event
		if variation == 0 || variation > 3 {
			variation = 2
		}
		f := ev.Flags &^ FlagStateBit
		if ev.BoolVal {
			f |= FlagStateBit
		}
		switch variation {
		case 1:
			return 2, 1, []byte{f}, nil
		case 2:
			b := make([]byte, 7)
			b[0] = f
			copy(b[1:7], EncodeDNPTime(ev.TimeMs))
			return 2, 2, b, nil
		case 3:
			b := make([]byte, 3)
			b[0] = f
			return 2, 3, b, nil
		}
	case 4: // DBI Event
		if variation == 0 || variation > 3 {
			variation = 2
		}
		f := (ev.Flags & 0x3F) | ((ev.DbiVal & 0x03) << 6)
		switch variation {
		case 1:
			return 4, 1, []byte{f}, nil
		case 2:
			b := make([]byte, 7)
			b[0] = f
			copy(b[1:7], EncodeDNPTime(ev.TimeMs))
			return 4, 2, b, nil
		case 3:
			b := make([]byte, 3)
			b[0] = f
			return 4, 3, b, nil
		}
	case 22, 23: // Counter / Frozen Counter Event
		if variation != 1 && variation != 2 && variation != 5 && variation != 6 {
			variation = 5
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint32(b[1:5], ev.UintVal)
			return group, 1, b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(ev.UintVal))
			return group, 2, b, nil
		case 5:
			b := make([]byte, 11)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint32(b[1:5], ev.UintVal)
			copy(b[5:11], EncodeDNPTime(ev.TimeMs))
			return group, 5, b, nil
		case 6:
			b := make([]byte, 9)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(ev.UintVal))
			copy(b[3:9], EncodeDNPTime(ev.TimeMs))
			return group, 6, b, nil
		}
	case 32, 33: // Analog / Frozen Analog Event
		if variation == 0 {
			variation = 7
		}
		switch variation {
		case 1:
			b := make([]byte, 5)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint32(b[1:5], uint32(int32(ev.FloatVal)))
			return group, 1, b, nil
		case 2:
			b := make([]byte, 3)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(int16(ev.FloatVal)))
			return group, 2, b, nil
		case 3:
			b := make([]byte, 11)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint32(b[1:5], uint32(int32(ev.FloatVal)))
			copy(b[5:11], EncodeDNPTime(ev.TimeMs))
			return group, 3, b, nil
		case 4:
			b := make([]byte, 9)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint16(b[1:3], uint16(int16(ev.FloatVal)))
			copy(b[3:9], EncodeDNPTime(ev.TimeMs))
			return group, 4, b, nil
		case 5:
			b := make([]byte, 5)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint32(b[1:5], math.Float32bits(float32(ev.FloatVal)))
			return group, 5, b, nil
		case 7:
			b := make([]byte, 11)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint32(b[1:5], math.Float32bits(float32(ev.FloatVal)))
			copy(b[5:11], EncodeDNPTime(ev.TimeMs))
			return group, 7, b, nil
		case 8:
			b := make([]byte, 15)
			b[0] = ev.Flags
			binary.LittleEndian.PutUint64(b[1:9], math.Float64bits(ev.FloatVal))
			copy(b[9:15], EncodeDNPTime(ev.TimeMs))
			return group, 8, b, nil
		}
	}
	return 0, 0, nil, fmt.Errorf(core.Tr("无法编码事件 %s G%dV%d", "Cannot encode event %s G%dV%d"), ev.Kind, group, variation)
}

// EncodeEventList packs heterogeneous event items grouped by (group, variation) with QualIdx16Cnt16.
func EncodeEventList(items []EventItem, forceGroup, forceVar byte) []byte {
	var out []byte
	type gv struct{ g, v byte }
	for i := 0; i < len(items); {
		g, v, firstPayload, err := EncodeEventItem(items[i], forceVar)
		if err != nil || (forceGroup != 0 && g != forceGroup) {
			i++
			continue
		}
		key := gv{g, v}
		type entry struct {
			idx     uint16
			payload []byte
		}
		batch := []entry{{idx: items[i].Index, payload: firstPayload}}
		j := i + 1
		for j < len(items) {
			ng, nv, np, nerr := EncodeEventItem(items[j], forceVar)
			if nerr != nil || (ng != key.g || nv != key.v) {
				break
			}
			batch = append(batch, entry{idx: items[j].Index, payload: np})
			j++
		}
		out = append(out, EncodeObjHeader(key.g, key.v, QualIdx16Cnt16, 0, 0, uint32(len(batch)))...)
		for _, e := range batch {
			out = AppendIndex(out, QualIdx16Cnt16, uint32(e.idx))
			out = append(out, e.payload...)
		}
		i = j
	}
	return out
}

// DecodeResponseObjects decodes all objects inside a DNP3 Response / Unsolicited APDU body.
func DecodeResponseObjects(data []byte) ([]DecodedObject, error) {
	var out []DecodedObject
	off := 0
	for off < len(data) {
		g, v, q, start, stop, count, next, err := ReadObjRange(data, off)
		if err != nil {
			return out, err
		}
		off = next
		// Handle packed bit formats (G1V1, G10V1, G3V1).
		if (g == 1 || g == 10) && v == 1 {
			n := int(stop - start + 1)
			if q == QualCount8 || q == QualCount16 {
				n = int(count)
				start = 0
			}
			nBytes := (n + 7) / 8
			if off+nBytes > len(data) {
				return out, fmt.Errorf(core.Tr("G%dV1 packed 数据越界", "G%dV1 packed data out of bounds"), g)
			}
			for i := 0; i < n; i++ {
				bv := (data[off+i/8] & (1 << uint(i%8))) != 0
				txt := "OFF (0)"
				if bv {
					txt = "ON (1)"
				}
				out = append(out, DecodedObject{Group: g, Variation: v, Kind: groupToKind(g), Index: uint16(start + uint32(i)), BoolVal: bv, ValueText: txt})
			}
			off += nBytes
			continue
		}
		if g == 3 && v == 1 {
			n := int(stop - start + 1)
			nBytes := (n + 3) / 4
			if off+nBytes > len(data) {
				return out, errors.New(core.Tr("G3V1 packed 数据越界", "G3V1 packed data out of bounds"))
			}
			names := []string{core.Tr("中间态(0)", "Intermediate(0)"), core.Tr("分位(1)", "Off(1)"), core.Tr("合位(2)", "On(2)"), core.Tr("故障(3)", "Fault(3)")}
			for i := 0; i < n; i++ {
				dv := (data[off+i/4] >> uint((i%4)*2)) & 0x03
				out = append(out, DecodedObject{Group: g, Variation: v, Kind: "dbi", Index: uint16(start + uint32(i)), DbiVal: dv, ValueText: names[dv]})
			}
			off += nBytes
			continue
		}
		objSize, ok := StaticObjectSize(g, v)
		if !ok {
			return out, fmt.Errorf(core.Tr("暂不支持解析响应对象 G%dV%d", "Unsupported response object decoding G%dV%d"), g, v)
		}
		idxSz := PrefixIndexSize(q)
		for i := uint32(0); i < count; i++ {
			idx := start + i
			if idxSz > 0 {
				var ierr error
				idx, off, ierr = ReadIndex(data, off, q)
				if ierr != nil {
					return out, ierr
				}
			}
			if off+objSize > len(data) {
				return out, fmt.Errorf(core.Tr("对象 G%dV%d 数据越界", "Object G%dV%d data out of bounds"), g, v)
			}
			raw := data[off : off+objSize]
			off += objSize
			out = append(out, decodeSingleObject(g, v, uint16(idx), raw))
		}
	}
	return out, nil
}

func decodeSingleObject(g, v byte, idx uint16, raw []byte) DecodedObject {
	obj := DecodedObject{Group: g, Variation: v, Kind: groupToKind(g), Index: idx}
	switch g {
	case 1, 10:
		obj.Flags = raw[0]
		obj.BoolVal = raw[0]&FlagStateBit != 0
		if obj.BoolVal {
			obj.ValueText = "ON (1)"
		} else {
			obj.ValueText = "OFF (0)"
		}
	case 2:
		obj.Flags = raw[0]
		obj.BoolVal = raw[0]&FlagStateBit != 0
		if obj.BoolVal {
			obj.ValueText = "ON (1)"
		} else {
			obj.ValueText = "OFF (0)"
		}
		if v == 2 {
			obj.TimeMs = DecodeDNPTime(raw[1:7])
			obj.TimeText = FormatDNPTime(obj.TimeMs)
		}
	case 3:
		obj.Flags = raw[0]
		obj.DbiVal = (raw[0] >> 6) & 0x03
		names := []string{core.Tr("中间态(0)", "Intermediate(0)"), core.Tr("分位(1)", "Off(1)"), core.Tr("合位(2)", "On(2)"), core.Tr("故障(3)", "Fault(3)")}
		obj.ValueText = names[obj.DbiVal]
	case 4:
		obj.Flags = raw[0]
		obj.DbiVal = (raw[0] >> 6) & 0x03
		names := []string{core.Tr("中间态(0)", "Intermediate(0)"), core.Tr("分位(1)", "Off(1)"), core.Tr("合位(2)", "On(2)"), core.Tr("故障(3)", "Fault(3)")}
		obj.ValueText = names[obj.DbiVal]
		if v == 2 {
			obj.TimeMs = DecodeDNPTime(raw[1:7])
			obj.TimeText = FormatDNPTime(obj.TimeMs)
		}
	case 12:
		if c, err := DecodeCROB(raw); err == nil {
			obj.ValueText = fmt.Sprintf("code=0x%02X cnt=%d on=%d off=%d %s", c.Code, c.Count, c.OnTime, c.OffTime, ControlStatusName(c.Status))
		}
	case 20, 21, 22, 23:
		switch v {
		case 1:
			obj.Flags = raw[0]
			obj.UintVal = binary.LittleEndian.Uint32(raw[1:5])
		case 2:
			obj.Flags = raw[0]
			obj.UintVal = uint32(binary.LittleEndian.Uint16(raw[1:3]))
		case 5:
			if g == 20 {
				obj.UintVal = binary.LittleEndian.Uint32(raw[0:4])
			} else {
				obj.Flags = raw[0]
				obj.UintVal = binary.LittleEndian.Uint32(raw[1:5])
				obj.TimeMs = DecodeDNPTime(raw[5:11])
				obj.TimeText = FormatDNPTime(obj.TimeMs)
			}
		case 6:
			if g == 20 {
				obj.UintVal = uint32(binary.LittleEndian.Uint16(raw[0:2]))
			} else {
				obj.Flags = raw[0]
				obj.UintVal = uint32(binary.LittleEndian.Uint16(raw[1:3]))
				obj.TimeMs = DecodeDNPTime(raw[3:9])
				obj.TimeText = FormatDNPTime(obj.TimeMs)
			}
		case 9:
			obj.UintVal = binary.LittleEndian.Uint32(raw[0:4])
		case 10:
			obj.UintVal = uint32(binary.LittleEndian.Uint16(raw[0:2]))
		}
		obj.FloatVal = float64(obj.UintVal)
		obj.ValueText = fmt.Sprintf("%d", obj.UintVal)
	case 30, 31, 32, 33, 40:
		switch v {
		case 1:
			obj.Flags = raw[0]
			obj.FloatVal = float64(int32(binary.LittleEndian.Uint32(raw[1:5])))
			obj.ValueText = fmt.Sprintf("%d", int32(obj.FloatVal))
		case 2:
			obj.Flags = raw[0]
			obj.FloatVal = float64(int16(binary.LittleEndian.Uint16(raw[1:3])))
			obj.ValueText = fmt.Sprintf("%d", int16(obj.FloatVal))
		case 3:
			if g == 30 {
				obj.FloatVal = float64(int32(binary.LittleEndian.Uint32(raw[0:4])))
				obj.ValueText = fmt.Sprintf("%d", int32(obj.FloatVal))
			} else if g == 40 {
				obj.Flags = raw[0]
				obj.FloatVal = float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[1:5])))
				obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
			} else {
				obj.Flags = raw[0]
				obj.FloatVal = float64(int32(binary.LittleEndian.Uint32(raw[1:5])))
				obj.TimeMs = DecodeDNPTime(raw[5:11])
				obj.TimeText = FormatDNPTime(obj.TimeMs)
				obj.ValueText = fmt.Sprintf("%d", int32(obj.FloatVal))
			}
		case 4:
			if g == 30 {
				obj.FloatVal = float64(int16(binary.LittleEndian.Uint16(raw[0:2])))
				obj.ValueText = fmt.Sprintf("%d", int16(obj.FloatVal))
			} else if g == 40 {
				obj.Flags = raw[0]
				obj.FloatVal = math.Float64frombits(binary.LittleEndian.Uint64(raw[1:9]))
				obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
			} else {
				obj.Flags = raw[0]
				obj.FloatVal = float64(int16(binary.LittleEndian.Uint16(raw[1:3])))
				obj.TimeMs = DecodeDNPTime(raw[3:9])
				obj.TimeText = FormatDNPTime(obj.TimeMs)
				obj.ValueText = fmt.Sprintf("%d", int16(obj.FloatVal))
			}
		case 5:
			if g == 31 {
				obj.FloatVal = float64(int32(binary.LittleEndian.Uint32(raw[0:4])))
				obj.ValueText = fmt.Sprintf("%d", int32(obj.FloatVal))
			} else {
				obj.Flags = raw[0]
				obj.FloatVal = float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[1:5])))
				obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
			}
		case 6:
			if g == 31 {
				obj.FloatVal = float64(int16(binary.LittleEndian.Uint16(raw[0:2])))
				obj.ValueText = fmt.Sprintf("%d", int16(obj.FloatVal))
			} else {
				obj.Flags = raw[0]
				obj.FloatVal = math.Float64frombits(binary.LittleEndian.Uint64(raw[1:9]))
				obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
			}
		case 7:
			if g == 31 {
				obj.Flags = raw[0]
				obj.FloatVal = float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[1:5])))
				obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
			} else {
				obj.Flags = raw[0]
				obj.FloatVal = float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[1:5])))
				obj.TimeMs = DecodeDNPTime(raw[5:11])
				obj.TimeText = FormatDNPTime(obj.TimeMs)
				obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
			}
		case 8:
			obj.Flags = raw[0]
			obj.FloatVal = math.Float64frombits(binary.LittleEndian.Uint64(raw[1:9]))
			obj.TimeMs = DecodeDNPTime(raw[9:15])
			obj.TimeText = FormatDNPTime(obj.TimeMs)
			obj.ValueText = fmt.Sprintf("%.3f", obj.FloatVal)
		}
	case 41:
		if c, _, err := DecodeAOB(v, raw); err == nil {
			obj.Kind = "ao"
			obj.FloatVal = c.FloatVal
			if v == 1 || v == 2 {
				obj.ValueText = fmt.Sprintf("%d (%s)", c.IntVal, ControlStatusName(c.Status))
			} else {
				obj.ValueText = fmt.Sprintf("%.3f (%s)", c.FloatVal, ControlStatusName(c.Status))
			}
		}
	case 50:
		obj.Kind = "time"
		obj.TimeMs = DecodeDNPTime(raw)
		obj.TimeText = FormatDNPTime(obj.TimeMs)
		obj.ValueText = obj.TimeText
	case 52:
		obj.Kind = "delay"
		d := binary.LittleEndian.Uint16(raw)
		obj.UintVal = uint32(d)
		obj.FloatVal = float64(d)
		if v == 1 {
			obj.ValueText = fmt.Sprintf("%d s", d)
		} else {
			obj.ValueText = fmt.Sprintf("%d ms", d)
		}
	}
	return obj
}
