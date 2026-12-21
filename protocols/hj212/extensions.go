package hj212

import (
	"strconv"
	"strings"
	"sync"
)

// SplitPackets splits a large HJ 212 packet CP payload across semicolon boundaries
// setting Flag bit 0x02 (D=2: packet sequence present) plus PNUM/PNO per HJ 212-2017 Table 4.
func SplitPackets(p Packet, maxCPLen int) []Packet {
	if maxCPLen <= 0 || len(p.CP) <= maxCPLen {
		return []Packet{p}
	}
	// Split on ';' while keeping each chunk <= maxCPLen when possible
	segs := strings.Split(p.CP, ";")
	var chunks []string
	var cur strings.Builder
	for _, seg := range segs {
		if cur.Len() > 0 && cur.Len()+1+len(seg) > maxCPLen {
			chunks = append(chunks, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(';')
		}
		cur.WriteString(seg)
	}
	if cur.Len() > 0 {
		chunks = append(chunks, cur.String())
	}
	// If single segment exceeded maxCPLen, hard-slice chunks
	if len(chunks) == 1 && len(chunks[0]) > maxCPLen {
		s := chunks[0]
		chunks = nil
		for len(s) > maxCPLen {
			chunks = append(chunks, s[:maxCPLen])
			s = s[maxCPLen:]
		}
		if len(s) > 0 {
			chunks = append(chunks, s)
		}
	}
	baseFlag, _ := strconv.Atoi(p.Flag)
	if baseFlag == 0 {
		baseFlag = 4
	}
	splitFlag := strconv.Itoa(baseFlag | 0x02) // D=2 marks PNUM/PNO present
	total := len(chunks)
	out := make([]Packet, total)
	for i, ch := range chunks {
		part := p
		part.Flag = splitFlag
		part.PNUM = total
		part.PNO = i + 1
		part.CP = ch
		out[i] = part
	}
	return out
}

// PacketAssembler reassembles fragmented HJ 212 packets keyed by QN+MN+CN.
type PacketAssembler struct {
	mu    sync.Mutex
	parts map[string]map[int]Packet
}

func NewPacketAssembler() *PacketAssembler {
	return &PacketAssembler{parts: make(map[string]map[int]Packet)}
}

// Add registers a packet. Single-packet frames pass through immediately.
// For fragmented frames (PNUM > 1), returns (merged, true) once all 1..PNUM fragments arrive.
func (a *PacketAssembler) Add(p Packet) (Packet, bool) {
	if p.PNUM <= 1 || p.PNO <= 0 || p.PNO > p.PNUM {
		return p, true
	}
	key := p.QN + "|" + p.MN + "|" + p.CN
	a.mu.Lock()
	defer a.mu.Unlock()
	bucket := a.parts[key]
	if bucket == nil {
		bucket = make(map[int]Packet, p.PNUM)
		a.parts[key] = bucket
	}
	bucket[p.PNO] = p
	if len(bucket) < p.PNUM {
		return Packet{}, false
	}
	var cps []string
	for i := 1; i <= p.PNUM; i++ {
		frag, ok := bucket[i]
		if !ok {
			return Packet{}, false
		}
		cps = append(cps, frag.CP)
	}
	delete(a.parts, key)
	merged := p
	merged.CP = strings.Join(cps, ";")
	merged.PNUM = 0
	merged.PNO = 0
	return merged, true
}

// BuildExeRtnPacket builds a CN=9012 async execution result packet (ExeRtn=1 OK).
func BuildExeRtnPacket(req Packet, st, pw string, exeRtn int) Packet {
	return Packet{
		QN:   req.QN,
		ST:   st,
		CN:   "9012",
		PW:   pw,
		MN:   req.MN,
		Flag: "4",
		CP:   "ExeRtn=" + strconv.Itoa(exeRtn),
	}
}
