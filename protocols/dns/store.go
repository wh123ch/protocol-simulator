package dns

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"

	"protosim/core"
)

const maxQueryLogEntries = 200

// QueryLogEntry records a single DNS query processed by the server for UI inspection.
type QueryLogEntry struct {
	Time        string  `json:"time"`
	Peer        string  `json:"peer"`
	Transport   string  `json:"transport"`
	ID          uint16  `json:"id"`
	QName       string  `json:"qname"`
	QType       string  `json:"qtype"`
	RCode       string  `json:"rcode"`
	Answers     int     `json:"answers"`
	Truncated   bool    `json:"truncated"`
	EDNS        bool    `json:"edns"`
	LatencyMs   float64 `json:"latencyMs"`
}

// ZoneStore manages authoritative zones, resource records, and query logs.
type ZoneStore struct {
	mu      sync.RWMutex
	zones   []ZoneConfig
	records []DNSRecord
	queries []QueryLogEntry
	nextID  uint64
}

func NewZoneStore(zones []ZoneConfig, records []DNSRecord) *ZoneStore {
	zs := &ZoneStore{}
	zs.Load(zones, records)
	return zs
}

func (zs *ZoneStore) Load(zones []ZoneConfig, records []DNSRecord) {
	zs.mu.Lock()
	defer zs.mu.Unlock()
	zs.zones = make([]ZoneConfig, len(zones))
	copy(zs.zones, zones)
	zs.records = make([]DNSRecord, len(records))
	copy(zs.records, records)
	zs.nextID = uint64(len(records)) + 1
}

func (zs *ZoneStore) Export() ([]ZoneConfig, []DNSRecord) {
	zs.mu.RLock()
	defer zs.mu.RUnlock()
	z := make([]ZoneConfig, len(zs.zones))
	copy(z, zs.zones)
	r := make([]DNSRecord, len(zs.records))
	copy(r, zs.records)
	return z, r
}

func (zs *ZoneStore) UpsertZone(z ZoneConfig) error {
	z.Origin = NormalizeDomainName(z.Origin)
	if z.Origin == "" {
		return errors.New(core.Tr("区域名不能为空", "Zone origin cannot be empty"))
	}
	if z.MName == "" {
		z.MName = "ns1." + strings.TrimPrefix(z.Origin, ".")
	} else {
		z.MName = NormalizeDomainName(z.MName)
	}
	if z.RName == "" {
		z.RName = "admin." + strings.TrimPrefix(z.Origin, ".")
	} else {
		z.RName = NormalizeDomainName(z.RName)
	}
	if z.Serial == 0 {
		z.Serial = 2027010101
	}
	if z.Refresh == 0 {
		z.Refresh = 3600
	}
	if z.Retry == 0 {
		z.Retry = 600
	}
	if z.Expire == 0 {
		z.Expire = 604800
	}
	if z.Minimum == 0 {
		z.Minimum = 300
	}
	if z.DefaultTTL == 0 {
		z.DefaultTTL = 300
	}
	z.NegativeRCode = strings.ToUpper(strings.TrimSpace(z.NegativeRCode))

	zs.mu.Lock()
	defer zs.mu.Unlock()
	for i := range zs.zones {
		if zs.zones[i].Origin == z.Origin {
			zs.zones[i] = z
			return nil
		}
	}
	zs.zones = append(zs.zones, z)
	return nil
}

func (zs *ZoneStore) DeleteZone(origin string) error {
	norm := NormalizeDomainName(origin)
	zs.mu.Lock()
	defer zs.mu.Unlock()
	idx := -1
	for i := range zs.zones {
		if zs.zones[i].Origin == norm {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf(core.Tr("未找到区域 %s", "Zone %s not found"), origin)
	}
	zs.zones = append(zs.zones[:idx], zs.zones[idx+1:]...)
	kept := zs.records[:0]
	for _, r := range zs.records {
		if r.Zone != norm {
			kept = append(kept, r)
		}
	}
	zs.records = kept
	return nil
}

func (zs *ZoneStore) UpsertRecord(rec DNSRecord) (DNSRecord, error) {
	if err := ValidateRecord(rec); err != nil {
		return rec, err
	}
	rec.Name = NormalizeDomainName(rec.Name)
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	rec.Class = strings.ToUpper(strings.TrimSpace(rec.Class))
	if rec.Class == "" {
		rec.Class = "IN"
	}
	if rec.Type == "NS" || rec.Type == "CNAME" || rec.Type == "PTR" || rec.Type == "MX" || rec.Type == "SRV" {
		rec.Value = NormalizeDomainName(rec.Value)
	}

	zs.mu.Lock()
	defer zs.mu.Unlock()
	if rec.Zone == "" || rec.Zone == "." {
		if z := zs.findLongestZoneLocked(rec.Name); z != nil {
			rec.Zone = z.Origin
		} else {
			rec.Zone = rec.Name
		}
	} else {
		rec.Zone = NormalizeDomainName(rec.Zone)
	}
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("rr-%d", zs.nextID)
		zs.nextID++
		zs.records = append(zs.records, rec)
		return rec, nil
	}
	for i := range zs.records {
		if zs.records[i].ID == rec.ID {
			zs.records[i] = rec
			return rec, nil
		}
	}
	zs.records = append(zs.records, rec)
	return rec, nil
}

func (zs *ZoneStore) DeleteRecord(id string) error {
	zs.mu.Lock()
	defer zs.mu.Unlock()
	for i := range zs.records {
		if zs.records[i].ID == id {
			zs.records = append(zs.records[:i], zs.records[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf(core.Tr("未找到记录 %s", "Record %s not found"), id)
}

func (zs *ZoneStore) AddQueryLog(entry QueryLogEntry) {
	zs.mu.Lock()
	zs.queries = append([]QueryLogEntry{entry}, zs.queries...)
	if len(zs.queries) > maxQueryLogEntries {
		zs.queries = zs.queries[:maxQueryLogEntries]
	}
	zs.mu.Unlock()
}

func (zs *ZoneStore) QueryLogs() []QueryLogEntry {
	zs.mu.RLock()
	defer zs.mu.RUnlock()
	out := make([]QueryLogEntry, len(zs.queries))
	copy(out, zs.queries)
	return out
}

func (zs *ZoneStore) ClearQueryLogs() {
	zs.mu.Lock()
	zs.queries = nil
	zs.mu.Unlock()
}

func (zs *ZoneStore) findLongestZoneLocked(name string) *ZoneConfig {
	var best *ZoneConfig
	norm := NormalizeDomainName(name)
	for i := range zs.zones {
		orig := zs.zones[i].Origin
		if orig == "." || norm == orig || strings.HasSuffix(norm, "."+orig) {
			if best == nil || len(orig) > len(best.Origin) {
				best = &zs.zones[i]
			}
		}
	}
	return best
}

func zoneSOARR(z ZoneConfig, defaultTTL uint32) ResourceRecord {
	ttl := z.DefaultTTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	if z.Minimum > 0 && z.Minimum < ttl {
		ttl = z.Minimum
	}
	return ResourceRecord{
		Name:  z.Origin,
		Type:  TypeSOA,
		Class: ClassIN,
		TTL:   ttl,
		SOA: &SOAData{
			MName:   z.MName,
			RName:   z.RName,
			Serial:  z.Serial,
			Refresh: z.Refresh,
			Retry:   z.Retry,
			Expire:  z.Expire,
			Minimum: z.Minimum,
		},
	}
}

func recordToRR(ownerName string, r DNSRecord, defaultTTL uint32) (ResourceRecord, bool) {
	t, err := ParseType(r.Type)
	if err != nil {
		return ResourceRecord{}, false
	}
	cls, err := ParseClass(r.Class)
	if err != nil {
		cls = ClassIN
	}
	ttl := r.TTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	rr := ResourceRecord{
		Name:     ownerName,
		Type:     t,
		Class:    cls,
		TTL:      ttl,
		Priority: r.Priority,
		Weight:   r.Weight,
		Port:     r.Port,
	}
	switch t {
	case TypeA:
		ip := net.ParseIP(strings.TrimSpace(r.Value)).To4()
		if ip == nil {
			return ResourceRecord{}, false
		}
		rr.IP = ip.String()
	case TypeAAAA:
		ip := net.ParseIP(strings.TrimSpace(r.Value))
		if ip == nil {
			return ResourceRecord{}, false
		}
		rr.IP = ip.String()
	case TypeNS, TypeCNAME, TypePTR, TypeMX, TypeSRV:
		rr.Target = NormalizeDomainName(r.Value)
	case TypeTXT:
		rr.TXT = []string{r.Value}
	case TypeSOA:
		parts := strings.Fields(r.Value)
		if len(parts) < 7 {
			return ResourceRecord{}, false
		}
		u := func(s string) uint32 {
			v, _ := strconv.ParseUint(s, 10, 32)
			return uint32(v)
		}
		rr.SOA = &SOAData{
			MName:   NormalizeDomainName(parts[0]),
			RName:   NormalizeDomainName(parts[1]),
			Serial:  u(parts[2]),
			Refresh: u(parts[3]),
			Retry:   u(parts[4]),
			Expire:  u(parts[5]),
			Minimum: u(parts[6]),
		}
	default:
		return ResourceRecord{}, false
	}
	return rr, true
}

func (zs *ZoneStore) matchRecordsLocked(name string, qclass uint16) (matched []DNSRecord, exists bool) {
	norm := NormalizeDomainName(name)
	// 1. Exact match.
	for _, r := range zs.records {
		if !r.Enabled {
			continue
		}
		if r.Name == norm {
			exists = true
			if qclass == ClassANY || clsMatch(r.Class, qclass) {
				matched = append(matched, r)
			}
		}
	}
	if exists {
		return matched, true
	}
	// 2. Wildcard match per RFC 1034 §4.3.3 (skip if any exact descendant exists).
	labels := strings.Split(strings.TrimSuffix(norm, "."), ".")
	if len(labels) < 2 {
		return nil, false
	}
	for i := 1; i < len(labels); i++ {
		encloser := strings.Join(labels[i:], ".") + "."
		// Check if any closer exact name blocks wildcard expansion.
		blocked := false
		if i > 1 {
			closer := strings.Join(labels[i-1:], ".") + "."
			for _, r := range zs.records {
				if !r.Enabled {
					continue
				}
				if r.Name == closer || strings.HasSuffix(r.Name, "."+closer) {
					blocked = true
					break
				}
			}
		}
		if blocked {
			break
		}
		wild := "*." + encloser
		for _, r := range zs.records {
			if !r.Enabled {
				continue
			}
			if r.Name == wild {
				exists = true
				if qclass == ClassANY || clsMatch(r.Class, qclass) {
					matched = append(matched, r)
				}
			}
		}
		if exists {
			return matched, true
		}
	}
	return nil, false
}

func clsMatch(recClass string, qclass uint16) bool {
	c, err := ParseClass(recClass)
	if err != nil {
		c = ClassIN
	}
	return c == qclass
}

func (zs *ZoneStore) glueForLocked(target string, defaultTTL uint32, seen map[string]bool) []ResourceRecord {
	norm := NormalizeDomainName(target)
	var out []ResourceRecord
	for _, r := range zs.records {
		if !r.Enabled || r.Name != norm {
			continue
		}
		if r.Type != "A" && r.Type != "AAAA" {
			continue
		}
		key := norm + "|" + r.Type + "|" + r.Value
		if seen[key] {
			continue
		}
		if rr, ok := recordToRR(norm, r, defaultTTL); ok {
			seen[key] = true
			out = append(out, rr)
		}
	}
	return out
}

// Resolve answers a single DNS question against authoritative zones.
func (zs *ZoneStore) Resolve(q Question, authoritative bool, defaultTTL uint32, outsideRCode uint8) (rcode uint8, aa bool, answers, authority, additional []ResourceRecord) {
	zs.mu.RLock()
	defer zs.mu.RUnlock()

	qname := NormalizeDomainName(q.Name)
	zone := zs.findLongestZoneLocked(qname)
	if zone == nil {
		return outsideRCode, false, nil, nil, nil
	}
	aa = authoritative
	if zone.NegativeRCode != "" {
		if rc, ok := ParseRCode(zone.NegativeRCode); ok && rc != RCodeNoError {
			return rc, aa, nil, []ResourceRecord{zoneSOARR(*zone, defaultTTL)}, nil
		}
	}

	zTTL := zone.DefaultTTL
	if zTTL == 0 {
		zTTL = defaultTTL
	}

	curName := qname
	visited := make(map[string]bool)
	glueSeen := make(map[string]bool)

	for hop := 0; hop <= MaxCNAMEChain; hop++ {
		if visited[curName] {
			break
		}
		visited[curName] = true
		curZone := zs.findLongestZoneLocked(curName)
		if curZone == nil {
			// CNAME points outside authoritative zones; return collected CNAME chain.
			if len(answers) > 0 {
				return RCodeNoError, aa, answers, nil, additional
			}
			return outsideRCode, false, nil, nil, nil
		}
		cTTL := curZone.DefaultTTL
		if cTTL == 0 {
			cTTL = defaultTTL
		}

		// SOA query matching zone apex returns synthesized SOA directly if no explicit SOA record exists.
		recs, exists := zs.matchRecordsLocked(curName, q.Class)
		hasExplicitSOA := false
		for _, r := range recs {
			if r.Type == "SOA" {
				hasExplicitSOA = true
				break
			}
		}
		if curName == curZone.Origin && (q.Type == TypeSOA || q.Type == TypeANY) && !hasExplicitSOA {
			soaRR := zoneSOARR(*curZone, cTTL)
			answers = append(answers, soaRR)
			exists = true
		}

		if !exists {
			if curName == curZone.Origin {
				// Zone apex always exists (SOA).
				return RCodeNoError, aa, answers, []ResourceRecord{zoneSOARR(*curZone, cTTL)}, additional
			}
			if len(answers) > 0 {
				// Dangling CNAME inside zone.
				return RCodeNoError, aa, answers, []ResourceRecord{zoneSOARR(*curZone, cTTL)}, additional
			}
			return RCodeNXDomain, aa, nil, []ResourceRecord{zoneSOARR(*curZone, cTTL)}, nil
		}

		var cnameRec *DNSRecord
		var typeMatches []DNSRecord
		for i := range recs {
			rt, err := ParseType(recs[i].Type)
			if err != nil {
				continue
			}
			if rt == TypeCNAME {
				cnameRec = &recs[i]
			}
			if q.Type == TypeANY || rt == q.Type {
				typeMatches = append(typeMatches, recs[i])
			}
		}

		if len(typeMatches) > 0 {
			// Deterministic ordering for MX/SRV by priority then weight.
			sort.SliceStable(typeMatches, func(i, j int) bool {
				if typeMatches[i].Priority != typeMatches[j].Priority {
					return typeMatches[i].Priority < typeMatches[j].Priority
				}
				return typeMatches[i].Weight < typeMatches[j].Weight
			})
			for _, r := range typeMatches {
				if rr, ok := recordToRR(curName, r, cTTL); ok {
					answers = append(answers, rr)
					if rr.Type == TypeNS || rr.Type == TypeMX || rr.Type == TypeSRV {
						additional = append(additional, zs.glueForLocked(rr.Target, cTTL, glueSeen)...)
					}
				}
			}
			return RCodeNoError, aa, answers, nil, additional
		}

		// Follow CNAME when querying another type.
		if cnameRec != nil && q.Type != TypeCNAME && q.Type != TypeANY {
			if rr, ok := recordToRR(curName, *cnameRec, cTTL); ok {
				answers = append(answers, rr)
				curName = rr.Target
				continue
			}
		}

		// Owner exists (or matched SOA apex) but has no matching RRType -> NODATA.
		if len(answers) > 0 && q.Type == TypeSOA {
			return RCodeNoError, aa, answers, nil, additional
		}
		return RCodeNoError, aa, answers, []ResourceRecord{zoneSOARR(*zone, zTTL)}, additional
	}

	return RCodeNoError, aa, answers, nil, additional
}
