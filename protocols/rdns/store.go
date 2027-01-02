package rdns

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"protosim/core"
	"protosim/protocols/dns"
)

const maxQueryLogEntries = 200

// QueryLogEntry records one processed reverse/FCrDNS query for server UI inspection.
type QueryLogEntry struct {
	Time      string  `json:"time"`
	Peer      string  `json:"peer"`
	Transport string  `json:"transport"`
	ID        uint16  `json:"id"`
	ParsedIP  string  `json:"parsedIP"`
	QName     string  `json:"qname"`
	QType     string  `json:"qtype"`
	RCode     string  `json:"rcode"`
	Answers   int     `json:"answers"`
	Delegated bool    `json:"delegated"`
	Forward   bool    `json:"forward"`
	Truncated bool    `json:"truncated"`
	EDNS      bool    `json:"edns"`
	LatencyMs float64 `json:"latencyMs"`
}

// ResolveMeta carries extra rDNS telemetry returned by Resolve.
type ResolveMeta struct {
	PTRHit    bool
	Delegated bool
	Forward   bool
}

// ReverseStore holds authoritative reverse zones, PTR entries, RFC 2317 delegations,
// embedded forward A/AAAA records (for local FCrDNS), and query history.
type ReverseStore struct {
	mu          sync.RWMutex
	zones       []ReverseZone
	ptrs        []PTREntry
	delegations []DelegationEntry
	forwards    []ForwardEntry
	queries     []QueryLogEntry
	nextPTRID   uint64
	nextDelID   uint64
	nextFwdID   uint64
}

func NewReverseStore(zones []ReverseZone, ptrs []PTREntry, dels []DelegationEntry, fwds []ForwardEntry) *ReverseStore {
	rs := &ReverseStore{}
	rs.Load(zones, ptrs, dels, fwds)
	return rs
}

func (rs *ReverseStore) Load(zones []ReverseZone, ptrs []PTREntry, dels []DelegationEntry, fwds []ForwardEntry) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.zones = make([]ReverseZone, len(zones))
	for i, z := range zones {
		cp := z
		cp.NS = append([]string(nil), z.NS...)
		rs.zones[i] = cp
	}
	rs.ptrs = make([]PTREntry, len(ptrs))
	copy(rs.ptrs, ptrs)
	rs.delegations = make([]DelegationEntry, len(dels))
	for i, d := range dels {
		cp := d
		cp.TargetNS = append([]string(nil), d.TargetNS...)
		rs.delegations[i] = cp
	}
	rs.forwards = make([]ForwardEntry, len(fwds))
	copy(rs.forwards, fwds)
	rs.nextPTRID = uint64(len(ptrs)) + 1
	rs.nextDelID = uint64(len(dels)) + 1
	rs.nextFwdID = uint64(len(fwds)) + 1
}

func (rs *ReverseStore) Export() ([]ReverseZone, []PTREntry, []DelegationEntry, []ForwardEntry) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	z := make([]ReverseZone, len(rs.zones))
	for i, item := range rs.zones {
		cp := item
		cp.NS = append([]string(nil), item.NS...)
		z[i] = cp
	}
	p := make([]PTREntry, len(rs.ptrs))
	copy(p, rs.ptrs)
	d := make([]DelegationEntry, len(rs.delegations))
	for i, item := range rs.delegations {
		cp := item
		cp.TargetNS = append([]string(nil), item.TargetNS...)
		d[i] = cp
	}
	f := make([]ForwardEntry, len(rs.forwards))
	copy(f, rs.forwards)
	return z, p, d, f
}

func (rs *ReverseStore) UpsertZone(z ReverseZone, defaultTTL uint32) (ReverseZone, error) {
	if strings.TrimSpace(z.Origin) == "" && strings.TrimSpace(z.CIDR) == "" {
		return z, errors.New(core.Tr("区域 Origin 或 CIDR 不能为空", "Zone origin or CIDR cannot be empty"))
	}
	if strings.TrimSpace(z.Origin) == "" {
		orig, isCls, err := ParseReverseZoneForCIDR(z.CIDR, "/")
		if err != nil {
			return z, err
		}
		z.Origin = orig
		z.IsClassless = isCls
	}
	z = normalizeZone(z, defaultTTL)

	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := range rs.zones {
		if rs.zones[i].Origin == z.Origin {
			rs.zones[i] = z
			return z, nil
		}
	}
	rs.zones = append(rs.zones, z)
	return z, nil
}

func (rs *ReverseStore) DeleteZone(origin string) error {
	norm := dns.NormalizeDomainName(origin)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	idx := -1
	for i := range rs.zones {
		if rs.zones[i].Origin == norm {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf(core.Tr("未找到反向区域 %s", "Reverse zone %s not found"), origin)
	}
	rs.zones = append(rs.zones[:idx], rs.zones[idx+1:]...)
	kept := rs.ptrs[:0]
	for _, p := range rs.ptrs {
		if p.Zone != norm {
			kept = append(kept, p)
		}
	}
	rs.ptrs = kept
	return nil
}

func (rs *ReverseStore) UpsertPTR(p PTREntry, defaultTTL uint32) (PTREntry, error) {
	norm, err := normalizePTR(p, defaultTTL)
	if err != nil {
		return p, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	// If the IP belongs to an enabled RFC 2317 delegation and user didn't specify a custom classless reverseName,
	// bind it cleanly to the child zone automatically!
	if norm.IP != "" {
		if ip := net.ParseIP(norm.IP); ip != nil && ip.To4() != nil && !strings.Contains(norm.IP, ":") {
			if _, _, cls, ok := ParseReverseIP(norm.ReverseName); !ok || !cls {
				if d := rs.findDelegationForIPLocked(ip.To4()); d != nil {
					v4 := ip.To4()
					norm.ReverseName = fmt.Sprintf("%d.%s", v4[3], d.ChildOrigin)
					norm.Zone = d.ChildOrigin
				}
			}
		}
	}
	if norm.ID == "" {
		norm.ID = fmt.Sprintf("ptr-%d", rs.nextPTRID)
		rs.nextPTRID++
		rs.ptrs = append(rs.ptrs, norm)
		return norm, nil
	}
	for i := range rs.ptrs {
		if rs.ptrs[i].ID == norm.ID {
			rs.ptrs[i] = norm
			return norm, nil
		}
	}
	rs.ptrs = append(rs.ptrs, norm)
	return norm, nil
}

func (rs *ReverseStore) DeletePTR(id string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := range rs.ptrs {
		if rs.ptrs[i].ID == id {
			rs.ptrs = append(rs.ptrs[:i], rs.ptrs[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf(core.Tr("未找到 PTR 记录 %s", "PTR record %s not found"), id)
}

func (rs *ReverseStore) UpsertDelegation(d DelegationEntry, defaultTTL uint32) (DelegationEntry, error) {
	norm, err := normalizeDelegation(d, defaultTTL)
	if err != nil {
		return d, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	updated := false
	if norm.ID == "" {
		norm.ID = fmt.Sprintf("del-%d", rs.nextDelID)
		rs.nextDelID++
	} else {
		for i := range rs.delegations {
			if rs.delegations[i].ID == norm.ID {
				rs.delegations[i] = norm
				updated = true
				break
			}
		}
	}
	if !updated {
		rs.delegations = append(rs.delegations, norm)
	}
	// Ensure parent and child reverse zones exist if not already present.
	hasParent := false
	hasChild := false
	for _, z := range rs.zones {
		if z.Origin == norm.ParentOrigin {
			hasParent = true
		}
		if z.Origin == norm.ChildOrigin {
			hasChild = true
		}
	}
	if !hasParent {
		rs.zones = append(rs.zones, normalizeZone(ReverseZone{
			Origin:     norm.ParentOrigin,
			DefaultTTL: norm.TTL,
		}, defaultTTL))
	}
	if !hasChild {
		rs.zones = append(rs.zones, normalizeZone(ReverseZone{
			Origin:       norm.ChildOrigin,
			CIDR:         norm.CIDR,
			MName:        norm.TargetNS[0],
			NS:           append([]string(nil), norm.TargetNS...),
			DefaultTTL:   norm.TTL,
			IsClassless:  true,
			ParentOrigin: norm.ParentOrigin,
		}, defaultTTL))
	}
	return norm, nil
}

func (rs *ReverseStore) DeleteDelegation(id string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := range rs.delegations {
		if rs.delegations[i].ID == id {
			rs.delegations = append(rs.delegations[:i], rs.delegations[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf(core.Tr("未找到 RFC 2317 委派条目 %s", "RFC 2317 delegation %s not found"), id)
}

func (rs *ReverseStore) UpsertForward(f ForwardEntry, defaultTTL uint32) (ForwardEntry, error) {
	norm, err := normalizeForward(f, defaultTTL)
	if err != nil {
		return f, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if norm.ID == "" {
		norm.ID = fmt.Sprintf("fwd-%d", rs.nextFwdID)
		rs.nextFwdID++
		rs.forwards = append(rs.forwards, norm)
		return norm, nil
	}
	for i := range rs.forwards {
		if rs.forwards[i].ID == norm.ID {
			rs.forwards[i] = norm
			return norm, nil
		}
	}
	rs.forwards = append(rs.forwards, norm)
	return norm, nil
}

func (rs *ReverseStore) DeleteForward(id string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := range rs.forwards {
		if rs.forwards[i].ID == id {
			rs.forwards = append(rs.forwards[:i], rs.forwards[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf(core.Tr("未找到正向映射 %s", "Forward record %s not found"), id)
}

func (rs *ReverseStore) AddQueryLog(entry QueryLogEntry) {
	rs.mu.Lock()
	rs.queries = append([]QueryLogEntry{entry}, rs.queries...)
	if len(rs.queries) > maxQueryLogEntries {
		rs.queries = rs.queries[:maxQueryLogEntries]
	}
	rs.mu.Unlock()
}

func (rs *ReverseStore) QueryLogs() []QueryLogEntry {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	out := make([]QueryLogEntry, len(rs.queries))
	copy(out, rs.queries)
	return out
}

func (rs *ReverseStore) ClearQueryLogs() {
	rs.mu.Lock()
	rs.queries = nil
	rs.mu.Unlock()
}

func (rs *ReverseStore) findLongestZoneLocked(name string) *ReverseZone {
	norm := dns.NormalizeDomainName(name)
	var best *ReverseZone
	for i := range rs.zones {
		orig := rs.zones[i].Origin
		if orig == "." || norm == orig || strings.HasSuffix(norm, "."+orig) {
			if best == nil || len(orig) > len(best.Origin) {
				best = &rs.zones[i]
			}
		}
	}
	return best
}

func (rs *ReverseStore) findDelegationForIPLocked(ip4 net.IP) *DelegationEntry {
	for i := range rs.delegations {
		d := &rs.delegations[i]
		if !d.Enabled {
			continue
		}
		_, ipnet, err := net.ParseCIDR(d.CIDR)
		if err != nil {
			continue
		}
		if ipnet.Contains(ip4) {
			return d
		}
	}
	return nil
}

func (rs *ReverseStore) findDelegationByChildLocked(name string) *DelegationEntry {
	norm := dns.NormalizeDomainName(name)
	for i := range rs.delegations {
		d := &rs.delegations[i]
		if !d.Enabled {
			continue
		}
		if norm == d.ChildOrigin || strings.HasSuffix(norm, "."+d.ChildOrigin) {
			return d
		}
	}
	return nil
}

func (rs *ReverseStore) findPTRsLocked(revName, ipStr string) []PTREntry {
	norm := dns.NormalizeDomainName(revName)
	var out []PTREntry
	for _, p := range rs.ptrs {
		if !p.Enabled {
			continue
		}
		if dns.NormalizeDomainName(p.ReverseName) == norm {
			out = append(out, p)
			continue
		}
		// Fallback match by canonical IP when querying a standard or child name for the same host IP.
		if ipStr != "" && p.IP != "" && IPsEqual(p.IP, ipStr) {
			out = append(out, p)
		}
	}
	return out
}

func zoneSOARR(z ReverseZone, defaultTTL uint32) dns.ResourceRecord {
	ttl := z.DefaultTTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	if z.Minimum > 0 && z.Minimum < ttl {
		ttl = z.Minimum
	}
	return dns.ResourceRecord{
		Name:  z.Origin,
		Type:  dns.TypeSOA,
		Class: dns.ClassIN,
		TTL:   ttl,
		SOA: &dns.SOAData{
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

func zoneNSRRs(z ReverseZone, defaultTTL uint32) []dns.ResourceRecord {
	ttl := z.DefaultTTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	list := z.NS
	if len(list) == 0 {
		list = []string{z.MName}
	}
	out := make([]dns.ResourceRecord, 0, len(list))
	for _, ns := range list {
		out = append(out, dns.ResourceRecord{
			Name:   z.Origin,
			Type:   dns.TypeNS,
			Class:  dns.ClassIN,
			TTL:    ttl,
			Target: dns.NormalizeDomainName(ns),
		})
	}
	return out
}

func isReverseDomain(norm string) bool {
	return norm == "in-addr.arpa." || strings.HasSuffix(norm, ".in-addr.arpa.") ||
		norm == "ip6.arpa." || strings.HasSuffix(norm, ".ip6.arpa.")
}

// Resolve answers a single DNS question against reverse zones, RFC 2317 classless
// delegations, PTR records, and (when serveForward is true) embedded forward A/AAAA records.
func (rs *ReverseStore) Resolve(q dns.Question, authoritative bool, defaultTTL uint32, outsideRCode uint8, serveForward bool) (rcode uint8, aa bool, answers, authority, additional []dns.ResourceRecord, meta ResolveMeta) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	qname := dns.NormalizeDomainName(q.Name)

	// 1. Embedded forward map for local FCrDNS verification (non-reverse names only).
	if serveForward && !isReverseDomain(qname) {
		var matches []ForwardEntry
		hostExists := false
		for _, f := range rs.forwards {
			if !f.Enabled {
				continue
			}
			if dns.NormalizeDomainName(f.Hostname) != qname {
				continue
			}
			hostExists = true
			ft := strings.ToUpper(f.Type)
			if q.Type == dns.TypeANY || (q.Type == dns.TypeA && ft == "A") || (q.Type == dns.TypeAAAA && ft == "AAAA") {
				matches = append(matches, f)
			}
		}
		if hostExists {
			aa = authoritative
			meta.Forward = true
			for _, f := range matches {
				rt := dns.TypeA
				if strings.ToUpper(f.Type) == "AAAA" {
					rt = dns.TypeAAAA
				}
				ttl := f.TTL
				if ttl == 0 {
					ttl = defaultTTL
				}
				answers = append(answers, dns.ResourceRecord{
					Name:  qname,
					Type:  rt,
					Class: dns.ClassIN,
					TTL:   ttl,
					IP:    f.IP,
				})
			}
			return dns.RCodeNoError, aa, answers, nil, nil, meta
		}
		return outsideRCode, false, nil, nil, nil, meta
	}

	// 2. Check RFC 2317 classless delegation on standard 4-octet IPv4 in-addr.arpa. queries.
	if ipStr, fam, isCls, ok := ParseReverseIP(qname); ok && fam == "IPv4" && !isCls {
		ip4 := net.ParseIP(ipStr).To4()
		if del := rs.findDelegationForIPLocked(ip4); del != nil {
			meta.Delegated = true
			aa = authoritative
			ttl := del.TTL
			if ttl == 0 {
				ttl = defaultTTL
			}
			targetName := fmt.Sprintf("%d.%s", ip4[3], del.ChildOrigin)
			answers = append(answers, dns.ResourceRecord{
				Name:   qname,
				Type:   dns.TypeCNAME,
				Class:  dns.ClassIN,
				TTL:    ttl,
				Target: targetName,
			})
			if q.Type == dns.TypeCNAME {
				return dns.RCodeNoError, aa, answers, nil, nil, meta
			}
			if !del.FollowCNAME {
				// Referral mode: return CNAME in Answer + child NS delegation in Authority.
				for _, ns := range del.TargetNS {
					authority = append(authority, dns.ResourceRecord{
						Name:   del.ChildOrigin,
						Type:   dns.TypeNS,
						Class:  dns.ClassIN,
						TTL:    ttl,
						Target: dns.NormalizeDomainName(ns),
					})
				}
				return dns.RCodeNoError, aa, answers, authority, nil, meta
			}
			// Co-located mode (RFC 2317 §5.1): follow the single CNAME hop to child PTR (no double CNAME per §5.3).
			childZone := rs.findLongestZoneLocked(targetName)
			ptrs := rs.findPTRsLocked(targetName, ipStr)
			if len(ptrs) == 0 {
				if childZone != nil {
					authority = []dns.ResourceRecord{zoneSOARR(*childZone, ttl)}
				}
				return dns.RCodeNXDomain, aa, answers, authority, nil, meta
			}
			if q.Type == dns.TypePTR || q.Type == dns.TypeANY {
				meta.PTRHit = true
				for _, p := range ptrs {
					pttl := p.TTL
					if pttl == 0 {
						pttl = ttl
					}
					answers = append(answers, dns.ResourceRecord{
						Name:   targetName,
						Type:   dns.TypePTR,
						Class:  dns.ClassIN,
						TTL:    pttl,
						Target: dns.NormalizeDomainName(p.Target),
					})
				}
				return dns.RCodeNoError, aa, answers, nil, nil, meta
			}
			if childZone != nil {
				authority = []dns.ResourceRecord{zoneSOARR(*childZone, ttl)}
			}
			return dns.RCodeNoError, aa, answers, authority, nil, meta
		}
	}

	// 3. Direct zone lookup (standard IPv4/IPv6 reverse zones & RFC 2317 child zones).
	zone := rs.findLongestZoneLocked(qname)
	if zone == nil {
		// If query targets an active RFC 2317 child name even if zone was removed, synthesize minimal authority.
		if del := rs.findDelegationByChildLocked(qname); del != nil {
			zone = &ReverseZone{
				Origin:     del.ChildOrigin,
				MName:      del.TargetNS[0],
				RName:      "admin.example.local.",
				Serial:     2027010101,
				Refresh:    3600,
				Retry:      600,
				Expire:     604800,
				Minimum:    300,
				DefaultTTL: del.TTL,
				NS:         del.TargetNS,
			}
			meta.Delegated = true
		} else {
			return outsideRCode, false, nil, nil, nil, meta
		}
	}
	if zone.IsClassless {
		meta.Delegated = true
	}

	aa = authoritative
	zTTL := zone.DefaultTTL
	if zTTL == 0 {
		zTTL = defaultTTL
	}
	if zone.NegativeRCode != "" {
		if rc, ok := dns.ParseRCode(zone.NegativeRCode); ok && rc != dns.RCodeNoError {
			return rc, aa, nil, []dns.ResourceRecord{zoneSOARR(*zone, zTTL)}, nil, meta
		}
	}

	// Check zone apex SOA / NS / ANY queries.
	if qname == zone.Origin {
		switch q.Type {
		case dns.TypeSOA:
			return dns.RCodeNoError, aa, []dns.ResourceRecord{zoneSOARR(*zone, zTTL)}, nil, nil, meta
		case dns.TypeNS:
			return dns.RCodeNoError, aa, zoneNSRRs(*zone, zTTL), nil, nil, meta
		case dns.TypeANY:
			answers = append(answers, zoneSOARR(*zone, zTTL))
			answers = append(answers, zoneNSRRs(*zone, zTTL)...)
		}
	}

	// Check delegated child NS referral when querying <first/mask>.<parent> NS directly.
	if del := rs.findDelegationByChildLocked(qname); del != nil && qname == del.ChildOrigin && q.Type == dns.TypeNS {
		meta.Delegated = true
		var nsOut []dns.ResourceRecord
		for _, ns := range del.TargetNS {
			nsOut = append(nsOut, dns.ResourceRecord{
				Name:   del.ChildOrigin,
				Type:   dns.TypeNS,
				Class:  dns.ClassIN,
				TTL:    del.TTL,
				Target: dns.NormalizeDomainName(ns),
			})
		}
		return dns.RCodeNoError, aa, nsOut, nil, nil, meta
	}

	ipStr, _, _, _ := ParseReverseIP(qname)
	ptrs := rs.findPTRsLocked(qname, ipStr)
	if len(ptrs) == 0 {
		if qname == zone.Origin {
			// Apex exists (SOA/NS) -> NODATA for other QTYPEs (unless ANY already populated).
			if q.Type == dns.TypeANY && len(answers) > 0 {
				return dns.RCodeNoError, aa, answers, nil, nil, meta
			}
			return dns.RCodeNoError, aa, answers, []dns.ResourceRecord{zoneSOARR(*zone, zTTL)}, nil, meta
		}
		return dns.RCodeNXDomain, aa, nil, []dns.ResourceRecord{zoneSOARR(*zone, zTTL)}, nil, meta
	}

	if q.Type == dns.TypePTR || q.Type == dns.TypeANY {
		meta.PTRHit = true
		for _, p := range ptrs {
			pttl := p.TTL
			if pttl == 0 {
				pttl = zTTL
			}
			answers = append(answers, dns.ResourceRecord{
				Name:   qname,
				Type:   dns.TypePTR,
				Class:  dns.ClassIN,
				TTL:    pttl,
				Target: dns.NormalizeDomainName(p.Target),
			})
		}
		return dns.RCodeNoError, aa, answers, nil, nil, meta
	}

	// Owner exists with PTR, but query asked for a different RR type -> NODATA.
	return dns.RCodeNoError, aa, nil, []dns.ResourceRecord{zoneSOARR(*zone, zTTL)}, nil, meta
}
