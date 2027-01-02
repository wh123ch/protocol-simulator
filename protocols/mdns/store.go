package mdns

import (
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"protosim/core"
	"protosim/protocols/dns"
)

// RecordStore manages advertised DNS-SD services and standalone mDNS custom records.
type RecordStore struct {
	mu       sync.RWMutex
	services []ServiceRecord
	custom   []CustomRecord
}

func NewRecordStore(services []ServiceRecord, custom []CustomRecord) *RecordStore {
	rs := &RecordStore{}
	rs.Load(services, custom)
	return rs
}

func cloneService(s ServiceRecord) ServiceRecord {
	cp := s
	cp.TXT = append([]string(nil), s.TXT...)
	return cp
}

func (rs *RecordStore) Load(services []ServiceRecord, custom []CustomRecord) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.services = make([]ServiceRecord, len(services))
	for i, s := range services {
		rs.services[i] = cloneService(s)
	}
	rs.custom = append([]CustomRecord(nil), custom...)
}

func (rs *RecordStore) Export() ([]ServiceRecord, []CustomRecord) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	svcs := make([]ServiceRecord, len(rs.services))
	for i, s := range rs.services {
		svcs[i] = cloneService(s)
	}
	custom := append([]CustomRecord(nil), rs.custom...)
	return svcs, custom
}

func (rs *RecordStore) UpsertService(s ServiceRecord, hostTTL, sharedTTL uint32) (ServiceRecord, error) {
	norm, err := normalizeService(s, hostTTL, sharedTTL)
	if err != nil {
		return norm, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if norm.ID == "" {
		norm.ID = fmt.Sprintf("svc-%d", len(rs.services)+1)
	}
	for i := range rs.services {
		if rs.services[i].ID == norm.ID {
			rs.services[i] = cloneService(norm)
			return norm, nil
		}
	}
	rs.services = append(rs.services, cloneService(norm))
	return norm, nil
}

func (rs *RecordStore) DeleteService(id string) (ServiceRecord, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i, s := range rs.services {
		if s.ID == id {
			rs.services = append(rs.services[:i], rs.services[i+1:]...)
			return s, true
		}
	}
	return ServiceRecord{}, false
}

func (rs *RecordStore) GetService(id string) (ServiceRecord, bool) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	for _, s := range rs.services {
		if s.ID == id {
			return cloneService(s), true
		}
	}
	return ServiceRecord{}, false
}

func (rs *RecordStore) UpsertCustom(r CustomRecord, defaultTTL uint32) (CustomRecord, error) {
	norm, err := normalizeCustomRecord(r, defaultTTL)
	if err != nil {
		return norm, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if norm.ID == "" {
		norm.ID = fmt.Sprintf("rec-%d", len(rs.custom)+1)
	}
	for i := range rs.custom {
		if rs.custom[i].ID == norm.ID {
			rs.custom[i] = norm
			return norm, nil
		}
	}
	rs.custom = append(rs.custom, norm)
	return norm, nil
}

func (rs *RecordStore) DeleteCustom(id string) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i, r := range rs.custom {
		if r.ID == id {
			rs.custom = append(rs.custom[:i], rs.custom[i+1:]...)
			return true
		}
	}
	return false
}

func rrClass(cacheFlush bool) uint16 {
	return WithTopBit(dns.ClassIN, cacheFlush)
}

func rrTTL(base uint32, zero bool) uint32 {
	if zero {
		return 0
	}
	return base
}

func makeMetaPTR(s ServiceRecord, zero bool) dns.ResourceRecord {
	dom := dns.NormalizeDomainName(s.Domain)
	if dom == "." {
		dom = "local."
	}
	return dns.ResourceRecord{
		Name:   "_services._dns-sd._udp." + dom,
		Type:   dns.TypePTR,
		Class:  rrClass(false), // shared record: Cache-Flush MUST be 0 (RFC 6762 §10.2)
		TTL:    rrTTL(s.PtrTTL, zero),
		Target: s.ServiceFQDN(),
	}
}

func makeInstancePTR(s ServiceRecord, zero bool) dns.ResourceRecord {
	return dns.ResourceRecord{
		Name:   s.ServiceFQDN(),
		Type:   dns.TypePTR,
		Class:  rrClass(false), // shared record: Cache-Flush MUST be 0 (RFC 6762 §10.2)
		TTL:    rrTTL(s.PtrTTL, zero),
		Target: s.InstanceFQDN(),
	}
}

func makeSRV(s ServiceRecord, cacheFlush, zero bool) dns.ResourceRecord {
	return dns.ResourceRecord{
		Name:     s.InstanceFQDN(),
		Type:     dns.TypeSRV,
		Class:    rrClass(cacheFlush),
		TTL:      rrTTL(s.SrvTTL, zero),
		Priority: s.Priority,
		Weight:   s.Weight,
		Port:     s.Port,
		Target:   s.HostFQDN(),
	}
}

func makeTXT(s ServiceRecord, cacheFlush, zero bool) dns.ResourceRecord {
	txt := s.TXT
	if len(txt) == 0 {
		txt = []string{""} // RFC 6763 §6.1: empty TXT record is a single zero-length string
	} else {
		txt = append([]string(nil), s.TXT...)
	}
	return dns.ResourceRecord{
		Name:  s.InstanceFQDN(),
		Type:  dns.TypeTXT,
		Class: rrClass(cacheFlush),
		TTL:   rrTTL(s.TxtTTL, zero),
		TXT:   txt,
	}
}

func makeHostAddrRRs(s ServiceRecord, wantType uint16, cacheFlush, zero bool) []dns.ResourceRecord {
	var out []dns.ResourceRecord
	host := s.HostFQDN()
	if (wantType == dns.TypeA || wantType == dns.TypeANY) && s.IPv4 != "" {
		if ip := net.ParseIP(s.IPv4).To4(); ip != nil {
			out = append(out, dns.ResourceRecord{
				Name:  host,
				Type:  dns.TypeA,
				Class: rrClass(cacheFlush),
				TTL:   rrTTL(s.HostTTL, zero),
				IP:    ip.String(),
			})
		}
	}
	if (wantType == dns.TypeAAAA || wantType == dns.TypeANY) && s.IPv6 != "" {
		if ip := net.ParseIP(s.IPv6); ip != nil && ip.To16() != nil {
			out = append(out, dns.ResourceRecord{
				Name:  host,
				Type:  dns.TypeAAAA,
				Class: rrClass(cacheFlush),
				TTL:   rrTTL(s.HostTTL, zero),
				IP:    ip.String(),
			})
		}
	}
	return out
}

func customToRR(r CustomRecord, cacheFlushGlobal, zero bool) (dns.ResourceRecord, bool) {
	t, err := dns.ParseType(r.Type)
	if err != nil {
		return dns.ResourceRecord{}, false
	}
	cf := r.CacheFlush && cacheFlushGlobal
	rr := dns.ResourceRecord{
		Name:  dns.NormalizeDomainName(r.Name),
		Type:  t,
		Class: rrClass(cf),
		TTL:   rrTTL(r.TTL, zero),
	}
	switch t {
	case dns.TypeA:
		ip := net.ParseIP(r.Value).To4()
		if ip == nil {
			return rr, false
		}
		rr.IP = ip.String()
	case dns.TypeAAAA:
		ip := net.ParseIP(r.Value)
		if ip == nil || ip.To16() == nil {
			return rr, false
		}
		rr.IP = ip.String()
	case dns.TypePTR:
		rr.Target = dns.NormalizeDomainName(r.Value)
	case dns.TypeTXT:
		rr.TXT = strings.Split(r.Value, ";")
	default:
		return rr, false
	}
	return rr, true
}

func rrDedupKey(rr dns.ResourceRecord) string {
	return fmt.Sprintf("%s|%d|%d|%s", dns.NormalizeDomainName(rr.Name), rr.Type, BaseClass(rr.Class), strings.ToLower(dns.FormatRRValue(rr)))
}

func appendUniqueRR(dst []dns.ResourceRecord, seen map[string]bool, rrs ...dns.ResourceRecord) []dns.ResourceRecord {
	for _, rr := range rrs {
		k := rrDedupKey(rr)
		if seen[k] {
			continue
		}
		seen[k] = true
		dst = append(dst, rr)
	}
	return dst
}

// BuildAnnouncement constructs unsolicited Announcement (zeroTTL=false) or Goodbye (zeroTTL=true) RRs.
func (rs *RecordStore) BuildAnnouncement(cacheFlushUnique, zeroTTL bool) (answers, additional []dns.ResourceRecord) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	seenAN := make(map[string]bool)
	for _, s := range rs.services {
		if !s.Enabled {
			continue
		}
		answers = appendUniqueRR(answers, seenAN, makeMetaPTR(s, zeroTTL))
		answers = appendUniqueRR(answers, seenAN, makeInstancePTR(s, zeroTTL))
		answers = appendUniqueRR(answers, seenAN, makeSRV(s, cacheFlushUnique, zeroTTL))
		answers = appendUniqueRR(answers, seenAN, makeTXT(s, cacheFlushUnique, zeroTTL))
		answers = appendUniqueRR(answers, seenAN, makeHostAddrRRs(s, dns.TypeANY, cacheFlushUnique, zeroTTL)...)
	}
	for _, c := range rs.custom {
		if !c.Enabled {
			continue
		}
		if rr, ok := customToRR(c, cacheFlushUnique, zeroTTL); ok {
			answers = appendUniqueRR(answers, seenAN, rr)
		}
	}
	return answers, additional
}

// BuildServiceRRs builds Announcement or Goodbye RRs for a single service.
func BuildServiceRRs(s ServiceRecord, cacheFlushUnique, zeroTTL bool) []dns.ResourceRecord {
	seen := make(map[string]bool)
	var out []dns.ResourceRecord
	out = appendUniqueRR(out, seen, makeMetaPTR(s, zeroTTL))
	out = appendUniqueRR(out, seen, makeInstancePTR(s, zeroTTL))
	out = appendUniqueRR(out, seen, makeSRV(s, cacheFlushUnique, zeroTTL))
	out = appendUniqueRR(out, seen, makeTXT(s, cacheFlushUnique, zeroTTL))
	out = appendUniqueRR(out, seen, makeHostAddrRRs(s, dns.TypeANY, cacheFlushUnique, zeroTTL)...)
	return out
}

// ResolveQuery resolves all matching questions in an mDNS query message.
// Returns (answers, additional, primaryOp, disabledHit).
func (rs *RecordStore) ResolveQuery(
	msg *dns.Message,
	cacheFlushUnique bool,
	knownAnswerSuppress bool,
	legacyMaxTTL uint32,
	isDisabled func(op string) bool,
) (answers, additional []dns.ResourceRecord, primaryOp string, disabledHit bool) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	seenAN := make(map[string]bool)
	seenAR := make(map[string]bool)

	for _, q := range msg.Questions {
		qClass := BaseClass(q.Class)
		if qClass != dns.ClassIN && qClass != dns.ClassANY {
			continue
		}
		qName := dns.NormalizeDomainName(q.Name)
		op := dns.TypeName(q.Type)
		if strings.EqualFold(qName, MetaServicesQuery) {
			op = "ENUM"
		}
		if primaryOp == "" {
			primaryOp = op
		}
		if isDisabled != nil && (isDisabled(op) || isDisabled(dns.TypeName(q.Type))) {
			disabledHit = true
			continue
		}

		// 1. RFC 6763 §9: _services._dns-sd._udp.<domain> PTR enumeration
		if strings.HasPrefix(strings.ToLower(qName), "_services._dns-sd._udp.") &&
			(q.Type == dns.TypePTR || q.Type == dns.TypeANY) {
			for _, s := range rs.services {
				if !s.Enabled {
					continue
				}
				meta := makeMetaPTR(s, false)
				if strings.EqualFold(dns.NormalizeDomainName(meta.Name), qName) {
					answers = appendUniqueRR(answers, seenAN, meta)
				}
			}
			continue
		}

		// 2. Service instances & hostnames
		for _, s := range rs.services {
			if !s.Enabled {
				continue
			}
			svcFQDN := s.ServiceFQDN()
			instFQDN := s.InstanceFQDN()
			hostFQDN := s.HostFQDN()

			// Service type PTR -> return instance PTR + Additional SRV/TXT/A/AAAA (RFC 6763 §12.1)
			if strings.EqualFold(qName, svcFQDN) && (q.Type == dns.TypePTR || q.Type == dns.TypeANY) {
				answers = appendUniqueRR(answers, seenAN, makeInstancePTR(s, false))
				additional = appendUniqueRR(additional, seenAR, makeSRV(s, cacheFlushUnique, false))
				additional = appendUniqueRR(additional, seenAR, makeTXT(s, cacheFlushUnique, false))
				additional = appendUniqueRR(additional, seenAR, makeHostAddrRRs(s, dns.TypeANY, cacheFlushUnique, false)...)
			}
			// Instance SRV / TXT / ANY
			if strings.EqualFold(qName, instFQDN) {
				switch q.Type {
				case dns.TypeSRV:
					answers = appendUniqueRR(answers, seenAN, makeSRV(s, cacheFlushUnique, false))
					additional = appendUniqueRR(additional, seenAR, makeHostAddrRRs(s, dns.TypeANY, cacheFlushUnique, false)...)
				case dns.TypeTXT:
					answers = appendUniqueRR(answers, seenAN, makeTXT(s, cacheFlushUnique, false))
				case dns.TypeANY:
					answers = appendUniqueRR(answers, seenAN, makeSRV(s, cacheFlushUnique, false))
					answers = appendUniqueRR(answers, seenAN, makeTXT(s, cacheFlushUnique, false))
					additional = appendUniqueRR(additional, seenAR, makeHostAddrRRs(s, dns.TypeANY, cacheFlushUnique, false)...)
				}
			}
			// Hostname A / AAAA / ANY
			if strings.EqualFold(qName, hostFQDN) && (q.Type == dns.TypeA || q.Type == dns.TypeAAAA || q.Type == dns.TypeANY) {
				answers = appendUniqueRR(answers, seenAN, makeHostAddrRRs(s, q.Type, cacheFlushUnique, false)...)
			}
		}

		// 3. Standalone custom records
		for _, c := range rs.custom {
			if !c.Enabled {
				continue
			}
			rr, ok := customToRR(c, cacheFlushUnique, false)
			if !ok {
				continue
			}
			if strings.EqualFold(rr.Name, qName) && (q.Type == rr.Type || q.Type == dns.TypeANY) {
				answers = appendUniqueRR(answers, seenAN, rr)
			}
		}
	}

	// Remove any Additional records already present in Answers.
	if len(additional) > 0 {
		filtered := make([]dns.ResourceRecord, 0, len(additional))
		for _, ar := range additional {
			if !seenAN[rrDedupKey(ar)] {
				filtered = append(filtered, ar)
			}
		}
		additional = filtered
	}

	// RFC 6762 §7.1: Known-Answer suppression.
	if knownAnswerSuppress && len(msg.Answers) > 0 && len(answers) > 0 {
		kaMap := make(map[string]uint32, len(msg.Answers))
		for _, ka := range msg.Answers {
			k := rrDedupKey(ka)
			if cur, ok := kaMap[k]; !ok || ka.TTL > cur {
				kaMap[k] = ka.TTL
			}
		}
		kept := make([]dns.ResourceRecord, 0, len(answers))
		for _, rr := range answers {
			if kaTTL, ok := kaMap[rrDedupKey(rr)]; ok && kaTTL >= rr.TTL/2 {
				continue
			}
			kept = append(kept, rr)
		}
		answers = kept
	}

	// RFC 6762 §6.7: Legacy unicast response strips Cache-Flush and caps TTL <= 10s.
	if legacyMaxTTL > 0 {
		for i := range answers {
			answers[i].Class = WithTopBit(answers[i].Class, false)
			if answers[i].TTL > legacyMaxTTL {
				answers[i].TTL = legacyMaxTTL
			}
		}
		for i := range additional {
			additional[i].Class = WithTopBit(additional[i].Class, false)
			if additional[i].TTL > legacyMaxTTL {
				additional[i].TTL = legacyMaxTTL
			}
		}
	}

	return answers, additional, primaryOp, disabledHit
}

// RecordView is a JSON/Wails-safe representation of an advertised resource record (zero []byte).
type RecordView struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Class      string `json:"class"`
	TTL        uint32 `json:"ttl"`
	CacheFlush bool   `json:"cacheFlush"`
	Value      string `json:"value"`
	Source     string `json:"source"`
}

// ExportRecordViews flattens enabled services and custom records for UI inspection.
func (rs *RecordStore) ExportRecordViews(cacheFlushUnique bool) []RecordView {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	seen := make(map[string]bool)
	var out []RecordView
	push := func(rr dns.ResourceRecord, src string) {
		k := rrDedupKey(rr)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, RecordView{
			Name:       rr.Name,
			Type:       dns.TypeName(rr.Type),
			Class:      dns.ClassName(BaseClass(rr.Class)),
			TTL:        rr.TTL,
			CacheFlush: HasTopBit(rr.Class),
			Value:      dns.FormatRRValue(rr),
			Source:     src,
		})
	}
	for _, s := range rs.services {
		if !s.Enabled {
			continue
		}
		tag := s.InstanceName + " (" + s.ServiceType + ")"
		push(makeMetaPTR(s, false), core.Tr("DNS-SD 元枚举", "DNS-SD Enum"))
		push(makeInstancePTR(s, false), tag)
		push(makeSRV(s, cacheFlushUnique, false), tag)
		push(makeTXT(s, cacheFlushUnique, false), tag)
		for _, rr := range makeHostAddrRRs(s, dns.TypeANY, cacheFlushUnique, false) {
			push(rr, tag)
		}
	}
	for _, c := range rs.custom {
		if !c.Enabled {
			continue
		}
		if rr, ok := customToRR(c, cacheFlushUnique, false); ok {
			push(rr, core.Tr("自定义记录", "Custom"))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Type < out[j].Type
	})
	return out
}

// EncodeResponseChunks serializes answers (and optional additional records) into one or more
// MTU-safe mDNS response packets (QR=1, AA=1, ID=0 unless legacyID != 0).
func EncodeResponseChunks(
	header dns.Header,
	questions []dns.Question,
	answers []dns.ResourceRecord,
	additional []dns.ResourceRecord,
	maxBytes int,
) ([][]byte, error) {
	if maxBytes < 256 {
		maxBytes = MaxUDPPayload
	}
	full := &dns.Message{
		Header:     header,
		Questions:  questions,
		Answers:    answers,
		Additional: additional,
	}
	raw, err := dns.EncodeMessage(full, true)
	if err == nil && len(raw) <= maxBytes {
		return [][]byte{raw}, nil
	}
	// Try without Additional records first if it's a single large answer set.
	if len(additional) > 0 && len(questions) > 0 {
		noAdd := &dns.Message{
			Header:    header,
			Questions: questions,
			Answers:   answers,
		}
		if raw2, err2 := dns.EncodeMessage(noAdd, true); err2 == nil && len(raw2) <= maxBytes {
			return [][]byte{raw2}, nil
		}
	}
	// Split RRs across multiple mDNS response chunks (RFC 6762 §18.5 TC=0 for multicast responses).
	all := make([]dns.ResourceRecord, 0, len(answers)+len(additional))
	all = append(all, answers...)
	all = append(all, additional...)
	if len(all) == 0 {
		return [][]byte{raw}, err
	}
	var chunks [][]byte
	var cur []dns.ResourceRecord
	flush := func(includeQ bool) error {
		if len(cur) == 0 {
			return nil
		}
		m := &dns.Message{Header: header, Answers: cur}
		if includeQ {
			m.Questions = questions
		}
		b, encErr := dns.EncodeMessage(m, true)
		if encErr != nil {
			return encErr
		}
		chunks = append(chunks, b)
		cur = nil
		return nil
	}
	for i, rr := range all {
		cand := append(append([]dns.ResourceRecord(nil), cur...), rr)
		m := &dns.Message{Header: header, Answers: cand}
		if len(chunks) == 0 && len(questions) > 0 {
			m.Questions = questions
		}
		b, encErr := dns.EncodeMessage(m, true)
		if encErr != nil {
			return nil, encErr
		}
		if len(b) > maxBytes && len(cur) > 0 {
			if err := flush(len(chunks) == 0); err != nil {
				return nil, err
			}
			cur = []dns.ResourceRecord{rr}
			if i == len(all)-1 {
				if err := flush(false); err != nil {
					return nil, err
				}
			}
			continue
		}
		cur = cand
	}
	if err := flush(len(chunks) == 0); err != nil {
		return nil, err
	}
	return chunks, nil
}

func rrValueHex(rr dns.ResourceRecord) string {
	return strings.ToUpper(hex.EncodeToString(rr.RData))
}
