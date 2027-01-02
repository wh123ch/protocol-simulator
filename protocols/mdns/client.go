package mdns

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/dns"
)

// RRView is a JSON/Wails-safe view of a decoded mDNS resource record (zero []byte fields).
type RRView struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Class      string `json:"class"`
	TTL        uint32 `json:"ttl"`
	CacheFlush bool   `json:"cacheFlush"`
	Value      string `json:"value"`
	Source     string `json:"source"`
	SeenAt     string `json:"seenAt"`
}

// DiscoveredService aggregates PTR + SRV + TXT + A/AAAA records for one DNS-SD instance.
type DiscoveredService struct {
	InstanceFQDN   string   `json:"instanceFQDN"`
	ServiceType    string   `json:"serviceType"`
	Hostname       string   `json:"hostname"`
	Port           uint16   `json:"port"`
	Priority       uint16   `json:"priority"`
	Weight         uint16   `json:"weight"`
	IPv4s          []string `json:"ipv4s"`
	IPv6s          []string `json:"ipv6s"`
	TXT            []string `json:"txt"`
	PtrTTL         uint32   `json:"ptrTTL"`
	SrvTTL         uint32   `json:"srvTTL"`
	TxtTTL         uint32   `json:"txtTTL"`
	HostTTL        uint32   `json:"hostTTL"`
	CacheFlushSeen bool     `json:"cacheFlushSeen"`
	Source         string   `json:"source"`
	LastSeen       string   `json:"lastSeen"`
}

// QueryResult summarizes one mDNS query/browse/resolve execution.
type QueryResult struct {
	Time        string   `json:"time"`
	QueryName   string   `json:"queryName"`
	QueryType   string   `json:"queryType"`
	QU          bool     `json:"qu"`
	Packets     int      `json:"packets"`
	RCode       uint8    `json:"rcode"`
	RCodeName   string   `json:"rcodeName"`
	Answers     []RRView `json:"answers"`
	Additional  []RRView `json:"additional"`
	TimedOut    bool     `json:"timedOut"`
	LatencyMs   float64  `json:"latencyMs"`
	Error       string   `json:"error,omitempty"`
}

// ClientStatus exposes mDNS client lifecycle and counters.
type ClientStatus struct {
	State           string `json:"state"`
	Connected       bool   `json:"connected"`
	Multicast       bool   `json:"multicast"`
	Peer            string `json:"peer"`
	LocalAddr       string `json:"localAddr"`
	LastError       string `json:"lastError"`
	TotalTx         uint64 `json:"totalTx"`
	TotalRx         uint64 `json:"totalRx"`
	TotalErr        uint64 `json:"totalErr"`
	AnnouncesSeen   uint64 `json:"announcesSeen"`
	GoodbyesSeen    uint64 `json:"goodbyesSeen"`
	CacheFlushCount uint64 `json:"cacheFlushCount"`
	CachedRecords   int    `json:"cachedRecords"`
	CachedServices  int    `json:"cachedServices"`
}

type cacheEntry struct {
	rr       dns.ResourceRecord
	cf       bool
	source   string
	seenAt   time.Time
	valueKey string
}

type responseSub struct {
	ch chan *dns.Message
}

// Client implements a pure-Go mDNS Browser / Querier with live DNS-SD cache
// supporting Cache-Flush (0x8000) replacement and Goodbye (TTL=0) removal.
type Client struct {
	host core.Host

	mu           sync.RWMutex
	cfg          ClientConfig
	running      bool
	state        string
	lastError    string
	conn         *net.UDPConn
	targetAddr   *net.UDPAddr
	stopCh       chan struct{}
	wg           sync.WaitGroup
	cache        map[string][]cacheEntry // key: "<normName>|<type>|<baseClass>"
	latestResult *QueryResult
	history      []QueryResult

	subMu sync.Mutex
	subs  map[*responseSub]struct{}

	totalTx       atomic.Uint64
	totalRx       atomic.Uint64
	totalErr      atomic.Uint64
	announcesSeen atomic.Uint64
	goodbyesSeen  atomic.Uint64
	cfCount       atomic.Uint64
	lastEmitAt    atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
		cache: make(map[string][]cacheEntry),
		subs:  make(map[*responseSub]struct{}),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("mDNS 客户端已在运行", "mDNS client is already running"))
	}
	c.mu.Unlock()

	var (
		conn       *net.UDPConn
		targetAddr *net.UDPAddr
		err        error
	)

	if cfg.MulticastEnabled {
		maddr, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastAddr, strconv.Itoa(cfg.Port)))
		if rerr != nil {
			return fmt.Errorf(core.Tr("解析组播地址失败: %w", "Resolve multicast address failed: %w"), rerr)
		}
		var ifi *net.Interface
		if cfg.MulticastInterface != "" {
			ifi, rerr = net.InterfaceByName(cfg.MulticastInterface)
			if rerr != nil {
				return fmt.Errorf(core.Tr("未找到组播网卡 %s: %w", "Multicast interface %s not found: %w"), cfg.MulticastInterface, rerr)
			}
		}
		conn, err = net.ListenMulticastUDP("udp4", ifi, maddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("客户端加入 mDNS 组播 %s 失败: %v（如需本地回环测试请关闭 multicastEnabled）",
				"Client failed to join mDNS multicast %s: %v (disable multicastEnabled for loopback testing)"), maddr.String(), err)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		_ = conn.SetReadBuffer(ReadBufferSize)
		targetAddr = maddr
	} else {
		bindIP := net.ParseIP(cfg.LocalBindHost)
		if bindIP == nil {
			bindIP = net.ParseIP("127.0.0.1")
		}
		localAddr := &net.UDPAddr{IP: bindIP, Port: 0}
		conn, err = net.ListenUDP("udp4", localAddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("mDNS 客户端绑定 UDP 失败: %v", "mDNS client UDP bind failed: %v"), err)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		targetAddr, err = net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
		if err != nil {
			_ = conn.Close()
			return err
		}
	}

	stopCh := make(chan struct{})
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.targetAddr = targetAddr
	c.stopCh = stopCh
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.wg.Add(1)
	go c.readLoop(conn, stopCh)
	c.mu.Unlock()

	modeText := core.Tr("单播回环", "unicast loopback")
	if cfg.MulticastEnabled {
		modeText = core.Tr("组播 224.0.0.251", "multicast 224.0.0.251")
	}
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("mDNS 浏览器就绪 [%s] 目标 %s (本地 %s)",
		"mDNS browser ready [%s] target %s (local %s)"), modeText, targetAddr.String(), conn.LocalAddr().String()), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	c.state = core.ConnStateStopped
	stopCh := c.stopCh
	conn := c.conn
	c.conn = nil
	c.targetAddr = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("mDNS 浏览器已停止", "mDNS browser stopped"), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) readLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, ReadBufferSize)
	for {
		n, peerAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		peer := peerAddr.String()
		c.totalRx.Add(1)

		msg, decErr := dns.DecodeMessage(pkt)
		mode := ""
		if decErr == nil && msg.Header.QR {
			if len(msg.Answers) > 0 {
				allZero := true
				for _, rr := range msg.Answers {
					if rr.TTL != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					mode = "GOODBYE"
				} else if msg.Header.QDCount == 0 {
					mode = "ANNOUNCE"
				}
			}
		}
		c.logFrame(core.DirRX, peer, pkt, mode)
		if decErr != nil {
			c.totalErr.Add(1)
			continue
		}
		if !msg.Header.QR {
			continue
		}
		c.ingestMessage(msg, peer, time.Now())
		c.notifySubs(msg)
	}
}

func (c *Client) addSub() *responseSub {
	sub := &responseSub{ch: make(chan *dns.Message, 32)}
	c.subMu.Lock()
	c.subs[sub] = struct{}{}
	c.subMu.Unlock()
	return sub
}

func (c *Client) removeSub(sub *responseSub) {
	c.subMu.Lock()
	delete(c.subs, sub)
	c.subMu.Unlock()
}

func (c *Client) notifySubs(msg *dns.Message) {
	c.subMu.Lock()
	defer c.subMu.Unlock()
	for sub := range c.subs {
		select {
		case sub.ch <- msg:
		default:
		}
	}
}

func rrCacheKey(name string, rrType, class uint16) string {
	return fmt.Sprintf("%s|%d|%d", dns.NormalizeDomainName(name), rrType, BaseClass(class))
}

func (c *Client) ingestMessage(msg *dns.Message, peer string, now time.Time) {
	allRRs := make([]dns.ResourceRecord, 0, len(msg.Answers)+len(msg.Additional))
	allRRs = append(allRRs, msg.Answers...)
	allRRs = append(allRRs, msg.Additional...)
	if len(allRRs) == 0 {
		return
	}

	if msg.Header.QDCount == 0 && len(msg.Answers) > 0 {
		allZero := true
		for _, rr := range msg.Answers {
			if rr.TTL != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			c.goodbyesSeen.Add(1)
		} else {
			c.announcesSeen.Add(1)
		}
	}

	c.mu.Lock()
	flushedInPacket := make(map[string]bool)
	for _, rr := range allRRs {
		if rr.Type == dns.TypeOPT {
			continue
		}
		norm := rr
		norm.Name = dns.NormalizeDomainName(rr.Name)
		if rr.Type == dns.TypePTR || rr.Type == dns.TypeSRV || rr.Type == dns.TypeCNAME || rr.Type == dns.TypeNS {
			norm.Target = dns.NormalizeDomainName(rr.Target)
		}
		cf := HasTopBit(rr.Class)
		norm.Class = BaseClass(rr.Class)
		k := rrCacheKey(norm.Name, norm.Type, norm.Class)
		valKey := strings.ToLower(dns.FormatRRValue(norm))

		// RFC 6762 §10.1: Goodbye packet (TTL=0) removes matching record from cache immediately
		// (see docs/mDNS/mDNS协议规范分析.md §5 for the 1s rescue-window tradeoff).
		if norm.TTL == 0 {
			existing := c.cache[k]
			if len(existing) > 0 {
				kept := existing[:0]
				for _, e := range existing {
					if e.valueKey != valKey {
						kept = append(kept, e)
					}
				}
				if len(kept) == 0 {
					delete(c.cache, k)
				} else {
					c.cache[k] = kept
				}
			}
			continue
		}

		// RFC 6762 §10.2: Cache-Flush replaces prior entries for (name, type, class) once per packet.
		if cf {
			c.cfCount.Add(1)
			if !flushedInPacket[k] {
				delete(c.cache, k)
				flushedInPacket[k] = true
			}
		}

		entry := cacheEntry{
			rr:       norm,
			cf:       cf,
			source:   peer,
			seenAt:   now,
			valueKey: valKey,
		}
		list := c.cache[k]
		updated := false
		for i := range list {
			if list[i].valueKey == valKey {
				list[i] = entry
				updated = true
				break
			}
		}
		if !updated {
			list = append(list, entry)
		}
		c.cache[k] = list
	}
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) ClearCache() {
	c.mu.Lock()
	c.cache = make(map[string][]cacheEntry)
	c.history = nil
	c.latestResult = nil
	c.mu.Unlock()
	c.emitStatus(true)
}

// Query sends an mDNS query (ID=0, QR=0, AA=0, optional QU bit 0x8000) and waits for responses.
func (c *Client) Query(name, qtypeStr string, qu *bool) (QueryResult, error) {
	c.mu.RLock()
	running := c.running
	conn := c.conn
	dst := c.targetAddr
	cfg := c.cfg
	c.mu.RUnlock()
	if !running || conn == nil || dst == nil {
		return QueryResult{}, errors.New(core.Tr("mDNS 客户端未启动", "mDNS client is not started"))
	}
	normName := dns.NormalizeDomainName(name)
	if normName == "." {
		return QueryResult{}, errors.New(core.Tr("查询域名不能为空", "Query domain name cannot be empty"))
	}
	qtype, err := dns.ParseType(qtypeStr)
	if err != nil {
		return QueryResult{}, err
	}
	useQU := cfg.DefaultQU
	if qu != nil {
		useQU = *qu
	}
	qClass := WithTopBit(dns.ClassIN, useQU)
	msg := &dns.Message{
		Header: dns.Header{
			ID: 0, // RFC 6762 §18.1
			QR: false,
			AA: false,
		},
		Questions: []dns.Question{
			{Name: normName, Type: qtype, Class: qClass},
		},
	}
	raw, err := dns.EncodeMessage(msg, true)
	if err != nil {
		return QueryResult{}, err
	}

	sub := c.addSub()
	defer c.removeSub(sub)

	start := time.Now()
	if _, err := conn.WriteToUDP(raw, dst); err != nil {
		c.totalErr.Add(1)
		c.setLastError(err.Error())
		return QueryResult{}, err
	}
	c.totalTx.Add(1)
	txMode := "QM"
	if useQU {
		txMode = "QU"
	}
	c.logFrame(core.DirTX, dst.String(), raw, txMode)

	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	var settleTimer *time.Timer
	var settleC <-chan time.Time

	res := QueryResult{
		Time:       time.Now().Format("15:04:05.000"),
		QueryName:  normName,
		QueryType:  dns.TypeName(qtype),
		QU:         useQU,
		Answers:    []RRView{},
		Additional: []RRView{},
	}
	seenAN := make(map[string]bool)
	seenAR := make(map[string]bool)

loop:
	for {
		select {
		case resp := <-sub.ch:
			if !responseMatchesQuery(resp, normName, qtype) {
				continue
			}
			res.Packets++
			res.RCode = resp.Header.RCode
			res.RCodeName = dns.RCodeName(resp.Header.RCode)
			nowStr := time.Now().Format("15:04:05.000")
			for _, rr := range resp.Answers {
				k := rrDedupKey(rr)
				if !seenAN[k] {
					seenAN[k] = true
					res.Answers = append(res.Answers, toRRView(rr, dst.String(), nowStr))
				}
			}
			for _, rr := range resp.Additional {
				k := rrDedupKey(rr)
				if !seenAR[k] {
					seenAR[k] = true
					res.Additional = append(res.Additional, toRRView(rr, dst.String(), nowStr))
				}
			}
			if !cfg.MulticastEnabled {
				break loop
			}
			if settleTimer == nil {
				settle := 250 * time.Millisecond
				if timeout < settle {
					settle = timeout
				}
				settleTimer = time.NewTimer(settle)
				settleC = settleTimer.C
			}
		case <-settleC:
			break loop
		case <-deadline.C:
			if res.Packets == 0 {
				res.TimedOut = true
			}
			break loop
		}
	}
	if settleTimer != nil {
		settleTimer.Stop()
	}
	res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	c.mu.Lock()
	c.latestResult = &res
	c.history = append([]QueryResult{res}, c.history...)
	if len(c.history) > 100 {
		c.history = c.history[:100]
	}
	c.mu.Unlock()
	c.emitStatus(true)
	return res, nil
}

func responseMatchesQuery(msg *dns.Message, qname string, qtype uint16) bool {
	if msg == nil || !msg.Header.QR {
		return false
	}
	check := func(rr dns.ResourceRecord) bool {
		if !strings.EqualFold(dns.NormalizeDomainName(rr.Name), qname) {
			return false
		}
		return qtype == dns.TypeANY || rr.Type == qtype
	}
	for _, rr := range msg.Answers {
		if check(rr) {
			return true
		}
	}
	for _, rr := range msg.Additional {
		if check(rr) {
			return true
		}
	}
	for _, q := range msg.Questions {
		if strings.EqualFold(dns.NormalizeDomainName(q.Name), qname) && (qtype == dns.TypeANY || q.Type == qtype) {
			return true
		}
	}
	return false
}

// BrowseTypes queries _services._dns-sd._udp.local. PTR (RFC 6763 §9).
func (c *Client) BrowseTypes(qu *bool) (QueryResult, error) {
	return c.Query(MetaServicesQuery, "PTR", qu)
}

// BrowseService queries PTR records for a DNS-SD service type (e.g. "_http._tcp.local.").
func (c *Client) BrowseService(serviceType string, qu *bool) (QueryResult, error) {
	st := strings.TrimSpace(serviceType)
	if st == "" {
		st = c.GetConfig().DefaultServiceType
	}
	if !strings.Contains(strings.TrimSuffix(st, "."), ".local") && !strings.HasSuffix(strings.ToLower(st), ".local.") {
		st = strings.TrimSuffix(st, ".") + ".local."
	}
	return c.Query(st, "PTR", qu)
}

// ResolveService resolves SRV and TXT for a service instance, and follows up with A/AAAA
// if address records weren't provided in Additional (RFC 6763 §12).
func (c *Client) ResolveService(instanceFQDN string, qu *bool) (map[string]any, error) {
	inst := dns.NormalizeDomainName(instanceFQDN)
	srvRes, err := c.Query(inst, "SRV", qu)
	if err != nil {
		return nil, err
	}
	txtRes, _ := c.Query(inst, "TXT", qu)
	var targetHost string
	for _, rr := range srvRes.Answers {
		if rr.Type == "SRV" {
			parts := strings.Fields(rr.Value)
			if len(parts) >= 4 {
				targetHost = dns.NormalizeDomainName(parts[3])
				break
			}
		}
	}
	var aRes, aaaaRes *QueryResult
	if targetHost != "" && !c.hasCachedAddr(targetHost) {
		if r, e := c.Query(targetHost, "A", qu); e == nil {
			aRes = &r
		}
		if r, e := c.Query(targetHost, "AAAA", qu); e == nil {
			aaaaRes = &r
		}
	}
	return map[string]any{
		"instanceFQDN": inst,
		"srv":          srvRes,
		"txt":          txtRes,
		"a":            aRes,
		"aaaa":         aaaaRes,
		"targetHost":   targetHost,
	}, nil
}

func (c *Client) hasCachedAddr(host string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	kA := rrCacheKey(host, dns.TypeA, dns.ClassIN)
	kAAAA := rrCacheKey(host, dns.TypeAAAA, dns.ClassIN)
	return len(c.cache[kA]) > 0 || len(c.cache[kAAAA]) > 0
}

// SendRawHex transmits an arbitrary raw mDNS wire frame from HEX input.
func (c *Client) SendRawHex(hexStr string) error {
	c.mu.RLock()
	running := c.running
	conn := c.conn
	dst := c.targetAddr
	c.mu.RUnlock()
	if !running || conn == nil || dst == nil {
		return errors.New(core.Tr("mDNS 客户端未启动", "mDNS client is not started"))
	}
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	if _, err := conn.WriteToUDP(raw, dst); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, dst.String(), raw, "RAW")
	c.emitStatus(true)
	return nil
}

func toRRView(rr dns.ResourceRecord, src, seen string) RRView {
	return RRView{
		Name:       rr.Name,
		Type:       dns.TypeName(rr.Type),
		Class:      dns.ClassName(BaseClass(rr.Class)),
		TTL:        rr.TTL,
		CacheFlush: HasTopBit(rr.Class),
		Value:      dns.FormatRRValue(rr),
		Source:     src,
		SeenAt:     seen,
	}
}

func (c *Client) buildViewsLocked() (serviceTypes []string, services []DiscoveredService, records []RRView) {
	typeSet := make(map[string]bool)
	svcMap := make(map[string]*DiscoveredService)
	hostV4 := make(map[string][]string)
	hostV6 := make(map[string][]string)
	hostTTL := make(map[string]uint32)
	hostCF := make(map[string]bool)

	ensureSvc := func(inst, svcType string) *DiscoveredService {
		key := strings.ToLower(dns.NormalizeDomainName(inst))
		sv, ok := svcMap[key]
		if !ok {
			sv = &DiscoveredService{
				InstanceFQDN: dns.NormalizeDomainName(inst),
				ServiceType:  svcType,
				IPv4s:        []string{},
				IPv6s:        []string{},
				TXT:          []string{},
			}
			svcMap[key] = sv
		}
		if sv.ServiceType == "" && svcType != "" {
			sv.ServiceType = svcType
		}
		return sv
	}

	for _, list := range c.cache {
		for _, e := range list {
			rr := e.rr
			seenStr := e.seenAt.Format("15:04:05.000")
			records = append(records, RRView{
				Name:       rr.Name,
				Type:       dns.TypeName(rr.Type),
				Class:      dns.ClassName(BaseClass(rr.Class)),
				TTL:        rr.TTL,
				CacheFlush: e.cf,
				Value:      dns.FormatRRValue(rr),
				Source:     e.source,
				SeenAt:     seenStr,
			})
			switch rr.Type {
			case dns.TypePTR:
				if strings.HasPrefix(strings.ToLower(rr.Name), "_services._dns-sd._udp.") {
					typeSet[rr.Target] = true
				} else if strings.HasPrefix(rr.Name, "_") {
					sv := ensureSvc(rr.Target, rr.Name)
					sv.PtrTTL = rr.TTL
					sv.Source = e.source
					sv.LastSeen = seenStr
				}
			case dns.TypeSRV:
				svcType := ""
				if idx := strings.Index(rr.Name, "._"); idx > 0 {
					svcType = rr.Name[idx+1:]
				}
				sv := ensureSvc(rr.Name, svcType)
				sv.Hostname = rr.Target
				sv.Port = rr.Port
				sv.Priority = rr.Priority
				sv.Weight = rr.Weight
				sv.SrvTTL = rr.TTL
				sv.CacheFlushSeen = sv.CacheFlushSeen || e.cf
				sv.Source = e.source
				sv.LastSeen = seenStr
			case dns.TypeTXT:
				svcType := ""
				if idx := strings.Index(rr.Name, "._"); idx > 0 {
					svcType = rr.Name[idx+1:]
				}
				sv := ensureSvc(rr.Name, svcType)
				sv.TXT = append([]string(nil), rr.TXT...)
				sv.TxtTTL = rr.TTL
				sv.CacheFlushSeen = sv.CacheFlushSeen || e.cf
				sv.Source = e.source
				sv.LastSeen = seenStr
			case dns.TypeA:
				hk := strings.ToLower(rr.Name)
				hostV4[hk] = appendUniqueStr(hostV4[hk], rr.IP)
				hostTTL[hk] = rr.TTL
				hostCF[hk] = hostCF[hk] || e.cf
			case dns.TypeAAAA:
				hk := strings.ToLower(rr.Name)
				hostV6[hk] = appendUniqueStr(hostV6[hk], rr.IP)
				hostTTL[hk] = rr.TTL
				hostCF[hk] = hostCF[hk] || e.cf
			}
		}
	}

	for st := range typeSet {
		serviceTypes = append(serviceTypes, st)
	}
	sort.Strings(serviceTypes)

	for _, sv := range svcMap {
		if sv.Hostname != "" {
			hk := strings.ToLower(sv.Hostname)
			if v4, ok := hostV4[hk]; ok {
				sv.IPv4s = append([]string(nil), v4...)
			}
			if v6, ok := hostV6[hk]; ok {
				sv.IPv6s = append([]string(nil), v6...)
			}
			sv.HostTTL = hostTTL[hk]
			sv.CacheFlushSeen = sv.CacheFlushSeen || hostCF[hk]
		}
		services = append(services, *sv)
	}
	sort.Slice(services, func(i, j int) bool {
		return services[i].InstanceFQDN < services[j].InstanceFQDN
	})
	sort.Slice(records, func(i, j int) bool {
		if records[i].Name != records[j].Name {
			return records[i].Name < records[j].Name
		}
		return records[i].Type < records[j].Type
	})
	if serviceTypes == nil {
		serviceTypes = []string{}
	}
	if services == nil {
		services = []DiscoveredService{}
	}
	if records == nil {
		records = []RRView{}
	}
	return serviceTypes, services, records
}

func appendUniqueStr(dst []string, v string) []string {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

func (c *Client) setLastError(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte, mode string) {
	summary, fc, fields, isErr := DescribeMessageFieldsWithMode(raw, mode)
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      c.targetPeer(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) targetPeer() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.targetAddr != nil {
		return c.targetAddr.String()
	}
	return net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	running := c.running
	state := c.state
	lastErr := c.lastError
	localAddr := ""
	if c.conn != nil {
		localAddr = c.conn.LocalAddr().String()
	}
	peer := ""
	if c.targetAddr != nil {
		peer = c.targetAddr.String()
	} else {
		peer = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	}
	latest := c.latestResult
	history := append([]QueryResult(nil), c.history...)
	serviceTypes, services, records := c.buildViewsLocked()
	c.mu.RUnlock()

	if history == nil {
		history = []QueryResult{}
	}
	status := ClientStatus{
		State:           state,
		Connected:       running,
		Multicast:       cfg.MulticastEnabled,
		Peer:            peer,
		LocalAddr:       localAddr,
		LastError:       lastErr,
		TotalTx:         c.totalTx.Load(),
		TotalRx:         c.totalRx.Load(),
		TotalErr:        c.totalErr.Load(),
		AnnouncesSeen:   c.announcesSeen.Load(),
		GoodbyesSeen:    c.goodbyesSeen.Load(),
		CacheFlushCount: c.cfCount.Load(),
		CachedRecords:   len(records),
		CachedServices:  len(services),
	}
	return map[string]any{
		"running":      running,
		"config":       cfg,
		"status":       status,
		"serviceTypes": serviceTypes,
		"services":     services,
		"records":      records,
		"latestResult": latest,
		"history":      history,
	}
}

func (c *Client) emitStatus(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		prev := c.lastEmitAt.Load()
		if now-prev < 150 {
			return
		}
		if !c.lastEmitAt.CompareAndSwap(prev, now) {
			return
		}
	} else {
		c.lastEmitAt.Store(now)
	}
	c.host.Emit("mdns:client", c.SnapshotMap())
}
