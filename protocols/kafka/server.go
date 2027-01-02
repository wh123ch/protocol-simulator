package kafka

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ServerStats extends core.ServerGovStats with Kafka broker metrics.
type ServerStats struct {
	core.ServerGovStats
	TopicCount     int    `json:"topicCount"`
	PartitionCount int    `json:"partitionCount"`
	RecordCount    int    `json:"recordCount"`
	GroupCount     int    `json:"groupCount"`
	TotalProduces  uint64 `json:"totalProduces"`
	TotalFetches   uint64 `json:"totalFetches"`
	BadCRCCount    uint64 `json:"badCrcCount"`
	TotalAPIReqs   uint64 `json:"totalApiReqs"`
}

type kafkaConn struct {
	id       string
	conn     net.Conn
	peer     string
	peerIP   string
	clientID string
	writeMu  sync.Mutex
}

// Server is a pure-Go plaintext Apache Kafka binary wire protocol broker simulator.
type Server struct {
	host   core.Host
	broker *Broker
	gov    *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	listenHost string
	listenPort int
	rawConns   map[string]net.Conn
	nextConnID atomic.Int64
	wg         sync.WaitGroup

	totalProduces atomic.Uint64
	totalFetches  atomic.Uint64
	badCRCCount   atomic.Uint64
	totalAPIReqs  atomic.Uint64
}

// NewServer constructs a Kafka broker simulator server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	b := NewBroker(cfg.MaxRecordsPerPart)
	if cfg.SeedDemoData {
		b.SeedDemo()
	}
	return &Server{
		host:     host,
		broker:   b,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[string]net.Conn),
	}
}

func (s *Server) Broker() *Broker { return s.broker }

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.broker.SetMaxRecordsPerPart(cfg.MaxRecordsPerPart)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalProduces.Store(0)
	s.totalFetches.Store(0)
	s.badCRCCount.Store(0)
	s.totalAPIReqs.Store(0)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start opens the TCP listener and begins accepting Kafka client connections.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 Kafka 监听失败 (%s): %w", "Failed to listen Kafka (%s): %w"), addr, err)
	}
	tcpAddr, _ := ln.Addr().(*net.TCPAddr)
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.listenHost = s.cfg.Host
	if tcpAddr != nil {
		s.listenPort = tcpAddr.Port
	} else {
		s.listenPort = s.cfg.Port
	}
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("Kafka Broker 已启动，监听 %s（PLAINTEXT / RecordBatch v2）", "Kafka broker started on %s (PLAINTEXT / RecordBatch v2)"), listenAddr), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active connections promptly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	conns := make([]net.Conn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]net.Conn)
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("Kafka Broker 已停止", "Kafka broker stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot (zero raw []byte).
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	running := s.running
	listen := s.listenAddr
	s.mu.RUnlock()

	tc, pc, rc, gc := s.broker.Counts()
	return map[string]any{
		"running":       running,
		"listenAddr":    listen,
		"config":        s.GetConfig(),
		"supportedApis": SupportedAPIs(),
		"stats": ServerStats{
			ServerGovStats: gst,
			TopicCount:     tc,
			PartitionCount: pc,
			RecordCount:    rc,
			GroupCount:     gc,
			TotalProduces:  s.totalProduces.Load(),
			TotalFetches:   s.totalFetches.Load(),
			BadCRCCount:    s.badCRCCount.Load(),
			TotalAPIReqs:   s.totalAPIReqs.Load(),
		},
		"conns":  conns,
		"topics": s.broker.SnapshotTopics(),
		"groups": s.broker.SnapshotGroups(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("kafka:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary, peer string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "Kafka.Frame", Raw: fc, Value: summary}}
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			stopping := !s.running
			s.mu.Unlock()
			if stopping {
				return
			}
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}
		id := fmt.Sprintf("kafka-%d", s.nextConnID.Add(1))
		hostIP, _, splitErr := net.SplitHostPort(peer)
		if splitErr != nil {
			hostIP = peer
		}
		kc := &kafkaConn{id: id, conn: conn, peer: peer, peerIP: hostIP}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[id] = conn
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, "PLAINTEXT", func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)
		go s.handleConn(kc)
	}
}

func (s *Server) writeFrame(kc *kafkaConn, frame []byte, fc, summary string, fields []core.FieldDetail, isErr bool) error {
	kc.writeMu.Lock()
	_ = kc.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := kc.conn.Write(frame)
	_ = kc.conn.SetWriteDeadline(time.Time{})
	kc.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.gov.IncTx(len(frame))
	s.gov.TouchConn(kc.id, 0, len(frame), isErr)
	s.gov.SetLastSummary(summary)
	if isErr {
		s.gov.IncError()
	}
	s.logFrame(core.DirTX, kc.peer, fc, summary, BytesToHex(frame), fields, isErr)
	return nil
}

func (s *Server) handleConn(kc *kafkaConn) {
	defer s.wg.Done()
	defer func() {
		_ = kc.conn.Close()
		s.mu.Lock()
		delete(s.rawConns, kc.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(kc.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), kc.peer, kc.id), kc.peer, false)
		s.emitSnapshot()
	}()

	for {
		cfg := s.GetConfig()
		_ = kc.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		frame, err := ReadFrame(kc.conn, cfg.MaxFrameBytes)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return
			}
			s.gov.IncRx(len(frame))
			s.gov.IncError()
			s.gov.TouchConn(kc.id, len(frame), 0, true)
			fc, sum, fields := DescribeMalformedFrame(frame, err)
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
			return
		}
		if len(frame) < 12 {
			s.gov.IncRx(len(frame))
			s.gov.IncError()
			s.gov.TouchConn(kc.id, len(frame), 0, true)
			fc, sum, fields := DescribeMalformedFrame(frame, errors.New("frame shorter than Kafka RequestHeader v1 minimum"))
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
			return
		}

		s.gov.IncRx(len(frame))
		s.gov.TouchConn(kc.id, len(frame), 0, false)

		hdr, bodyReader, herr := DecodeRequestHeader(frame[4:])
		if herr != nil {
			s.gov.IncError()
			s.gov.TouchConn(kc.id, 0, 0, true)
			fc, sum, fields := DescribeMalformedFrame(frame, herr)
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
			return
		}
		if cid := derefStr(hdr.ClientID); cid != "" {
			kc.clientID = cid
		}
		s.gov.SetConnIdentity(kc.id, fmt.Sprintf("%s | %s v%d", fallbackStr(kc.clientID, "anon"), APIName(hdr.APIKey), hdr.APIVersion))
		s.totalAPIReqs.Add(1)

		closeConn := s.dispatchRequest(kc, cfg, hdr, bodyReader, frame)
		if closeConn {
			return
		}
	}
}

func (s *Server) dispatchRequest(kc *kafkaConn, cfg ServerConfig, hdr RequestHeader, body *Reader, frame []byte) bool {
	opName := APIName(hdr.APIKey)

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}

	// Global disabled-op guard.
	if s.gov.IsOpDisabled(opName) {
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "Kafka.Policy", Raw: "DISABLED", Value: core.Tr("服务端策略已禁用此 API", "API disabled by server policy")},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
		s.sendPolicyError(kc, hdr, ErrInvalidRequest, fmt.Sprintf("API %s disabled", opName))
		return false
	}

	// Fault injection check (matches op name or numeric api key; target = peer IP or client ID).
	target := kc.peerIP
	if kc.clientID != "" {
		target = kc.clientID + " " + kc.peerIP
	}
	outcome, hit := s.gov.MatchFault(opName, target)
	if !hit {
		outcome, hit = s.gov.MatchFault(strconv.Itoa(int(hdr.APIKey)), target)
	}
	if hit {
		switch outcome.Action {
		case core.FaultDrop:
			fc, sum, fields := DescribeRequestSummary(hdr, frame)
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：静默丢弃 %s corr=%d", "Fault injection: silently dropped %s corr=%d"), opName, hdr.CorrelationID), kc.peer, true)
			return false
		case core.FaultDisconnect:
			fc, sum, fields := DescribeRequestSummary(hdr, frame)
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：断开连接 (%s corr=%d)", "Fault injection: disconnect (%s corr=%d)"), opName, hdr.CorrelationID), kc.peer, true)
			return true
		case core.FaultDelay:
			if outcome.Delay > 0 {
				time.Sleep(outcome.Delay)
			}
		case core.FaultErrorCode:
			fc, sum, fields := DescribeRequestSummary(hdr, frame)
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)
			code := parseFaultErrorCode(outcome.ErrorCode)
			s.sendPolicyError(kc, hdr, code, outcome.Note)
			return false
		case core.FaultTruncate, core.FaultCorruptChecksum:
			// Let normal handler encode frame then mutate it before sending.
			return s.handleAPI(kc, cfg, hdr, body, frame, &outcome)
		}
	}

	return s.handleAPI(kc, cfg, hdr, body, frame, nil)
}

func (s *Server) sendWithFault(kc *kafkaConn, hdr RequestHeader, respFrame []byte, respHdrFlexible bool, errCode int16, detail string, extra []core.FieldDetail, fault *core.FaultOutcome) {
	if fault != nil && (fault.Action == core.FaultTruncate || fault.Action == core.FaultCorruptChecksum) {
		var idxs []int
		if fault.Action == core.FaultCorruptChecksum {
			if len(respFrame) > 8 {
				idxs = []int{len(respFrame) - 1}
				// For Fetch responses containing a RecordBatch v2, corrupt inside payload end (triggers CRC-32C fail).
			}
		}
		mut := core.ApplyFrameFault(fault.Action, respFrame, idxs...)
		fc, sum, fields := DescribeRawFault(fault.Action, hdr.APIKey, hdr.CorrelationID, mut)
		_ = s.writeFrame(kc, mut, fc, sum, fields, true)
		return
	}
	fc, sum, fields, isErr := DescribeResponseSummary(hdr.APIKey, hdr.APIVersion, hdr.CorrelationID, errCode, respFrame, respHdrFlexible, detail, extra...)
	_ = s.writeFrame(kc, respFrame, fc, sum, fields, isErr)
}

func (s *Server) handleAPI(kc *kafkaConn, cfg ServerConfig, hdr RequestHeader, body *Reader, frame []byte, fault *core.FaultOutcome) bool {
	s.mu.RLock()
	advHost, advPort := cfg.effectiveAdvertised(s.listenHost, s.listenPort)
	s.mu.RUnlock()

	switch hdr.APIKey {
	case APIApiVersions:
		req, err := DecodeApiVersionsRequest(body, hdr.APIVersion)
		if err != nil && hdr.APIVersion >= 0 && hdr.APIVersion <= 3 {
			s.gov.IncError()
			fc, sum, fields := DescribeMalformedFrame(frame, err)
			s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
			return true
		}
		var rxExtra []core.FieldDetail
		if req.ClientSoftwareName != "" {
			rxExtra = append(rxExtra,
				core.FieldDetail{Name: "ApiVersions.Software", Raw: req.ClientSoftwareName, Value: req.ClientSoftwareVersion},
			)
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame, rxExtra...)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		apis := SupportedAPIs()
		entries := make([]ApiVersionEntry, 0, len(apis))
		for _, a := range apis {
			entries = append(entries, ApiVersionEntry{APIKey: a.APIKey, Name: a.Name, MinVersion: a.MinVersion, MaxVersion: a.MaxVersion})
		}
		respVer := hdr.APIVersion
		errCode := ErrNone
		// Per KIP-511: unsupported ApiVersions version responds using v0 header + v0 body.
		if hdr.APIVersion < 0 || hdr.APIVersion > 3 {
			respVer = 0
			errCode = ErrUnsupportedVersion
		}
		w := NewWriter(160)
		EncodeResponseHeader(w, hdr.CorrelationID, false) // ApiVersionsResponse ALWAYS uses header v0!
		EncodeApiVersionsResponse(w, ApiVersionsResponse{
			ErrorCode:      errCode,
			ApiKeys:        entries,
			ThrottleTimeMs: 0,
		}, respVer)
		respFrame := WrapFrame(w.Bytes())
		extra := []core.FieldDetail{
			{Name: "ApiVersions.Count", Raw: strconv.Itoa(len(entries)), Value: fmt.Sprintf(core.Tr("支持 %d 个 API", "%d supported API(s)"), len(entries))},
		}
		detail := fmt.Sprintf("apis=%d err=%d (%s)", len(entries), errCode, ErrorCodeName(errCode))
		s.sendWithFault(kc, hdr, respFrame, false, errCode, detail, extra, fault)
		return false

	case APIMetadata:
		if hdr.APIVersion < 1 || hdr.APIVersion > 4 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeMetadataRequest(body, hdr.APIVersion)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		reqTopicDesc := core.Tr("全部主题 (null)", "All topics (null)")
		if !req.AllTopics {
			reqTopicDesc = strings.Join(req.Topics, ", ")
			if reqTopicDesc == "" {
				reqTopicDesc = core.Tr("空列表 (仅 Broker 集群信息)", "Empty (cluster brokers only)")
			}
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "Metadata.Topics", Raw: reqTopicDesc, Value: fmt.Sprintf(core.Tr("自动建主题=%v", "AutoCreate=%v"), req.AllowAutoTopicCreation)},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		topics := s.broker.MetadataTopics(req.Topics, req.AllTopics, cfg.BrokerID, cfg.AutoCreateTopics && (hdr.APIVersion < 4 || req.AllowAutoTopicCreation), cfg.DefaultPartitions)
		firstErr := ErrNone
		for _, t := range topics {
			if t.ErrorCode != ErrNone {
				firstErr = t.ErrorCode
				break
			}
		}
		rack := cfg.Rack
		var cid *string
		if cfg.ClusterID != "" {
			c := cfg.ClusterID
			cid = &c
		}
		resp := MetadataResponse{
			ThrottleTimeMs: 0,
			Brokers:        []MetadataBroker{{NodeID: cfg.BrokerID, Host: advHost, Port: advPort, Rack: &rack}},
			ClusterID:      cid,
			ControllerID:   cfg.BrokerID,
			Topics:         topics,
		}
		w := NewWriter(256)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeMetadataResponse(w, resp, hdr.APIVersion)
		respFrame := WrapFrame(w.Bytes())
		detail := fmt.Sprintf("brokers=1 topics=%d err=%d (%s)", len(topics), firstErr, ErrorCodeName(firstErr))
		s.sendWithFault(kc, hdr, respFrame, false, firstErr, detail, []core.FieldDetail{
			{Name: "Metadata.Broker", Raw: fmt.Sprintf("%d@%s:%d", cfg.BrokerID, advHost, advPort), Value: core.Tr("单节点 Broker", "Single-node broker")},
			{Name: "Metadata.TopicCount", Raw: strconv.Itoa(len(topics)), Value: core.Tr("返回主题数", "Returned topics")},
		}, fault)
		return false

	case APIProduce:
		if hdr.APIVersion < 3 || hdr.APIVersion > 5 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeProduceRequest(body, hdr.APIVersion)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		var rxExtra []core.FieldDetail
		rxExtra = append(rxExtra,
			core.FieldDetail{Name: "Produce.Acks", Raw: strconv.Itoa(int(req.Acks)), Value: core.Tr("确认级别 (0=不回包, 1/-1=确认)", "Ack level (0=no reply, 1/-1=ack)")},
			core.FieldDetail{Name: "Produce.TimeoutMs", Raw: strconv.Itoa(int(req.TimeoutMs)), Value: "ms"},
		)
		respTopics := make([]ProduceTopicResp, 0, len(req.Topics))
		firstErr := ErrNone
		summaryParts := make([]string, 0, len(req.Topics))
		nowMs := time.Now().UnixMilli()
		for _, t := range req.Topics {
			partResps := make([]ProducePartitionResp, 0, len(t.Partitions))
			for _, p := range t.Partitions {
				bo, lso, batches, ec, emsg := s.broker.AppendBatch(t.Name, p.Index, p.Records, cfg.AutoCreateTopics, cfg.DefaultPartitions)
				if ec != ErrNone {
					if firstErr == ErrNone {
						firstErr = ec
					}
					if ec == ErrCorruptMessage {
						s.badCRCCount.Add(1)
					}
					rxExtra = append(rxExtra, core.FieldDetail{
						Name:  fmt.Sprintf("Produce.%s[%d]", t.Name, p.Index),
						Raw:   ErrorCodeName(ec),
						Value: fallbackStr(emsg, ErrorCodeDesc(ec)),
					})
				} else {
					s.totalProduces.Add(1)
				}
				for _, b := range batches {
					rxExtra = append(rxExtra, batchFields(fmt.Sprintf("%s[%d]", t.Name, p.Index), b)...)
				}
				summaryParts = append(summaryParts, fmt.Sprintf("%s[%d]@%d(%s)", t.Name, p.Index, bo, ErrorCodeName(ec)))
				partResps = append(partResps, ProducePartitionResp{
					Index:           p.Index,
					ErrorCode:       ec,
					BaseOffset:      bo,
					LogAppendTimeMs: nowMs,
					LogStartOffset:  lso,
				})
			}
			respTopics = append(respTopics, ProduceTopicResp{Name: t.Name, Partitions: partResps})
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame, rxExtra...)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, firstErr != ErrNone)
		s.emitSnapshot()

		if req.Acks == 0 {
			return false
		}
		w := NewWriter(192)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeProduceResponse(w, ProduceResponse{Responses: respTopics, ThrottleTimeMs: 0}, hdr.APIVersion)
		respFrame := WrapFrame(w.Bytes())
		s.sendWithFault(kc, hdr, respFrame, false, firstErr, strings.Join(summaryParts, ", "), nil, fault)
		return false

	case APIFetch:
		if hdr.APIVersion < 4 || hdr.APIVersion > 7 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeFetchRequest(body, hdr.APIVersion)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		var rxExtra []core.FieldDetail
		rxExtra = append(rxExtra, core.FieldDetail{Name: "Fetch.MaxBytes", Raw: strconv.Itoa(int(req.MaxBytes)), Value: "bytes"})
		respTopics := make([]FetchTopicResp, 0, len(req.Topics))
		var txExtra []core.FieldDetail
		firstErr := ErrNone
		totalRecs := 0
		for _, t := range req.Topics {
			parts := make([]FetchPartitionResp, 0, len(t.Partitions))
			for _, p := range t.Partitions {
				rxExtra = append(rxExtra, core.FieldDetail{
					Name:  fmt.Sprintf("Fetch.%s[%d]", t.Topic, p.Partition),
					Raw:   fmt.Sprintf("offset=%d", p.FetchOffset),
					Value: fmt.Sprintf("maxBytes=%d", p.PartitionMaxBytes),
				})
				hwm, lso, rawBatch, crc, cnt, ec := s.broker.ReadPartition(t.Topic, p.Partition, p.FetchOffset, p.PartitionMaxBytes)
				if ec != ErrNone && firstErr == ErrNone {
					firstErr = ec
				}
				if ec == ErrNone {
					s.totalFetches.Add(1)
					totalRecs += cnt
				}
				if cnt > 0 {
					txExtra = append(txExtra, core.FieldDetail{
						Name:  fmt.Sprintf("Batch.%s[%d]", t.Topic, p.Partition),
						Raw:   fmt.Sprintf("CRC=0x%08X", crc),
						Value: fmt.Sprintf(core.Tr("返回 %d 条记录, HWM=%d", "%d record(s), HWM=%d"), cnt, hwm),
					})
				}
				parts = append(parts, FetchPartitionResp{
					PartitionIndex:   p.Partition,
					ErrorCode:        ec,
					HighWatermark:    hwm,
					LastStableOffset: hwm,
					LogStartOffset:   lso,
					RecordsRaw:       rawBatch,
				})
			}
			respTopics = append(respTopics, FetchTopicResp{Topic: t.Topic, Partitions: parts})
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame, rxExtra...)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		w := NewWriter(512)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeFetchResponse(w, FetchResponse{
			ThrottleTimeMs: 0,
			ErrorCode:      ErrNone,
			SessionID:      0,
			Responses:      respTopics,
		}, hdr.APIVersion)
		respFrame := WrapFrame(w.Bytes())
		detail := fmt.Sprintf("records=%d err=%d (%s)", totalRecs, firstErr, ErrorCodeName(firstErr))
		s.sendWithFault(kc, hdr, respFrame, false, firstErr, detail, txExtra, fault)
		return false

	case APIListOffsets:
		if hdr.APIVersion < 1 || hdr.APIVersion > 2 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeListOffsetsRequest(body, hdr.APIVersion)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		var rxExtra []core.FieldDetail
		respTopics := make([]ListOffsetsTopicResp, 0, len(req.Topics))
		firstErr := ErrNone
		for _, t := range req.Topics {
			parts := make([]ListOffsetsPartitionResp, 0, len(t.Partitions))
			for _, p := range t.Partitions {
				rxExtra = append(rxExtra, core.FieldDetail{
					Name:  fmt.Sprintf("ListOffsets.%s[%d]", t.Name, p.PartitionIndex),
					Raw:   strconv.FormatInt(p.Timestamp, 10),
					Value: listOffsetTimestampDesc(p.Timestamp),
				})
				off, ts, ec := s.broker.ListOffset(t.Name, p.PartitionIndex, p.Timestamp)
				if ec != ErrNone && firstErr == ErrNone {
					firstErr = ec
				}
				parts = append(parts, ListOffsetsPartitionResp{
					PartitionIndex: p.PartitionIndex,
					ErrorCode:      ec,
					Timestamp:      ts,
					Offset:         off,
				})
			}
			respTopics = append(respTopics, ListOffsetsTopicResp{Name: t.Name, Partitions: parts})
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame, rxExtra...)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		w := NewWriter(160)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeListOffsetsResponse(w, ListOffsetsResponse{ThrottleTimeMs: 0, Topics: respTopics}, hdr.APIVersion)
		respFrame := WrapFrame(w.Bytes())
		s.sendWithFault(kc, hdr, respFrame, false, firstErr, fmt.Sprintf("topics=%d err=%d (%s)", len(respTopics), firstErr, ErrorCodeName(firstErr)), nil, fault)
		return false

	case APICreateTopics:
		if hdr.APIVersion < 1 || hdr.APIVersion > 2 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeCreateTopicsRequest(body, hdr.APIVersion)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		var rxExtra []core.FieldDetail
		res := make([]CreateTopicResult, 0, len(req.Topics))
		firstErr := ErrNone
		for _, t := range req.Topics {
			rxExtra = append(rxExtra, core.FieldDetail{
				Name:  "CreateTopic." + t.Name,
				Raw:   fmt.Sprintf("partitions=%d rf=%d", t.NumPartitions, t.ReplicationFactor),
				Value: fmt.Sprintf("validateOnly=%v", req.ValidateOnly),
			})
			ec, emsg := s.broker.CreateTopic(t.Name, t.NumPartitions, cfg.DefaultPartitions, req.ValidateOnly)
			if ec != ErrNone && firstErr == ErrNone {
				firstErr = ec
			}
			var mp *string
			if emsg != "" {
				m := emsg
				mp = &m
			}
			res = append(res, CreateTopicResult{Name: t.Name, ErrorCode: ec, ErrorMessage: mp})
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame, rxExtra...)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)
		s.emitSnapshot()

		w := NewWriter(160)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeCreateTopicsResponse(w, CreateTopicsResponse{ThrottleTimeMs: 0, Topics: res}, hdr.APIVersion)
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, firstErr, fmt.Sprintf("created=%d err=%d (%s)", len(res), firstErr, ErrorCodeName(firstErr)), nil, fault)
		return false

	case APIDeleteTopics:
		if hdr.APIVersion != 1 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeDeleteTopicsRequest(body)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "DeleteTopics.Names", Raw: strings.Join(req.TopicNames, ", "), Value: fmt.Sprintf("%d topic(s)", len(req.TopicNames))},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		res := make([]DeleteTopicResult, 0, len(req.TopicNames))
		firstErr := ErrNone
		for _, name := range req.TopicNames {
			ec := s.broker.DeleteTopic(name)
			if ec != ErrNone && firstErr == ErrNone {
				firstErr = ec
			}
			res = append(res, DeleteTopicResult{Name: name, ErrorCode: ec})
		}
		s.emitSnapshot()

		w := NewWriter(128)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeDeleteTopicsResponse(w, DeleteTopicsResponse{ThrottleTimeMs: 0, Responses: res})
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, firstErr, fmt.Sprintf("deleted=%d err=%d (%s)", len(res), firstErr, ErrorCodeName(firstErr)), nil, fault)
		return false

	case APIFindCoordinator:
		if hdr.APIVersion != 1 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeFindCoordinatorRequest(body)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "Coordinator.Key", Raw: req.Key, Value: fmt.Sprintf("keyType=%d", req.KeyType)},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		w := NewWriter(128)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeFindCoordinatorResponse(w, FindCoordinatorResponse{
			ThrottleTimeMs: 0,
			ErrorCode:      ErrNone,
			NodeID:         cfg.BrokerID,
			Host:           advHost,
			Port:           advPort,
		})
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, ErrNone, fmt.Sprintf("node=%d %s:%d", cfg.BrokerID, advHost, advPort), nil, fault)
		return false

	case APIOffsetCommit:
		if hdr.APIVersion != 2 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeOffsetCommitRequest(body)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		var rxExtra []core.FieldDetail
		rxExtra = append(rxExtra, core.FieldDetail{Name: "OffsetCommit.Group", Raw: req.GroupID, Value: fmt.Sprintf("gen=%d member=%s", req.GenerationID, req.MemberID)})
		resTopics := make([]OffsetCommitTopicResp, 0, len(req.Topics))
		firstErr := ErrNone
		for _, t := range req.Topics {
			parts := make([]OffsetCommitPartitionResp, 0, len(t.Partitions))
			for _, p := range t.Partitions {
				ec := s.broker.CommitOffset(req.GroupID, t.Name, p.PartitionIndex, p.CommittedOffset, derefStr(p.CommittedMetadata))
				if ec != ErrNone && firstErr == ErrNone {
					firstErr = ec
				}
				rxExtra = append(rxExtra, core.FieldDetail{
					Name:  fmt.Sprintf("Commit.%s[%d]", t.Name, p.PartitionIndex),
					Raw:   strconv.FormatInt(p.CommittedOffset, 10),
					Value: derefStr(p.CommittedMetadata),
				})
				parts = append(parts, OffsetCommitPartitionResp{PartitionIndex: p.PartitionIndex, ErrorCode: ec})
			}
			resTopics = append(resTopics, OffsetCommitTopicResp{Name: t.Name, Partitions: parts})
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame, rxExtra...)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)
		s.emitSnapshot()

		w := NewWriter(128)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeOffsetCommitResponse(w, OffsetCommitResponse{Topics: resTopics})
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, firstErr, fmt.Sprintf("group=%s err=%d (%s)", req.GroupID, firstErr, ErrorCodeName(firstErr)), nil, fault)
		return false

	case APIOffsetFetch:
		if hdr.APIVersion < 1 || hdr.APIVersion > 3 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeOffsetFetchRequest(body, hdr.APIVersion)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "OffsetFetch.Group", Raw: req.GroupID, Value: fmt.Sprintf("allTopics=%v topics=%d", req.AllTopics, len(req.Topics))},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		resTopics := s.broker.FetchOffsets(req.GroupID, req.Topics, req.AllTopics)
		w := NewWriter(160)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeOffsetFetchResponse(w, OffsetFetchResponse{ThrottleTimeMs: 0, Topics: resTopics, ErrorCode: ErrNone}, hdr.APIVersion)
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, ErrNone, fmt.Sprintf("group=%s topics=%d", req.GroupID, len(resTopics)), nil, fault)
		return false

	case APIHeartbeat:
		if hdr.APIVersion != 1 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeHeartbeatRequest(body)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "Heartbeat.Group", Raw: req.GroupID, Value: fmt.Sprintf("gen=%d member=%s", req.GenerationID, req.MemberID)},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		ec := s.broker.RecordHeartbeat(req.GroupID, req.MemberID, req.GenerationID)
		s.emitSnapshot()

		w := NewWriter(32)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeHeartbeatResponse(w, HeartbeatResponse{ThrottleTimeMs: 0, ErrorCode: ec})
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, ec, fmt.Sprintf("group=%s err=%d", req.GroupID, ec), nil, fault)
		return false

	case APILeaveGroup:
		if hdr.APIVersion != 1 {
			s.logAndSendUnsupported(kc, hdr, frame)
			return false
		}
		req, err := DecodeLeaveGroupRequest(body)
		if err != nil {
			s.logMalformed(kc, frame, err)
			return true
		}
		fc, sum, fields := DescribeRequestSummary(hdr, frame,
			core.FieldDetail{Name: "LeaveGroup.Group", Raw: req.GroupID, Value: fmt.Sprintf("member=%s", req.MemberID)},
		)
		s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, false)

		ec := s.broker.RemoveMember(req.GroupID, req.MemberID)
		s.emitSnapshot()

		w := NewWriter(32)
		EncodeResponseHeader(w, hdr.CorrelationID, false)
		EncodeLeaveGroupResponse(w, LeaveGroupResponse{ThrottleTimeMs: 0, ErrorCode: ec})
		s.sendWithFault(kc, hdr, WrapFrame(w.Bytes()), false, ec, fmt.Sprintf("group=%s err=%d", req.GroupID, ec), nil, fault)
		return false

	default:
		s.logAndSendUnsupported(kc, hdr, frame)
		return false
	}
}

func (s *Server) logMalformed(kc *kafkaConn, frame []byte, err error) {
	s.gov.IncError()
	s.gov.TouchConn(kc.id, 0, 0, true)
	fc, sum, fields := DescribeMalformedFrame(frame, err)
	s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
}

func (s *Server) logAndSendUnsupported(kc *kafkaConn, hdr RequestHeader, frame []byte) {
	fc, sum, fields := DescribeRequestSummary(hdr, frame,
		core.FieldDetail{Name: "Kafka.Unsupported", Raw: fmt.Sprintf("%s v%d", APIName(hdr.APIKey), hdr.APIVersion), Value: ErrorCodeDesc(ErrUnsupportedVersion)},
	)
	s.logFrame(core.DirRX, kc.peer, fc, sum, BytesToHex(frame), fields, true)
	s.sendPolicyError(kc, hdr, ErrUnsupportedVersion, ErrorCodeDesc(ErrUnsupportedVersion))
}

func (s *Server) sendPolicyError(kc *kafkaConn, hdr RequestHeader, errCode int16, msg string) {
	w := NewWriter(64)
	EncodeResponseHeader(w, hdr.CorrelationID, false)
	switch hdr.APIKey {
	case APIApiVersions:
		apis := SupportedAPIs()
		entries := make([]ApiVersionEntry, 0, len(apis))
		for _, a := range apis {
			entries = append(entries, ApiVersionEntry{APIKey: a.APIKey, MinVersion: a.MinVersion, MaxVersion: a.MaxVersion})
		}
		EncodeApiVersionsResponse(w, ApiVersionsResponse{ErrorCode: errCode, ApiKeys: entries}, 0)
	case APIMetadata:
		ver := clampVer(hdr.APIVersion, 1, 4)
		EncodeMetadataResponse(w, MetadataResponse{Brokers: []MetadataBroker{}, Topics: []MetadataTopic{}, ControllerID: -1}, ver)
	case APIProduce:
		ver := clampVer(hdr.APIVersion, 3, 5)
		EncodeProduceResponse(w, ProduceResponse{Responses: []ProduceTopicResp{{Name: "_error", Partitions: []ProducePartitionResp{{Index: 0, ErrorCode: errCode, BaseOffset: -1, LogAppendTimeMs: -1, LogStartOffset: -1}}}}}, ver)
	case APIFetch:
		ver := clampVer(hdr.APIVersion, 4, 7)
		EncodeFetchResponse(w, FetchResponse{ErrorCode: errCode, Responses: []FetchTopicResp{}}, ver)
	case APIListOffsets:
		ver := clampVer(hdr.APIVersion, 1, 2)
		EncodeListOffsetsResponse(w, ListOffsetsResponse{Topics: []ListOffsetsTopicResp{}}, ver)
	case APICreateTopics:
		ver := clampVer(hdr.APIVersion, 1, 2)
		m := fallbackStr(msg, ErrorCodeDesc(errCode))
		EncodeCreateTopicsResponse(w, CreateTopicsResponse{Topics: []CreateTopicResult{{Name: "_error", ErrorCode: errCode, ErrorMessage: &m}}}, ver)
	case APIDeleteTopics:
		EncodeDeleteTopicsResponse(w, DeleteTopicsResponse{Responses: []DeleteTopicResult{{Name: "_error", ErrorCode: errCode}}})
	case APIFindCoordinator:
		m := fallbackStr(msg, ErrorCodeDesc(errCode))
		EncodeFindCoordinatorResponse(w, FindCoordinatorResponse{ErrorCode: errCode, ErrorMessage: &m, NodeID: -1})
	case APIOffsetCommit:
		EncodeOffsetCommitResponse(w, OffsetCommitResponse{Topics: []OffsetCommitTopicResp{}})
	case APIOffsetFetch:
		ver := clampVer(hdr.APIVersion, 1, 3)
		EncodeOffsetFetchResponse(w, OffsetFetchResponse{Topics: []OffsetFetchTopicResp{}, ErrorCode: errCode}, ver)
	case APIHeartbeat:
		EncodeHeartbeatResponse(w, HeartbeatResponse{ErrorCode: errCode})
	case APILeaveGroup:
		EncodeLeaveGroupResponse(w, LeaveGroupResponse{ErrorCode: errCode})
	default:
		w.WriteInt16(errCode)
	}
	frame := WrapFrame(w.Bytes())
	detail := fmt.Sprintf("err=%d (%s)", errCode, ErrorCodeName(errCode))
	if msg != "" {
		detail += " " + msg
	}
	fc, sum, fields, _ := DescribeResponseSummary(hdr.APIKey, hdr.APIVersion, hdr.CorrelationID, errCode, frame, false, detail)
	_ = s.writeFrame(kc, frame, fc, sum, fields, true)
}

func parseFaultErrorCode(raw string) int16 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ErrInvalidRequest
	}
	if n, err := strconv.Atoi(s); err == nil {
		return int16(n)
	}
	switch strings.ToUpper(s) {
	case "UNKNOWN_TOPIC_OR_PARTITION":
		return ErrUnknownTopicOrPartition
	case "CORRUPT_MESSAGE":
		return ErrCorruptMessage
	case "OFFSET_OUT_OF_RANGE":
		return ErrOffsetOutOfRange
	case "TOPIC_ALREADY_EXISTS":
		return ErrTopicAlreadyExists
	case "UNSUPPORTED_VERSION":
		return ErrUnsupportedVersion
	case "INVALID_TOPIC_EXCEPTION":
		return ErrInvalidTopic
	default:
		return ErrUnknownServer
	}
}

func clampVer(v, lo, hi int16) int16 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func fallbackStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func listOffsetTimestampDesc(ts int64) string {
	switch ts {
	case OffsetEarliest:
		return core.Tr("最早偏移量 (earliest=-2)", "Earliest offset (-2)")
	case OffsetLatest:
		return core.Tr("最新偏移量 (latest=-1)", "Latest offset (-1)")
	default:
		return fmt.Sprintf(core.Tr("按时间戳查找 (%d)", "By timestamp (%d)"), ts)
	}
}

// Keep binary imported check clean (used by callers via wire.go).
var _ = binary.BigEndian
