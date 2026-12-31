package s7plus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type runtimeTag struct {
	cfg   TagConfig
	crc   uint32
	value Value
}

type subEntry struct {
	ID           uint32
	SessionID    string
	Name         string
	UpdateRateMs uint32
	Addrs        []ItemAddress
	SeqNum       uint32
	CreditTick   byte
	SentCount    uint64
	LastPushAt   string
	CreatedAt    string
	conn         *s7pConn
}

type s7pConn struct {
	id           string
	conn         net.Conn
	remoteAddr   string
	writeMu      sync.Mutex
	srcRef       uint16
	dstRef       uint16
	srcTSAP      []byte
	dstTSAP      []byte
	tpduSizeExp  byte
	cotpReady    bool
	sessionID    uint32
	subContID    uint32
	sessionReady bool
	reasmBuf     []byte
}

func (c *s7pConn) writeFrame(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := c.conn.Write(raw)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

// Server simulates a Siemens S7-1200 / S7-1500 S7commPlus (0x72) PLC over TCP 102.
// Implements V1 (0x01) + V2 (0x02) plaintext OMS+ frames; detects and honestly rejects V3 (0x03 / DataFW1_5).
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	cpuState   string
	tagsByName map[string]*runtimeTag
	tagsByKey  map[string]*runtimeTag
	tagOrder   []string
	subs       map[uint32]*subEntry
	conns      map[string]*s7pConn
	stopCh     chan struct{}
	wg         sync.WaitGroup

	nextConnID atomic.Uint64
	nextObjID  atomic.Uint32
	seqHandle  atomic.Uint32

	notifSent  atomic.Uint64
	v3Rejected atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	cfg.normalize()
	s := &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		cpuState:   cfg.CPUState,
		tagsByName: make(map[string]*runtimeTag),
		tagsByKey:  make(map[string]*runtimeTag),
		subs:       make(map[uint32]*subEntry),
		conns:      make(map[string]*s7pConn),
	}
	s.nextObjID.Store(0x000003A0)
	s.seqHandle.Store(0x0000006A)
	s.mu.Lock()
	s.rebuildTagsLocked(cfg.Tags)
	s.mu.Unlock()
	return s
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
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

func (s *Server) rebuildTagsLocked(list []TagConfig) {
	s.tagsByName = make(map[string]*runtimeTag, len(list))
	s.tagsByKey = make(map[string]*runtimeTag, len(list))
	s.tagOrder = make([]string, 0, len(list))
	for _, tc := range list {
		val, err := ParseTagValue(tc.DataType, tc.Value)
		if err != nil {
			val = Value{DataType: DataTypeCodeByName(tc.DataType)}
		}
		tc.Value = val.String()
		rt := &runtimeTag{
			cfg:   tc,
			crc:   SymbolCRC32(tc.Name),
			value: val,
		}
		s.tagsByName[tc.Name] = rt
		s.tagsByKey[TagKey(tc.Area, tc.DBNumber, tc.LID)] = rt
		s.tagOrder = append(s.tagOrder, tc.Name)
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Tags = make([]TagConfig, 0, len(s.tagOrder))
	for _, name := range s.tagOrder {
		if rt, ok := s.tagsByName[name]; ok {
			tc := rt.cfg
			tc.Value = rt.value.String()
			cp.Tags = append(cp.Tags, tc)
		}
	}
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	if !s.running {
		s.cpuState = cfg.CPUState
		s.rebuildTagsLocked(cfg.Tags)
	} else {
		// Preserve live values for unchanged tags when updating config while running.
		oldVals := make(map[string]Value, len(s.tagsByName))
		for k, rt := range s.tagsByName {
			oldVals[k] = rt.value
		}
		s.rebuildTagsLocked(cfg.Tags)
		for k, v := range oldVals {
			if rt, ok := s.tagsByName[k]; ok && rt.value.DataType == v.DataType {
				rt.value = v
				rt.cfg.Value = v.String()
			}
		}
	}
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) SetGovernance(g core.GovernanceConfig) {
	g = core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = g
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.notifSent.Store(0)
	s.v3Rejected.Store(0)
	s.emitSnapshot()
}

func (s *Server) SetCPUState(state string) (string, error) {
	st := strings.ToUpper(strings.TrimSpace(state))
	if st != "RUN" && st != "STOP" {
		return "", fmt.Errorf(core.Tr("无效 CPU 状态: %s (仅支持 RUN / STOP)", "Invalid CPU state: %s (only RUN / STOP supported)"), state)
	}
	s.mu.Lock()
	s.cpuState = st
	s.cfg.CPUState = st
	s.mu.Unlock()
	s.logSys("CPU", "", fmt.Sprintf(core.Tr("PLC CPU 状态切换为 %s", "PLC CPU state switched to %s"), st), false)
	s.emitSnapshot()
	return st, nil
}

func (s *Server) SetTagValue(name, valStr string) error {
	s.mu.Lock()
	rt, ok := s.tagsByName[strings.TrimSpace(name)]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到符号: %s", "Symbol not found: %s"), name)
	}
	val, err := ParseTagValue(rt.cfg.DataType, valStr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	rt.value = val
	rt.cfg.Value = val.String()
	s.mu.Unlock()
	s.pushUpdatedTag(rt.cfg.Name)
	s.emitSnapshot()
	return nil
}

func (s *Server) UpsertTag(tc TagConfig) error {
	tc.Name = strings.TrimSpace(tc.Name)
	if tc.Name == "" {
		return errors.New(core.Tr("符号名不能为空", "Symbol name cannot be empty"))
	}
	tc.Area = normalizeAreaName(tc.Area)
	if tc.Area == "DB" && tc.DBNumber <= 0 {
		tc.DBNumber = 1
	}
	if tc.Area != "DB" {
		tc.DBNumber = 0
	}
	tc.DataType = normalizeDataTypeName(tc.DataType)
	val, err := ParseTagValue(tc.DataType, tc.Value)
	if err != nil {
		return err
	}
	tc.Value = val.String()

	s.mu.Lock()
	if tc.LID == 0 {
		tc.LID = uint32(len(s.tagOrder) + 20)
	}
	if old, ok := s.tagsByName[tc.Name]; ok {
		delete(s.tagsByKey, TagKey(old.cfg.Area, old.cfg.DBNumber, old.cfg.LID))
		old.cfg = tc
		old.value = val
		old.crc = SymbolCRC32(tc.Name)
		s.tagsByKey[TagKey(tc.Area, tc.DBNumber, tc.LID)] = old
	} else {
		rt := &runtimeTag{
			cfg:   tc,
			crc:   SymbolCRC32(tc.Name),
			value: val,
		}
		s.tagsByName[tc.Name] = rt
		s.tagsByKey[TagKey(tc.Area, tc.DBNumber, tc.LID)] = rt
		s.tagOrder = append(s.tagOrder, tc.Name)
	}
	s.syncConfigTagsLocked()
	s.mu.Unlock()
	s.emitSnapshot()
	return nil
}

func (s *Server) DeleteTag(name string) error {
	key := strings.TrimSpace(name)
	s.mu.Lock()
	rt, ok := s.tagsByName[key]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到符号: %s", "Symbol not found: %s"), key)
	}
	delete(s.tagsByName, key)
	delete(s.tagsByKey, TagKey(rt.cfg.Area, rt.cfg.DBNumber, rt.cfg.LID))
	next := make([]string, 0, len(s.tagOrder))
	for _, n := range s.tagOrder {
		if n != key {
			next = append(next, n)
		}
	}
	s.tagOrder = next
	s.syncConfigTagsLocked()
	s.mu.Unlock()
	s.emitSnapshot()
	return nil
}

func (s *Server) syncConfigTagsLocked() {
	list := make([]TagConfig, 0, len(s.tagOrder))
	for _, n := range s.tagOrder {
		if rt, ok := s.tagsByName[n]; ok {
			tc := rt.cfg
			tc.Value = rt.value.String()
			list = append(list, tc)
		}
	}
	s.cfg.Tags = list
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	listen := s.listenAddr
	cpu := s.cpuState
	running := s.running
	tags := make([]TagView, 0, len(s.tagOrder))
	for _, name := range s.tagOrder {
		rt := s.tagsByName[name]
		if rt == nil {
			continue
		}
		tags = append(tags, TagView{
			Name:     rt.cfg.Name,
			Area:     rt.cfg.Area,
			DBNumber: rt.cfg.DBNumber,
			LID:      rt.cfg.LID,
			CRC:      rt.crc,
			CRCHex:   fmt.Sprintf("0x%08X", rt.crc),
			Offset:   rt.cfg.Offset,
			DataType: rt.cfg.DataType,
			Value:    rt.value.String(),
			ReadOnly: rt.cfg.ReadOnly,
			Comment:  rt.cfg.Comment,
		})
	}
	subs := make([]map[string]any, 0, len(s.subs))
	for _, se := range s.subs {
		subs = append(subs, map[string]any{
			"id":           se.ID,
			"idHex":        fmt.Sprintf("0x%08X", se.ID),
			"sessionId":    se.SessionID,
			"name":         se.Name,
			"updateRateMs": se.UpdateRateMs,
			"itemCount":    len(se.Addrs),
			"sentCount":    se.SentCount,
			"lastPushAt":   se.LastPushAt,
			"createdAt":    se.CreatedAt,
		})
	}
	s.mu.RUnlock()

	sort.Slice(subs, func(i, j int) bool {
		return subs[i]["id"].(uint32) < subs[j]["id"].(uint32)
	})
	return map[string]any{
		"running":       running,
		"config":        cfg,
		"listenAddr":    listen,
		"cpuState":      cpu,
		"conns":         conns,
		"tags":          tags,
		"subscriptions": subs,
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"activeConns":   st.ActiveConns,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"rejectedConns": st.RejectedConns,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"cpuState":      cpu,
			"protocolVer":   cfg.ProtocolVersion,
			"tagCount":      len(tags),
			"activeSubs":    len(subs),
			"notifSent":     s.notifSent.Load(),
			"v3Rejected":    s.v3Rejected.Load(),
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("s7-plus:server_data", s.SnapshotMap())
	}
}

// Start opens the TCP listener and launches acceptLoop and simLoop.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("S7-PLUS 服务端已在运行中", "S7-PLUS server is already running"))
	}
	s.cfg = cfg
	s.cpuState = cfg.CPUState
	s.gov.SetConfig(cfg.Governance)
	s.rebuildTagsLocked(cfg.Tags)

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.stopCh = make(chan struct{})
	s.gov.MarkStarted()
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys("START", "", fmt.Sprintf(
		core.Tr("S7-PLUS (S7commPlus) 服务端已启动，监听 %s (版本=%s, TSAP=%s, CPU=%s/%s)", "S7-PLUS (S7commPlus) server started on %s (version=%s, TSAP=%s, CPU=%s/%s)"),
		s.listenAddr, cfg.ProtocolVersion, cfg.LocalTSAP, cfg.CPUModel, cfg.CPUState,
	), false)
	s.emitSnapshot()

	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	return nil
}

// Stop closes the listener and all active client connections cleanly within <2s.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	stopCh := s.stopCh
	s.stopCh = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c.conn)
	}
	s.subs = make(map[uint32]*subEntry)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "", core.Tr("S7-PLUS 服务端已停止", "S7-PLUS server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", "", fmt.Sprintf(core.Tr("接收连接异常: %v", "Accept error: %v"), err), true)
			return
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", remote, reason, true)
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		id := fmt.Sprintf("S7P-%03d", s.nextConnID.Add(1))
		sc := &s7pConn{
			id:         id,
			conn:       conn,
			remoteAddr: remote,
			dstRef:     uint16(s.nextConnID.Load()),
		}
		s.conns[id] = sc
		s.gov.RegisterConn(id, remote, "TCP", func() { _ = conn.Close() })
		s.mu.Unlock()

		s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("客户端已连接 (%s)", "Client connected (%s)"), id), false)
		s.emitSnapshot()

		s.wg.Add(1)
		go s.handleConn(sc, stopCh)
	}
}

func (s *Server) handleConn(sc *s7pConn, stopCh chan struct{}) {
	defer s.wg.Done()
	defer func() {
		_ = sc.conn.Close()
		s.mu.Lock()
		delete(s.conns, sc.id)
		for subID, se := range s.subs {
			if se.conn == sc {
				delete(s.subs, subID)
			}
		}
		s.mu.Unlock()
		s.gov.UnregisterConn(sc.id)
		s.logSys("DISCONNECT", sc.remoteAddr, fmt.Sprintf(core.Tr("客户端已断开 (%s)", "Client disconnected (%s)"), sc.id), false)
		s.emitSnapshot()
	}()

	for {
		s.mu.RLock()
		idle := s.cfg.IdleTimeoutSec
		s.mu.RUnlock()
		if idle > 0 {
			_ = sc.conn.SetReadDeadline(time.Now().Add(time.Duration(idle) * time.Second))
		} else {
			_ = sc.conn.SetReadDeadline(time.Time{})
		}

		tpkt, cotpRaw, err := ReadTPKT(sc.conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.gov.IncError()
				s.gov.TouchConn(sc.id, 0, 0, true)
				s.logSys("ERROR", sc.remoteAddr, fmt.Sprintf(core.Tr("读取 TPKT 异常: %v", "TPKT read error: %v"), err), true)
			}
			return
		}

		cotp, err := ParseCOTP(cotpRaw)
		if err != nil {
			s.gov.IncError()
			s.gov.TouchConn(sc.id, len(tpkt), 0, true)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sc.remoteAddr,
				FC:        "COTP ERR",
				Summary:   fmt.Sprintf(core.Tr("非法 COTP 报文: %v", "Invalid COTP frame: %v"), err),
				RawHex:    core.FormatHexBytes(tpkt),
				IsError:   true,
				Fields:    DescribeCOTPFields(tpkt, cotp),
			})
			return
		}

		switch cotp.Type {
		case COTPCR:
			s.gov.IncRx(len(tpkt))
			s.gov.TouchConn(sc.id, len(tpkt), 0, false)
			if !s.handleCOTPCR(sc, tpkt, cotp) {
				return
			}
		case COTPDR:
			s.gov.IncRx(len(tpkt))
			s.gov.TouchConn(sc.id, len(tpkt), 0, false)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sc.remoteAddr,
				FC:        "COTP DR",
				Summary:   fmt.Sprintf(core.Tr("收到 COTP 断开请求 (reason=0x%02X)", "Received COTP DR (reason=0x%02X)"), cotp.Reason),
				RawHex:    core.FormatHexBytes(tpkt),
				Fields:    DescribeCOTPFields(tpkt, cotp),
			})
			dc := BuildTPKT(EncodeCOTPDC(cotp.SrcRef, sc.dstRef))
			_ = s.sendRaw(sc, "COTP DC", core.Tr("发送 COTP 断开确认", "Sent COTP DC"), dc, DescribeCOTPFields(dc, COTPPacket{Type: COTPDC, DstRef: cotp.SrcRef, SrcRef: sc.dstRef}), false)
			return
		case COTPDT:
			if !sc.cotpReady {
				s.gov.IncRx(len(tpkt))
				s.gov.IncError()
				s.gov.TouchConn(sc.id, len(tpkt), 0, true)
				s.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      sc.remoteAddr,
					FC:        "COTP DT",
					Summary:   core.Tr("协议错误: 未完成 COTP CR/CC 握手即发送 DT 数据", "Protocol error: DT received before COTP CR/CC handshake"),
					RawHex:    core.FormatHexBytes(tpkt),
					IsError:   true,
					Fields:    DescribeCOTPFields(tpkt, cotp),
				})
				return
			}
			sc.reasmBuf = append(sc.reasmBuf, cotp.Data...)
			if !cotp.EOT {
				if len(sc.reasmBuf) > 131072 {
					s.gov.IncError()
					return
				}
				continue
			}
			raw := sc.reasmBuf
			sc.reasmBuf = nil
			s.handleS7PlusPayload(sc, tpkt, raw)
		default:
			s.gov.IncRx(len(tpkt))
			s.gov.IncError()
			s.gov.TouchConn(sc.id, len(tpkt), 0, true)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sc.remoteAddr,
				FC:        fmt.Sprintf("COTP 0x%02X", cotp.Type),
				Summary:   fmt.Sprintf(core.Tr("不支持的 COTP 类型: 0x%02X", "Unsupported COTP type: 0x%02X"), cotp.Type),
				RawHex:    core.FormatHexBytes(tpkt),
				IsError:   true,
				Fields:    DescribeCOTPFields(tpkt, cotp),
			})
		}
	}
}

func (s *Server) handleCOTPCR(sc *s7pConn, tpkt []byte, cr COTPPacket) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sc.remoteAddr,
		FC:        "COTP CR",
		Summary:   fmt.Sprintf(core.Tr("COTP 连接请求 (SrcTSAP=%s DstTSAP=%s)", "COTP CR (SrcTSAP=%s DstTSAP=%s)"), FormatTSAP(cr.SrcTSAP), FormatTSAP(cr.DstTSAP)),
		RawHex:    core.FormatHexBytes(tpkt),
		Fields:    DescribeCOTPFields(tpkt, cr),
	})

	if cfg.StrictTSAP && len(cr.DstTSAP) > 0 && FormatTSAP(cr.DstTSAP) != cfg.LocalTSAP {
		s.gov.IncError()
		dr := BuildTPKT(EncodeCOTPDR(cr.SrcRef, sc.dstRef, COTPDiscInvalidTSAP))
		_ = s.sendRaw(sc, "COTP DR", fmt.Sprintf(core.Tr("TSAP 不匹配: 期望 %s, 实际 %s", "TSAP mismatch: expected %s, got %s"), cfg.LocalTSAP, FormatTSAP(cr.DstTSAP)), dr, DescribeCOTPFields(dr, COTPPacket{Type: COTPDR, DstRef: cr.SrcRef, SrcRef: sc.dstRef, Reason: COTPDiscInvalidTSAP}), true)
		return false
	}

	tpduExp := cr.TPDUSize
	if tpduExp == 0 || tpduExp > 0x0A {
		tpduExp = 0x0A
	}
	sc.srcRef = cr.SrcRef
	sc.srcTSAP = append([]byte(nil), cr.SrcTSAP...)
	sc.dstTSAP = append([]byte(nil), cr.DstTSAP...)
	sc.tpduSizeExp = tpduExp
	sc.cotpReady = true
	s.gov.SetConnIdentity(sc.id, fmt.Sprintf("COTP %s", FormatTSAP(cr.DstTSAP)))

	ccTPDU := EncodeCOTPCC(cr.SrcRef, sc.dstRef, cr.SrcTSAP, cr.DstTSAP, tpduExp)
	cc := BuildTPKT(ccTPDU)
	ccParsed := COTPPacket{Type: COTPCC, DstRef: cr.SrcRef, SrcRef: sc.dstRef, SrcTSAP: cr.SrcTSAP, DstTSAP: cr.DstTSAP, TPDUSize: tpduExp}
	return s.sendRaw(sc, "COTP CC", fmt.Sprintf(core.Tr("COTP 连接确认 (TPDU=%dB)", "COTP CC (TPDU=%dB)"), tpduSizeFromExp(tpduExp)), cc, DescribeCOTPFields(cc, ccParsed), false) == nil
}

func (s *Server) sendRaw(sc *s7pConn, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) error {
	if err := sc.writeFrame(raw); err != nil {
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sc.id, 0, len(raw), isErr)
	s.gov.SetLastSummary(summary)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      sc.remoteAddr,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(raw),
		IsError:   isErr,
		Fields:    fields,
	})
	return nil
}

func (s *Server) sendS7Plus(sc *s7pConn, seq uint16, fc, summary string, s7p []byte, isErr bool) error {
	// Fault injection for corrupt_checksum / truncate handled on caller before calling sendS7Plus if needed.
	frames := BuildTPKTDTFragments(s7p, sc.tpduSizeExp)
	f, _ := ParseFrame(s7p)
	for i, tpkt := range frames {
		if err := sc.writeFrame(tpkt); err != nil {
			return err
		}
		s.gov.IncTx(len(tpkt))
		s.gov.TouchConn(sc.id, 0, len(tpkt), isErr)
		if i == 0 {
			seqCopy := seq
			s.gov.SetLastSummary(summary)
			s.host.Log(core.FrameLog{
				Direction: core.DirTX,
				Peer:      sc.remoteAddr,
				TxID:      &seqCopy,
				FC:        fc,
				Summary:   summary,
				RawHex:    core.FormatHexBytes(tpkt),
				IsError:   isErr,
				Fields:    DescribeS7PlusFields(tpkt, f),
			})
		}
	}
	return nil
}

func (s *Server) handleS7PlusPayload(sc *s7pConn, tpkt, raw []byte) {
	s.gov.IncRx(len(tpkt))
	f, err := ParseFrame(raw)
	if err != nil {
		s.gov.IncError()
		s.gov.TouchConn(sc.id, len(tpkt), 0, true)
		firstByte := "empty"
		if len(raw) > 0 {
			firstByte = fmt.Sprintf("0x%02X", raw[0])
		}
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sc.remoteAddr,
			FC:        "0x72 ERR",
			Summary:   fmt.Sprintf(core.Tr("解析 S7commPlus 帧失败: %v", "Failed to parse S7commPlus frame: %v"), err),
			RawHex:    core.FormatHexBytes(tpkt),
			IsError:   true,
			Fields: []core.FieldDetail{
				{Name: "Protocol ID", Raw: firstByte, Value: core.Tr("解析错误", "Parse Error")},
				{Name: core.Tr("错误详情", "Error Detail"), Raw: fmt.Sprintf("%d B", len(raw)), Value: err.Error()},
			},
		})
		return
	}

	s.gov.TouchConn(sc.id, len(tpkt), 0, f.IsV3Protected)

	// KeepAlive (0x72 0xFF <seq> 0x00)
	if f.PDUType == PDUTypeKeepAlive {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sc.remoteAddr,
			FC:        "KeepAlive",
			Summary:   fmt.Sprintf(core.Tr("收到 KeepAlive (seq=%d)", "Received KeepAlive (seq=%d)"), f.KeepAliveSeq),
			RawHex:    core.FormatHexBytes(tpkt),
			Fields:    DescribeS7PlusFields(tpkt, f),
		})
		ka := BuildKeepAlive(f.KeepAliveSeq)
		_ = s.sendS7Plus(sc, uint16(f.KeepAliveSeq), "KeepAlive", fmt.Sprintf(core.Tr("应答 KeepAlive (seq=%d)", "Ack KeepAlive (seq=%d)"), f.KeepAliveSeq), ka, false)
		return
	}

	// Honest boundary for S7commPlus V3 (0x03 / DataFW1_5): never fake keys or fake decryption.
	if f.IsV3Protected {
		s.v3Rejected.Add(1)
		s.gov.IncError()
		seq := f.SeqNum
		msg := core.Tr(
			"检测到 S7commPlus V3 (0x03 / DataFW1_5) 帧：含西门子专有 Legitimation/OMS+ 加密完整性保护，本模拟器仅识别帧头并显式拒绝（不伪造密钥）",
			"Detected S7commPlus V3 (0x03 / DataFW1_5) frame: uses Siemens proprietary Legitimation/OMS+ encryption & integrity; header decoded only and explicitly rejected (no fake keys)",
		)
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sc.remoteAddr,
			TxID:      &seq,
			FC:        "V3_REJECT",
			Summary:   msg,
			RawHex:    core.FormatHexBytes(tpkt),
			IsError:   true,
			Fields:    DescribeS7PlusFields(tpkt, f),
		})
		s.logSys("V3_REJECT", sc.remoteAddr, msg, true)
		// Respond honestly with a V2 plaintext error frame carrying ErrMultiESNotSupported / ErrSessionDelegitimated (22).
		fn := f.Function
		if fn == 0 {
			fn = FuncCreateObject
		}
		errBody := EncodeReturnValue(nil, ErrSessionDelegitimated)
		errBody = append(errBody, 0x00, 0x00, 0x00, 0x00, 0x00)
		resp := BuildResponseFrame(PDUTypeData, fn, seq, 0x34, errBody)
		_ = s.sendS7Plus(sc, seq, "V3_REJECT", core.Tr("已拒绝 V3 加密帧 (返回错误码 22)", "Rejected V3 protected frame (error code 22)"), resp, true)
		s.emitSnapshot()
		return
	}

	seq := f.SeqNum
	opName := FuncName(f.Function)
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sc.remoteAddr,
		TxID:      &seq,
		FC:        opName,
		Summary:   fmt.Sprintf(core.Tr("收到 %s (V%d, Func=0x%04X, Seq=%d, Session=0x%08X)", "Received %s (V%d, Func=0x%04X, Seq=%d, Session=0x%08X)"), opName, f.PDUType, f.Function, f.SeqNum, f.SessionID),
		RawHex:    core.FormatHexBytes(tpkt),
		Fields:    DescribeS7PlusFields(tpkt, f),
	})

	// Governance: global response delay
	if d := s.gov.ResponseDelay(); d > 0 {
		select {
		case <-time.After(d):
		case <-s.stopCh:
			return
		}
	}

	// Governance: disabled operation check
	if s.gov.IsOpDisabled(opName) || s.gov.IsOpDisabled(fmt.Sprintf("0x%04X", f.Function)) {
		s.gov.IncError()
		s.logSys("FAULT", sc.remoteAddr, fmt.Sprintf(core.Tr("功能 %s 已被禁用，返回错误 -12", "Operation %s is disabled; returning -12"), opName), true)
		resp := s.buildErrorResponse(f, ErrObjectNotFound)
		_ = s.sendS7Plus(sc, seq, opName, fmt.Sprintf(core.Tr("功能已禁用: %s (-12)", "Disabled operation: %s (-12)"), opName), resp, true)
		return
	}

	// Governance: conditional fault injection
	target := sc.remoteAddr
	if fo, hit := s.gov.MatchFault(opName, target); hit {
		s.logSys("FAULT", sc.remoteAddr, fmt.Sprintf(core.Tr("命中故障注入规则 %s (%s): %s", "Matched fault rule %s (%s): %s"), fo.RuleID, opName, fo.Action), true)
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return
		case core.FaultDisconnect:
			_ = sc.conn.Close()
			return
		case core.FaultDelay:
			if fo.Delay > 0 {
				select {
				case <-time.After(fo.Delay):
				case <-s.stopCh:
					return
				}
			}
		case core.FaultErrorCode:
			ec := parseErrorCode(fo.ErrorCode, ErrInvalidLID)
			s.gov.IncError()
			resp := s.buildErrorResponse(f, ec)
			_ = s.sendS7Plus(sc, seq, opName, fmt.Sprintf(core.Tr("故障注入错误码 %d (%s)", "Fault-injected error %d (%s)"), ec, ErrorCodeName(ec)), resp, true)
			return
		case core.FaultCorruptChecksum, core.FaultTruncate:
			resp := s.buildDispatchResponse(sc, f)
			if len(resp) > 0 {
				mut := core.ApplyFrameFault(fo.Action, resp)
				_ = sc.writeFrame(BuildTPKTDT(mut))
				s.gov.IncTx(len(mut))
				s.gov.TouchConn(sc.id, 0, len(mut), true)
				s.host.Log(core.FrameLog{
					Direction: core.DirTX,
					Peer:      sc.remoteAddr,
					TxID:      &seq,
					FC:        opName,
					Summary:   fmt.Sprintf(core.Tr("故障注入 (%s) 发送异常帧", "Fault-injected (%s) corrupted frame"), fo.Action),
					RawHex:    core.FormatHexBytes(mut),
					IsError:   true,
					Fields: []core.FieldDetail{
						{Name: "Fault Action", Raw: fo.RuleID, Value: fo.Action},
						{Name: "Mutated Len", Raw: fmt.Sprintf("%d B", len(mut)), Value: fmt.Sprintf("Original %d B", len(resp))},
					},
				})
			}
			return
		}
	}

	s.dispatchRequest(sc, f)
}

func (s *Server) buildErrorResponse(f Frame, ec int16) []byte {
	respVer := s.respPDUType(f.PDUType)
	switch f.Function {
	case FuncGetMultiVariables:
		return EncodeGetMultiVarRes(respVer, f.SeqNum, ec, nil, nil)
	case FuncSetMultiVariables:
		return EncodeSetMultiVarRes(respVer, f.SeqNum, ec, nil)
	case FuncSetVariable:
		return EncodeSetVariableRes(respVer, f.SeqNum, ec)
	case FuncGetLink:
		return EncodeGetLinkRes(respVer, f.SeqNum, ec, nil)
	case FuncDeleteObject:
		var id uint32
		if len(f.Body) >= 4 {
			id = binary.BigEndian.Uint32(f.Body[0:4])
		}
		return EncodeDeleteObjectRes(respVer, f.SeqNum, ec, id)
	case FuncExplore:
		return EncodeExploreRes(respVer, f.SeqNum, ec, ExploreRootObj, nil)
	default:
		body := EncodeReturnValue(nil, ec)
		body = append(body, 0x00, 0x00, 0x00, 0x00, 0x00)
		return BuildResponseFrame(respVer, f.Function, f.SeqNum, 0x34, body)
	}
}

func (s *Server) respPDUType(reqVer byte) byte {
	s.mu.RLock()
	cfgVer := s.cfg.ProtocolVersion
	s.mu.RUnlock()
	if reqVer == PDUTypeConnect {
		return PDUTypeConnect
	}
	if cfgVer == "V1" {
		return PDUTypeConnect
	}
	return PDUTypeData
}

func (s *Server) buildDispatchResponse(sc *s7pConn, f Frame) []byte {
	respVer := s.respPDUType(f.PDUType)
	switch f.Function {
	case FuncCreateObject:
		s.mu.RLock()
		cfg := s.cfg
		s.mu.RUnlock()
		return EncodeCreateObjectSessionRes(f.SeqNum, sc.sessionID, sc.subContID, cfg.CPUModel, cfg.OrderCode, cfg.Firmware)
	case FuncGetMultiVariables:
		return EncodeGetMultiVarRes(respVer, f.SeqNum, ErrOK, nil, nil)
	case FuncSetMultiVariables:
		return EncodeSetMultiVarRes(respVer, f.SeqNum, ErrOK, nil)
	default:
		return s.buildErrorResponse(f, ErrOK)
	}
}

func (s *Server) dispatchRequest(sc *s7pConn, f Frame) {
	respVer := s.respPDUType(f.PDUType)
	seq := f.SeqNum
	switch f.Function {
	case FuncCreateObject:
		info := ParseCreateObjectReq(f.Body)
		if info.IsSubscription {
			subID := 0x10000000 | (s.nextObjID.Add(1) & 0x00FFFFFF)
			se := &subEntry{
				ID:           subID,
				SessionID:    sc.id,
				Name:         info.Name,
				UpdateRateMs: info.UpdateRateMs,
				Addrs:        info.Addrs,
				CreatedAt:    time.Now().Format("15:04:05"),
				conn:         sc,
			}
			s.mu.Lock()
			s.subs[subID] = se
			s.mu.Unlock()
			var body []byte
			body = EncodeReturnValue(body, ErrOK)
			body = append(body, 0x01)
			body = AppendVarUint32(body, subID)
			body = append(body, 0x00, 0x00, 0x00, 0x00)
			resp := BuildResponseFrame(respVer, FuncCreateObject, seq, 0x34, body)
			_ = s.sendS7Plus(sc, seq, "CreateObject", fmt.Sprintf(core.Tr("已创建订阅对象 ObjID=0x%08X (rate=%dms, items=%d)", "Created subscription ObjID=0x%08X (rate=%dms, items=%d)"), subID, se.UpdateRateMs, len(se.Addrs)), resp, false)
			s.emitSnapshot()
			return
		}
		if sc.sessionID == 0 {
			sc.sessionID = s.nextObjID.Add(1)
			sc.subContID = s.nextObjID.Add(1)
		}
		sc.sessionReady = true
		s.mu.RLock()
		cfg := s.cfg
		s.mu.RUnlock()
		s.gov.SetConnIdentity(sc.id, fmt.Sprintf("Sess=0x%08X (%s)", sc.sessionID, FormatTSAP(sc.dstTSAP)))
		resp := EncodeCreateObjectSessionRes(seq, sc.sessionID, sc.subContID, cfg.CPUModel, cfg.OrderCode, cfg.Firmware)
		_ = s.sendS7Plus(sc, seq, "CreateObject", fmt.Sprintf(core.Tr("已建立会话 SessionID=0x%08X (%s)", "Session created SessionID=0x%08X (%s)"), sc.sessionID, cfg.CPUModel), resp, false)
		s.emitSnapshot()

	case FuncDeleteObject:
		var objID uint32
		if len(f.Body) >= 4 {
			objID = binary.BigEndian.Uint32(f.Body[0:4])
		}
		s.mu.Lock()
		_, existed := s.subs[objID]
		if existed {
			delete(s.subs, objID)
		}
		s.mu.Unlock()
		ec := ErrOK
		if !existed && objID != sc.sessionID {
			ec = ErrObjectNotFound
		}
		resp := EncodeDeleteObjectRes(respVer, seq, ec, objID)
		_ = s.sendS7Plus(sc, seq, "DeleteObject", fmt.Sprintf(core.Tr("删除对象 ObjID=0x%08X (%s)", "Delete object ObjID=0x%08X (%s)"), objID, ErrorCodeName(ec)), resp, ec != ErrOK)
		s.emitSnapshot()

	case FuncExplore:
		areaCode := ExploreRootObj
		if len(f.Body) >= 4 {
			areaCode = binary.BigEndian.Uint32(f.Body[0:4])
		}
		s.mu.RLock()
		list := make([]TagConfig, 0, len(s.tagOrder))
		for _, n := range s.tagOrder {
			if rt, ok := s.tagsByName[n]; ok {
				tc := rt.cfg
				tc.Value = rt.value.String()
				list = append(list, tc)
			}
		}
		s.mu.RUnlock()
		resp := EncodeExploreRes(respVer, seq, ErrOK, areaCode, list)
		_ = s.sendS7Plus(sc, seq, "Explore", fmt.Sprintf(core.Tr("返回对象树 %s (共 %d 个符号)", "Returned object tree %s (%d tags)"), DescribeExploreArea(areaCode), len(list)), resp, false)

	case FuncGetMultiVariables:
		linkID, addrs, objAIDs, err := DecodeGetMultiVarReq(f.Body)
		if err != nil {
			s.gov.IncError()
			_ = s.sendS7Plus(sc, seq, "GetMultiVariables", err.Error(), EncodeGetMultiVarRes(respVer, seq, ErrInvalidLID, nil, nil), true)
			return
		}
		var vals []NumberedValue
		var errs []ItemError
		s.mu.RLock()
		if linkID != 0 {
			for i, aid := range objAIDs {
				vals = append(vals, NumberedValue{ItemNumber: uint32(i + 1), Value: s.readSystemAIDLocked(aid)})
			}
		} else {
			for i, a := range addrs {
				idx := uint32(i + 1)
				if a.IsObjectID {
					aid := uint32(0)
					if len(a.AIDs) > 0 {
						aid = a.AIDs[0]
					}
					vals = append(vals, NumberedValue{ItemNumber: idx, Value: s.readSystemAIDLocked(aid)})
					continue
				}
				rt := s.lookupTagLocked(a)
				if rt == nil {
					errs = append(errs, ItemError{ItemNumber: idx, ErrorCode: ErrInvalidLID})
					continue
				}
				vals = append(vals, NumberedValue{ItemNumber: idx, Value: rt.value})
			}
		}
		s.mu.RUnlock()
		topErr := ErrOK
		if len(errs) > 0 && len(vals) > 0 {
			topErr = ErrPartialError
		} else if len(errs) > 0 {
			topErr = ErrInvalidLID
		}
		resp := EncodeGetMultiVarRes(respVer, seq, topErr, vals, errs)
		_ = s.sendS7Plus(sc, seq, "GetMultiVariables", fmt.Sprintf(core.Tr("批量读取 %d 成功 / %d 失败", "GetMultiVariables: %d OK / %d err"), len(vals), len(errs)), resp, topErr < 0)

	case FuncSetMultiVariables:
		objID, addrs, vals, err := DecodeSetMultiVarReq(f.Body)
		if err != nil {
			s.gov.IncError()
			_ = s.sendS7Plus(sc, seq, "SetMultiVariables", err.Error(), EncodeSetMultiVarRes(respVer, seq, ErrInvalidLID, nil), true)
			return
		}
		if objID != 0 {
			// Session attribute configuration ack (matches s7-1200-hmi.pcap #15 -> #17)
			resp := EncodeSetMultiVarRes(respVer, seq, ErrOK, nil)
			_ = s.sendS7Plus(sc, seq, "SetMultiVariables", fmt.Sprintf(core.Tr("更新会话对象属性 ObjID=0x%08X", "Updated session attrs ObjID=0x%08X"), objID), resp, false)
			return
		}
		s.mu.Lock()
		allowWrite := s.cfg.AllowWrite
		var errs []ItemError
		var updated []string
		for i, a := range addrs {
			idx := uint32(i + 1)
			if !allowWrite {
				errs = append(errs, ItemError{ItemNumber: idx, ErrorCode: ErrSessionDelegitimated})
				continue
			}
			rt := s.lookupTagLocked(a)
			if rt == nil {
				errs = append(errs, ItemError{ItemNumber: idx, ErrorCode: ErrInvalidLID})
				continue
			}
			if rt.cfg.ReadOnly {
				errs = append(errs, ItemError{ItemNumber: idx, ErrorCode: ErrObjectNotFound})
				continue
			}
			if i >= len(vals) {
				errs = append(errs, ItemError{ItemNumber: idx, ErrorCode: ErrInvalidLID})
				continue
			}
			v := vals[i].Value
			v.DataType = rt.value.DataType // keep tag's declared type coherent
			if v.DataType == TypeReal || v.DataType == TypeLReal {
				if vals[i].Value.DataType == TypeReal || vals[i].Value.DataType == TypeLReal {
					v.FloatVal = vals[i].Value.FloatVal
				} else if vals[i].Value.IntVal != 0 {
					v.FloatVal = float64(vals[i].Value.IntVal)
				} else {
					v.FloatVal = float64(vals[i].Value.UintVal)
				}
			} else if v.DataType == TypeWString {
				v.StrVal = vals[i].Value.StrVal
			} else if v.DataType == TypeBool {
				v.BoolVal = vals[i].Value.BoolVal || vals[i].Value.UintVal != 0
			} else if vals[i].Value.DataType == TypeSInt || vals[i].Value.DataType == TypeInt || vals[i].Value.DataType == TypeDInt || vals[i].Value.DataType == TypeLInt {
				v.IntVal = vals[i].Value.IntVal
				v.UintVal = uint64(vals[i].Value.IntVal)
			} else {
				v.UintVal = vals[i].Value.UintVal
				v.IntVal = int64(vals[i].Value.UintVal)
			}
			rt.value = v
			rt.cfg.Value = v.String()
			updated = append(updated, rt.cfg.Name)
		}
		s.mu.Unlock()
		topErr := ErrOK
		if len(errs) > 0 && len(updated) > 0 {
			topErr = ErrPartialError
		} else if len(errs) > 0 {
			topErr = ErrInvalidLID
		}
		resp := EncodeSetMultiVarRes(respVer, seq, topErr, errs)
		_ = s.sendS7Plus(sc, seq, "SetMultiVariables", fmt.Sprintf(core.Tr("批量写入 %d 成功 / %d 失败", "SetMultiVariables: %d OK / %d err"), len(updated), len(errs)), resp, topErr < 0)
		for _, n := range updated {
			s.pushUpdatedTag(n)
		}
		s.emitSnapshot()

	case FuncSetVariable:
		objID, items, err := DecodeSetVariableReq(f.Body)
		if err != nil {
			s.gov.IncError()
			_ = s.sendS7Plus(sc, seq, "SetVariable", err.Error(), EncodeSetVariableRes(respVer, seq, ErrInvalidLID), true)
			return
		}
		ec := ErrOK
		if objID != 0 {
			s.mu.Lock()
			if se, ok := s.subs[objID]; ok {
				for _, it := range items {
					if it.ItemNumber == AIDSubUpdateRateMs && it.Value.UintVal >= 200 {
						se.UpdateRateMs = uint32(it.Value.UintVal)
					}
				}
			}
			s.mu.Unlock()
		}
		resp := EncodeSetVariableRes(respVer, seq, ec)
		_ = s.sendS7Plus(sc, seq, "SetVariable", fmt.Sprintf(core.Tr("设置对象变量 ObjID=0x%08X (%d 项)", "SetVariable ObjID=0x%08X (%d item(s))"), objID, len(items)), resp, false)
		s.emitSnapshot()

	case FuncGetLink:
		_, itemID, _ := DecodeGetLinkReq(f.Body)
		linkIDs := []uint32{0x00000021, 0x00000032, 0x00000033, 0x00000041}
		resp := EncodeGetLinkRes(respVer, seq, ErrOK, linkIDs)
		_ = s.sendS7Plus(sc, seq, "GetLink", fmt.Sprintf(core.Tr("查询关联链接 ID=%d (返回 %d 个 LinkID)", "GetLink ID=%d (%d LinkIDs)"), itemID, len(linkIDs)), resp, false)

	case FuncBeginSequence:
		h := s.seqHandle.Add(1)
		resp := EncodeBeginSequenceRes(respVer, seq, ErrOK, h)
		_ = s.sendS7Plus(sc, seq, "BeginSequence", fmt.Sprintf(core.Tr("开始序列 Handle=0x%08X", "BeginSequence Handle=0x%08X"), h), resp, false)

	case FuncEndSequence:
		resp := EncodeEndSequenceRes(respVer, seq, ErrOK)
		_ = s.sendS7Plus(sc, seq, "EndSequence", core.Tr("结束序列 OK", "EndSequence OK"), resp, false)

	case FuncGetVarSubStreamed:
		s.mu.RLock()
		cfg := s.cfg
		s.mu.RUnlock()
		var body []byte
		body = EncodeReturnValue(body, ErrOK)
		body = append(body, 0x00)
		body = Value{DataType: TypeWString, StrVal: fmt.Sprintf("%s %s %s", cfg.OrderCode, cfg.SerialNumber, cfg.Firmware)}.Encode(body)
		body = append(body, 0x00, 0x00, 0x00, 0x00)
		resp := BuildResponseFrame(respVer, FuncGetVarSubStreamed, seq, 0x34, body)
		_ = s.sendS7Plus(sc, seq, "GetVarSubStreamed", fmt.Sprintf(core.Tr("返回 CPU 标识: %s", "Returned CPU ident: %s"), cfg.OrderCode), resp, false)

	default:
		s.gov.IncError()
		resp := s.buildErrorResponse(f, ErrObjectNotFound)
		_ = s.sendS7Plus(sc, seq, FuncName(f.Function), fmt.Sprintf(core.Tr("不支持的功能码 0x%04X", "Unsupported function code 0x%04X"), f.Function), resp, true)
	}
}

func (s *Server) lookupTagLocked(a ItemAddress) *runtimeTag {
	area := AreaFromWire(a.Area1, a.Area2)
	dbNum := 0
	if area == "DB" {
		dbNum = int(a.Area2)
	}
	if len(a.LIDs) > 0 {
		if rt, ok := s.tagsByKey[TagKey(area, dbNum, a.LIDs[0])]; ok {
			return rt
		}
	}
	// Fallback match by CRC
	for _, rt := range s.tagsByName {
		if rt.crc == a.CRC {
			return rt
		}
	}
	return nil
}

func (s *Server) readSystemAIDLocked(aid uint32) Value {
	switch aid {
	case 2449:
		return Value{DataType: TypeWString, StrVal: s.cfg.OrderCode}
	case 2450:
		return Value{DataType: TypeWString, StrVal: s.cfg.CPUModel}
	case 2451:
		return Value{DataType: TypeUDInt, UintVal: 153600}
	case 2454:
		return Value{DataType: TypeUDInt, UintVal: 4194304}
	default:
		return Value{DataType: TypeDInt, IntVal: 50}
	}
}

// PushNotification sends an unsolicited 0x33 Notification frame to all active subscriptions
// (or a single subscription if subID != 0). Returns number of frames sent.
func (s *Server) PushNotification(subID uint32) (int, error) {
	s.mu.RLock()
	var targets []*subEntry
	for id, se := range s.subs {
		if subID == 0 || id == subID {
			targets = append(targets, se)
		}
	}
	pduVer := PDUTypeData
	if s.cfg.ProtocolVersion == "V1" {
		pduVer = PDUTypeConnect
	}
	s.mu.RUnlock()

	if len(targets) == 0 {
		return 0, errors.New(core.Tr("当前没有活跃的订阅对象", "No active subscriptions"))
	}

	sent := 0
	for _, se := range targets {
		items := s.buildNotificationItems(se)
		se.SeqNum++
		se.CreditTick++
		if se.CreditTick == 0 {
			se.CreditTick = 1
		}
		raw := EncodeNotificationFrame(pduVer, se.ID, se.CreditTick, se.SeqNum, items)
		tpkt := BuildTPKTDT(raw)
		if err := se.conn.writeFrame(tpkt); err != nil {
			continue
		}
		se.SentCount++
		se.LastPushAt = time.Now().Format("15:04:05")
		s.notifSent.Add(1)
		s.gov.IncTx(len(tpkt))
		s.gov.TouchConn(se.conn.id, 0, len(tpkt), false)
		f, _ := ParseFrame(raw)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      se.conn.remoteAddr,
			FC:        "Notification",
			Summary:   fmt.Sprintf(core.Tr("推送 Notification (0x33) ObjID=0x%08X Seq=%d (%d 项)", "Pushed Notification (0x33) ObjID=0x%08X Seq=%d (%d item(s))"), se.ID, se.SeqNum, len(items)),
			RawHex:    core.FormatHexBytes(tpkt),
			Fields:    DescribeS7PlusFields(tpkt, f),
		})
		sent++
	}
	s.emitSnapshot()
	return sent, nil
}

func (s *Server) buildNotificationItems(se *subEntry) []NotificationItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(se.Addrs) == 0 {
		// Default to first 2 tags when client sent empty address list.
		var items []NotificationItem
		for i, n := range s.tagOrder {
			if i >= 2 {
				break
			}
			rt := s.tagsByName[n]
			items = append(items, NotificationItem{
				ReturnCode: NotifRetOK,
				ItemRef:    0xFFFFFFFF - uint32(i),
				Value:      rt.value,
				ValueStr:   rt.value.String(),
				DataType:   DataTypeName(rt.value.DataType),
			})
		}
		return items
	}
	items := make([]NotificationItem, 0, len(se.Addrs))
	for i, a := range se.Addrs {
		ref := 0xFFFFFFFF - uint32(i)
		rt := s.lookupTagLocked(a)
		if rt == nil {
			items = append(items, NotificationItem{
				ReturnCode: NotifRetAccessError,
				ItemRef:    ref,
				IsError:    true,
				ValueStr:   "ACCESS_ERROR (0x13)",
			})
			continue
		}
		items = append(items, NotificationItem{
			ReturnCode: NotifRetOK,
			ItemRef:    ref,
			Value:      rt.value,
			ValueStr:   rt.value.String(),
			DataType:   DataTypeName(rt.value.DataType),
		})
	}
	return items
}

func (s *Server) pushUpdatedTag(tagName string) {
	s.mu.RLock()
	rt := s.tagsByName[tagName]
	if rt == nil || len(s.subs) == 0 {
		s.mu.RUnlock()
		return
	}
	var matching []*subEntry
	for _, se := range s.subs {
		if len(se.Addrs) == 0 {
			matching = append(matching, se)
			continue
		}
		for _, a := range se.Addrs {
			if s.lookupTagLocked(a) == rt {
				matching = append(matching, se)
				break
			}
		}
	}
	s.mu.RUnlock()
	for _, se := range matching {
		_, _ = s.PushNotification(se.ID)
	}
}

func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	lastRuleTick := make(map[string]time.Time)
	ruleCounter := make(map[string]uint64)
	var lastAutoNotify time.Time

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			g := s.gov.GetConfig()
			changed := false
			pushTargets := make(map[string]bool)

			for _, r := range g.SimRules {
				if !r.Enabled || strings.TrimSpace(r.Target) == "" {
					continue
				}
				interval := time.Duration(r.IntervalMs) * time.Millisecond
				if last, ok := lastRuleTick[r.ID]; ok && now.Sub(last) < interval {
					continue
				}
				lastRuleTick[r.ID] = now
				ruleCounter[r.ID]++

				s.mu.Lock()
				rt := s.tagsByName[r.Target]
				if rt != nil && rt.cfg.DataType != "WString" && rt.cfg.DataType != "Blob" {
					cur := NumericFromValue(rt.value)
					next := core.EvalSimValue(r, cur, ruleCounter[r.ID])
					rt.value = ValueFromNumeric(rt.cfg.DataType, next)
					rt.cfg.Value = rt.value.String()
					changed = true
					if r.AutoPush {
						pushTargets[rt.cfg.Name] = true
					}
				}
				s.mu.Unlock()
			}

			for tagName := range pushTargets {
				s.pushUpdatedTag(tagName)
			}

			s.mu.RLock()
			autoMs := s.cfg.AutoNotifyIntervalMs
			hasSubs := len(s.subs) > 0
			s.mu.RUnlock()
			if autoMs >= 200 && hasSubs && now.Sub(lastAutoNotify) >= time.Duration(autoMs)*time.Millisecond {
				lastAutoNotify = now
				_, _ = s.PushNotification(0)
			}

			if changed {
				s.emitSnapshot()
			}
		}
	}
}

func parseErrorCode(s string, fallback int16) int16 {
	t := strings.TrimSpace(s)
	if t == "" {
		return fallback
	}
	if n, err := strconv.ParseInt(t, 0, 16); err == nil {
		return int16(n)
	}
	return fallback
}
