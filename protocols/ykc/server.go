package ykc

import (
	"encoding/binary"
	"encoding/hex"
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

type connSession struct {
	id      string
	conn    net.Conn
	peer    string
	writeMu sync.Mutex

	mu      sync.Mutex
	pileNo  string
	pending map[uint16]chan Frame
	rtWait  chan Frame
}

func (cs *connSession) writeRaw(raw []byte) error {
	cs.writeMu.Lock()
	defer cs.writeMu.Unlock()
	_ = cs.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := cs.conn.Write(raw)
	_ = cs.conn.SetWriteDeadline(time.Time{})
	return err
}

func (cs *connSession) failAllPending() {
	cs.mu.Lock()
	for seq, ch := range cs.pending {
		delete(cs.pending, seq)
		close(ch)
	}
	if cs.rtWait != nil {
		close(cs.rtWait)
		cs.rtWait = nil
	}
	cs.mu.Unlock()
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	stopCh     chan struct{}
	conns      map[string]*connSession
	piles      map[string]*PileRecord
	nextConnID atomic.Uint64
	nextSeq    atomic.Uint32
	lastEmitAt atomic.Int64
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:  host,
		gov:   core.NewServerGov(cfg.Governance),
		cfg:   cfg,
		conns: make(map[string]*connSession),
		piles: make(map[string]*PileRecord),
	}
}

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
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln != nil {
		return "tcp://" + s.ln.Addr().String()
	}
	return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) ListPiles() []PileRecord {
	s.mu.RLock()
	out := make([]PileRecord, 0, len(s.piles))
	for _, p := range s.piles {
		out = append(out, *p)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].PileNo < out[j].PileNo })
	return out
}

func (s *Server) SnapshotMap() map[string]any {
	stats, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	pileCnt := len(s.piles)
	s.mu.RUnlock()
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": s.ListenAddr(),
		"piles":      s.ListPiles(),
		"conns":      conns,
		"stats": map[string]any{
			"startedAt":     stats.StartedAt,
			"uptimeSec":     stats.UptimeSec,
			"activeConns":   stats.ActiveConns,
			"piles":         pileCnt,
			"totalRx":       stats.TotalRx,
			"totalTx":       stats.TotalTx,
			"rxBytes":       stats.RxBytes,
			"txBytes":       stats.TxBytes,
			"totalErrors":   stats.TotalErrors,
			"droppedFrames": stats.DroppedFrames,
			"rejectedConns": stats.RejectedConns,
			"faultHits":     stats.FaultHits,
			"lastSummary":   stats.LastSummary,
		},
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("云快充服务端已在运行")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		s.logSys("ERROR", fmt.Sprintf("云快充监听 %s:%d 失败: %v", cfg.Host, cfg.Port, err), true)
		return err
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.ln = ln
	s.stopCh = make(chan struct{})
	s.running = true
	stopCh := s.stopCh
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	s.mu.Unlock()
	s.logSys("START", "云快充 YKC 服务端启动，监听 "+ln.Addr().String(), false)
	s.emitData(true)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	close(s.stopCh)
	sessions := make([]*connSession, 0, len(s.conns))
	for _, cs := range s.conns {
		sessions = append(sessions, cs)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, cs := range sessions {
		_ = cs.conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "云快充 YKC 服务端已停止", false)
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if running {
				s.logSys("ERROR", "YKC Accept 异常: "+err.Error(), true)
			}
			return
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, true)
			s.emitData(false)
			continue
		}
		id := fmt.Sprintf("ykc-%d", s.nextConnID.Add(1))
		cs := &connSession{
			id:      id,
			conn:    conn,
			peer:    peer,
			pending: make(map[uint16]chan Frame),
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = cs
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, "", func() { _ = conn.Close() })
		s.logSys("CONNECT", "充电桩已连接: "+peer, false)
		s.emitData(true)
		s.wg.Add(1)
		go s.serveConn(cs, stopCh)
	}
}

func (s *Server) serveConn(cs *connSession, stopCh <-chan struct{}) {
	defer func() {
		cs.failAllPending()
		_ = cs.conn.Close()
		s.mu.Lock()
		delete(s.conns, cs.id)
		for _, pr := range s.piles {
			if pr.ConnID == cs.id {
				pr.Online = false
				pr.ConnID = ""
			}
		}
		s.mu.Unlock()
		s.gov.UnregisterConn(cs.id)
		s.logSys("DISCONNECT", "充电桩已断开: "+cs.peer, false)
		s.emitData(true)
		s.wg.Done()
	}()

	for {
		raw, err := ReadFrame(cs.conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.gov.IncError()
				s.gov.TouchConn(cs.id, len(raw), 0, true)
				if len(raw) > 0 {
					sum, fields, _ := DescribeFrame(raw)
					s.gov.SetLastSummary(sum)
					s.logFrame(core.FrameLog{
						Direction: core.DirRX, Peer: cs.peer, FC: "ERR",
						Summary: "异常帧: " + err.Error(), RawHex: core.FormatHexBytes(raw),
						Fields: fields, IsError: true,
					})
				} else {
					s.logSys("ERROR", fmt.Sprintf("读取充电桩 %s 报文失败: %v", cs.peer, err), true)
				}
			}
			return
		}

		s.gov.IncRx(len(raw))
		sum, fields, isErr := DescribeFrame(raw)
		f, derr := DecodeFrame(raw)
		fc := "ERR"
		if f.HasHeader {
			fc = fmt.Sprintf("0x%02X", f.Type)
		}
		if derr != nil {
			s.gov.IncError()
		}

		// Deliver to downlink waiter if applicable (0x33/0x35/0x55 or 0x13 after 0x12).
		if derr == nil {
			s.deliverWaiter(cs, f)
		}

		// Process state / protocol logic + governance fault evaluation.
		rsp, rspType, rejReason, shouldClose, stateChanged := s.processFrame(cs, f, derr, stopCh)
		if rejReason != "" {
			sum = rejReason + ": " + sum
		}
		rxErr := isErr || derr != nil || rejReason != ""
		s.gov.TouchConn(cs.id, len(raw), 0, rxErr)
		s.gov.SetLastSummary(sum)
		s.logFrame(core.FrameLog{
			Direction: core.DirRX, Peer: cs.peer, FC: fc,
			Summary: sum, RawHex: core.FormatHexBytes(raw),
			Fields: fields, IsError: rxErr,
		})

		if len(rsp) > 0 {
			if werr := cs.writeRaw(rsp); werr != nil {
				return
			}
			s.gov.IncTx(len(rsp))
			s.gov.TouchConn(cs.id, 0, len(rsp), false)
			rsum, rfields, rerr := DescribeFrame(rsp)
			txFC := fmt.Sprintf("0x%02X", rspType)
			if rf, rdec := DecodeFrame(rsp); rdec == nil && rf.HasHeader {
				txFC = fmt.Sprintf("0x%02X", rf.Type)
			}
			s.gov.SetLastSummary(rsum)
			s.logFrame(core.FrameLog{
				Direction: core.DirTX, Peer: cs.peer, FC: txFC,
				Summary: rsum, RawHex: core.FormatHexBytes(rsp),
				Fields: rfields, IsError: rerr,
			})
		}
		if shouldClose {
			return
		}
		if stateChanged || len(rsp) > 0 {
			s.emitData(false)
		}
	}
}

func (s *Server) deliverWaiter(cs *connSession, f Frame) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if ch, ok := cs.pending[f.Seq]; ok && (f.Type == TypeStartReply || f.Type == TypeStopReply || f.Type == TypeTimeSyncAck) {
		delete(cs.pending, f.Seq)
		select {
		case ch <- f:
		default:
		}
	}
	if f.Type == TypeRealtimeData && cs.rtWait != nil {
		ch := cs.rtWait
		cs.rtWait = nil
		select {
		case ch <- f:
		default:
		}
	}
}

func parseFaultResultByte(code string, def byte) byte {
	s := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(code), "0x"))
	if s == "" {
		return def
	}
	if v, err := strconv.ParseUint(s, 16, 8); err == nil {
		return byte(v)
	}
	if v, err := strconv.ParseUint(s, 10, 8); err == nil {
		return byte(v)
	}
	return def
}

func (s *Server) sleepInterruptible(d time.Duration, stopCh <-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) processFrame(cs *connSession, f Frame, derr error, stopCh <-chan struct{}) (rsp []byte, rspType byte, rejReason string, shouldClose bool, changed bool) {
	if derr != nil {
		return nil, 0, "", false, false
	}
	if f.Type%2 == 0 {
		s.gov.IncDropped()
		return nil, 0, "方向错误(收到平台→桩偶数帧类型，已拒绝)", false, false
	}
	if f.Encrypt != 0x00 {
		s.gov.IncDropped()
		return nil, 0, fmt.Sprintf("不支持加密标志 0x%02X (%s)", f.Encrypt, encryptName(f.Encrypt)), false, false
	}

	opHex := fmt.Sprintf("0x%02X", f.Type)
	pileNo := extractPileNo(f)
	if s.gov.IsOpDisabled(opHex) {
		s.gov.IncDropped()
		return nil, 0, fmt.Sprintf("命令 %s 已禁用(静默丢弃)", opHex), false, false
	}

	// Global response delay (only for request-response frames).
	isOneWay := f.Type == TypeRealtimeData || f.Type == TypeStartReply || f.Type == TypeStopReply || f.Type == TypeTimeSyncAck
	if !isOneWay {
		if d := s.gov.ResponseDelay(); d > 0 {
			if !s.sleepInterruptible(d, stopCh) {
				return nil, 0, "", true, false
			}
		}
	}

	var fault *core.FaultOutcome
	if fo, hit := s.gov.MatchFault(opHex, pileNo); hit {
		fault = &fo
		if fo.Delay > 0 {
			if !s.sleepInterruptible(fo.Delay, stopCh) {
				return nil, 0, "", true, false
			}
		}
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 丢弃 %s (桩=%s)", fo.RuleID, opHex, pileNo), false)
			return nil, 0, "", false, false
		case core.FaultDisconnect:
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 断开连接 %s", fo.RuleID, cs.peer), false)
			return nil, 0, "", true, false
		case core.FaultDelay:
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 额外延时 %v (%s)", fo.RuleID, fo.Delay, opHex), false)
		}
	}

	s.mu.Lock()
	billingMatch := s.cfg.BillingMatch
	getOrCreate := func(pno string) *PileRecord {
		pr, ok := s.piles[pno]
		if !ok {
			pr = &PileRecord{PileNo: pno, GunNo: 1, Status: "空闲"}
			s.piles[pno] = pr
		}
		pr.Peer = cs.peer
		pr.ConnID = cs.id
		pr.Online = true
		pr.LastSeen = time.Now().Format("15:04:05")
		return pr
	}

	var body []byte
	switch f.Type {
	case TypeLoginReq:
		if len(f.Body) < 30 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("登录认证体长度不足(%dB，规范 30B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		s.mu.Unlock()
		cs.mu.Lock()
		cs.pileNo = pr.PileNo
		cs.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, pr.PileNo)

		resByte := byte(0x00)
		if fault != nil && fault.Action == core.FaultErrorCode {
			resByte = parseFaultResultByte(fault.ErrorCode, 0x01)
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 0x02 登录结果=0x%02X", fault.RuleID, resByte), false)
		}
		rspType = TypeLoginAck
		body = append(append([]byte(nil), f.Body[0:7]...), resByte)
		changed = true

	case TypeHeartbeatReq:
		if len(f.Body) < 9 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("心跳体长度不足(%dB，规范 9B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		pr.GunNo = bcdToUint8(f.Body[7])
		s.mu.Unlock()
		cs.mu.Lock()
		cs.pileNo = pr.PileNo
		cs.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, pr.PileNo)

		rspType = TypeHeartbeatAck
		body = append(append([]byte(nil), f.Body[0:8]...), 0x00)
		changed = true

	case TypeBillingChkReq:
		if len(f.Body) < 9 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("计费验证体长度不足(%dB，规范 9B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		s.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, pr.PileNo)

		resByte := byte(0x00)
		if !billingMatch {
			resByte = 0x01
		}
		if fault != nil && fault.Action == core.FaultErrorCode {
			resByte = parseFaultResultByte(fault.ErrorCode, 0x01)
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 0x06 验证结果=0x%02X", fault.RuleID, resByte), false)
		}
		rspType = TypeBillingChkAck
		body = append(append([]byte(nil), f.Body[0:9]...), resByte)
		changed = true

	case TypeBillingReq:
		if len(f.Body) < 7 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("计费请求体长度不足(%dB，规范 7B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		s.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, pr.PileNo)

		rspType = TypeBillingAck
		body = BuildBillingModelAck(pr.PileNo)
		changed = true

	case TypeRealtimeData:
		if len(f.Body) < 60 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("实时监测体长度不足(%dB，规范 60B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		pr.GunNo = bcdToUint8(f.Body[23])
		pr.Status = gunStatusName(f.Body[24])
		pr.Voltage = float64(binary.LittleEndian.Uint16(f.Body[27:29])) / 10.0
		pr.Current = float64(binary.LittleEndian.Uint16(f.Body[29:31])) / 10.0
		pr.SOC = f.Body[40]
		pr.Energy = float64(binary.LittleEndian.Uint32(f.Body[46:50])) / 10000.0
		s.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, pr.PileNo)
		// V1.6: 0x13 is strictly one-way (no fake 0x12 reply!).
		return nil, 0, "", false, true

	case TypeTradeRecord:
		if len(f.Body) < 158 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("交易记录体长度不足(%dB，规范 158B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		pr.Trades++
		s.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, pr.PileNo)

		resByte := byte(0x00)
		if fault != nil && fault.Action == core.FaultErrorCode {
			resByte = parseFaultResultByte(fault.ErrorCode, 0x01)
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 0x40 交易确认=0x%02X", fault.RuleID, resByte), false)
		}
		rspType = TypeTradeAck
		body = append(append([]byte(nil), f.Body[0:16]...), resByte)
		changed = true

	case TypeStartReply:
		if len(f.Body) < 26 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("远程启动回复体不足(%dB，规范 26B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		pr.GunNo = bcdToUint8(f.Body[23])
		if f.Body[24] == 0x01 {
			pr.Status = "充电中"
		}
		s.mu.Unlock()
		return nil, 0, "", false, true

	case TypeStopReply:
		if len(f.Body) < 10 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("远程停机回复体不足(%dB，规范 10B)", len(f.Body)), false, false
		}
		pr := getOrCreate(pileNo)
		pr.GunNo = bcdToUint8(f.Body[7])
		if f.Body[8] == 0x01 {
			pr.Status = "空闲"
		}
		s.mu.Unlock()
		return nil, 0, "", false, true

	case TypeTimeSyncAck:
		if len(f.Body) < 14 {
			s.mu.Unlock()
			s.gov.IncError()
			return nil, 0, fmt.Sprintf("对时应答体不足(%dB，规范 14B)", len(f.Body)), false, false
		}
		_ = getOrCreate(pileNo)
		s.mu.Unlock()
		return nil, 0, "", false, true

	default:
		s.mu.Unlock()
		s.gov.IncDropped()
		return nil, 0, fmt.Sprintf("未支持的帧类型 0x%02X", f.Type), false, false
	}

	rsp = s.encodeChecked(f.Seq, rspType, body)
	if len(rsp) > 0 && fault != nil {
		switch fault.Action {
		case core.FaultCorruptChecksum:
			rsp = core.ApplyFrameFault(core.FaultCorruptChecksum, rsp)
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 损坏 0x%02X CRC16", fault.RuleID, rspType), false)
		case core.FaultTruncate:
			rsp = core.ApplyFrameFault(core.FaultTruncate, rsp)
			s.logSys("FAULT", fmt.Sprintf("异常注入命中 [%s]: 截断 0x%02X 报文 (%dB)", fault.RuleID, rspType, len(rsp)), false)
		}
	}
	return rsp, rspType, "", false, changed
}

func extractPileNo(f Frame) string {
	switch f.Type {
	case TypeRealtimeData, TypeTradeRecord:
		if len(f.Body) >= 23 {
			return core.DecodeBCDDigits(f.Body[16:23], false)
		}
	case TypeStartReply:
		if len(f.Body) >= 23 {
			return core.DecodeBCDDigits(f.Body[16:23], false)
		}
	default:
		if len(f.Body) >= 7 {
			return core.DecodeBCDDigits(f.Body[0:7], false)
		}
	}
	return ""
}

func (s *Server) findSession(pileNo, connID string) (*connSession, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.running {
		return nil, "", errors.New("服务端未运行")
	}
	if connID != "" {
		cs, ok := s.conns[connID]
		if !ok {
			return nil, "", fmt.Errorf("连接 %s 不在线", connID)
		}
		p := pileNo
		if p == "" {
			cs.mu.Lock()
			p = cs.pileNo
			cs.mu.Unlock()
		}
		return cs, p, nil
	}
	if pileNo != "" {
		for _, cs := range s.conns {
			cs.mu.Lock()
			p := cs.pileNo
			cs.mu.Unlock()
			if p == pileNo {
				return cs, p, nil
			}
		}
		return nil, "", fmt.Errorf("充电桩 %s 当前未在线", pileNo)
	}
	if len(s.conns) == 1 {
		for _, cs := range s.conns {
			cs.mu.Lock()
			p := cs.pileNo
			cs.mu.Unlock()
			return cs, p, nil
		}
	}
	if len(s.conns) == 0 {
		return nil, "", errors.New("当前无在线充电桩连接")
	}
	return nil, "", errors.New("存在多个在线连接，请指定桩编码或连接 ID")
}

func (s *Server) sendDownlink(pileNo, connID string, frameType byte, body []byte, waitRealtime bool, timeout time.Duration) (map[string]any, error) {
	cs, resolvedPile, err := s.findSession(pileNo, connID)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	seq := uint16(s.nextSeq.Add(1))
	tx, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		return nil, err
	}
	waitCh := make(chan Frame, 1)
	cs.mu.Lock()
	if waitRealtime {
		cs.rtWait = waitCh
	} else {
		cs.pending[seq] = waitCh
	}
	cs.mu.Unlock()
	defer func() {
		cs.mu.Lock()
		if waitRealtime {
			if cs.rtWait == waitCh {
				cs.rtWait = nil
			}
		} else {
			if cs.pending[seq] == waitCh {
				delete(cs.pending, seq)
			}
		}
		cs.mu.Unlock()
	}()

	if err := cs.writeRaw(tx); err != nil {
		return nil, err
	}
	s.gov.IncTx(len(tx))
	s.gov.TouchConn(cs.id, 0, len(tx), false)
	tsum, tfields, terr := DescribeFrame(tx)
	s.gov.SetLastSummary(tsum)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX, Peer: cs.peer, FC: fmt.Sprintf("0x%02X", frameType),
		Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields, IsError: terr,
	})
	s.emitData(false)

	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case rf, ok := <-waitCh:
		if !ok {
			return nil, errors.New("等待充电桩应答时连接已断开")
		}
		rsum, _, _ := DescribeFrame(rf.Raw)
		respErr := ResultError(rf)
		out := map[string]any{
			"ok":       respErr == "",
			"pileNo":   resolvedPile,
			"seq":      seq,
			"reqHex":   core.FormatHexBytes(tx),
			"rspHex":   core.FormatHexBytes(rf.Raw),
			"rspType":  fmt.Sprintf("0x%02X", rf.Type),
			"summary":  rsum,
			"snapshot": s.SnapshotMap(),
		}
		if respErr != "" {
			return out, errors.New(respErr)
		}
		return out, nil
	case <-t.C:
		return nil, fmt.Errorf("等待充电桩 %s 应答 0x%02X 超时 (%v)", resolvedPile, frameType, timeout)
	}
}

func (s *Server) ReadRealtime(pileNo, connID string, gunNo uint8) (map[string]any, error) {
	if gunNo == 0 {
		gunNo = 1
	}
	if pileNo == "" {
		_, p, err := s.findSession("", connID)
		if err != nil {
			return nil, err
		}
		pileNo = p
	}
	return s.sendDownlink(pileNo, connID, TypeReadRealtime, BuildReadRealtimeBody(pileNo, gunNo), true, 3*time.Second)
}

func (s *Server) RemoteStart(pileNo, connID, tradeNo string, gunNo uint8, logicCard, physCardHex string, balanceYuan float64) (map[string]any, error) {
	if gunNo == 0 {
		gunNo = 1
	}
	if pileNo == "" {
		_, p, err := s.findSession("", connID)
		if err != nil {
			return nil, err
		}
		pileNo = p
	}
	if strings.TrimSpace(tradeNo) == "" {
		tradeNo = fmt.Sprintf("%s%s%04d", pileNo, time.Now().Format("20060102150405"), time.Now().Nanosecond()%10000)
	}
	if strings.TrimSpace(logicCard) == "" {
		logicCard = "1000000000000001"
	}
	if strings.TrimSpace(physCardHex) == "" {
		physCardHex = "00000000D14B0A54"
	}
	if balanceYuan <= 0 {
		balanceYuan = 100.0
	}
	body := BuildStartCmdBody(tradeNo, pileNo, gunNo, logicCard, physCardHex, balanceYuan)
	return s.sendDownlink(pileNo, connID, TypeStartCmd, body, false, 3*time.Second)
}

func (s *Server) RemoteStop(pileNo, connID string, gunNo uint8) (map[string]any, error) {
	if gunNo == 0 {
		gunNo = 1
	}
	if pileNo == "" {
		_, p, err := s.findSession("", connID)
		if err != nil {
			return nil, err
		}
		pileNo = p
	}
	body := BuildStopCmdBody(pileNo, gunNo)
	return s.sendDownlink(pileNo, connID, TypeStopCmd, body, false, 3*time.Second)
}

func (s *Server) TimeSync(pileNo, connID string) (map[string]any, error) {
	if pileNo == "" {
		_, p, err := s.findSession("", connID)
		if err != nil {
			return nil, err
		}
		pileNo = p
	}
	body := BuildTimeSyncBody(pileNo, time.Now())
	return s.sendDownlink(pileNo, connID, TypeTimeSyncCmd, body, false, 3*time.Second)
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	var tick uint64
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			tick++
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			now := time.Now()
			changed := false
			s.mu.Lock()
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				iv := time.Duration(r.IntervalMs) * time.Millisecond
				if iv < 200*time.Millisecond {
					iv = 1000 * time.Millisecond
				}
				if prev, ok := lastRun[r.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				lastRun[r.ID] = now
				target := strings.ToLower(strings.TrimSpace(r.Target))
				for _, pr := range s.piles {
					if !pr.Online {
						continue
					}
					switch target {
					case "voltage", "v":
						pr.Voltage = round1(core.EvalSimValue(r, pr.Voltage, tick))
						changed = true
					case "current", "i":
						pr.Current = round1(core.EvalSimValue(r, pr.Current, tick))
						changed = true
					case "soc":
						v := core.EvalSimValue(r, float64(pr.SOC), tick)
						if v < 0 {
							v = 0
						} else if v > 100 {
							v = 100
						}
						pr.SOC = uint8(v)
						changed = true
					case "energy":
						pr.Energy = round4(core.EvalSimValue(r, pr.Energy, tick))
						changed = true
					}
				}
			}
			s.mu.Unlock()
			if changed {
				s.emitData(false)
			}
		}
	}
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10.0 }
func round4(v float64) float64 { return float64(int64(v*10000+0.5)) / 10000.0 }

func (s *Server) encodeChecked(seq uint16, frameType byte, body []byte) []byte {
	out, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		s.logSys("ERROR", "编码应答帧失败: "+err.Error(), true)
		return nil
	}
	return out
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		prev := s.lastEmitAt.Load()
		if now-prev < 120 {
			return
		}
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("ykc:data", s.SnapshotMap())
}

func (s *Server) logFrame(l core.FrameLog) {
	if s.host != nil {
		s.host.Log(l)
	}
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	s.logFrame(core.FrameLog{
		Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS,
		FC: fc, Summary: msg, IsError: isErr,
	})
}

// unused guard helper kept clean
var _ = hex.EncodeToString
