package s7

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

type ServerStats struct {
	ActiveConns int    `json:"activeConns"`
	TotalConns  uint64 `json:"totalConns"`
	Requests    uint64 `json:"requests"`
	ReadCount   uint64 `json:"readCount"`
	WriteCount  uint64 `json:"writeCount"`
	SZLCount    uint64 `json:"szlCount"`
	ErrorCount  uint64 `json:"errorCount"`
}

type ConnSnapshot struct {
	ID           string `json:"id"`
	RemoteAddr   string `json:"remoteAddr"`
	SrcTSAP      string `json:"srcTsap"`
	DstTSAP      string `json:"dstTsap"`
	COTPReady    bool   `json:"cotpReady"`
	SetupDone    bool   `json:"setupDone"`
	PDULength    uint16 `json:"pduLength"`
	ConnectedAt  string `json:"connectedAt"`
	LastActiveAt string `json:"lastActiveAt"`
	Requests     uint64 `json:"requests"`
}

type DBSummary struct {
	Number   int    `json:"number"`
	Name     string `json:"name"`
	Size     int    `json:"size"`
	ReadOnly bool   `json:"readOnly"`
	Comment  string `json:"comment"`
}

type dbMemory struct {
	cfg  DBBlockConfig
	data []byte
}

type s7Session struct {
	id           string
	conn         net.Conn
	remoteAddr   string
	srcRef       uint16
	dstRef       uint16
	srcTSAP      []byte
	dstTSAP      []byte
	tpduSizeExp  byte
	cotpReady    bool
	setupDone    bool
	pduLength    uint16
	maxAmQCaller uint16
	maxAmQCallee uint16
	connectedAt  time.Time
	lastActiveAt time.Time
	requests     uint64
	reasmBuf     []byte
}

// Server simulates a Siemens S7 PLC over ISO-on-TCP (TPKT/COTP/S7comm).
type Server struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	ln          net.Listener
	listenAddr  string
	cpuState    string
	clockOffset time.Duration

	// PLC memory areas.
	inputs   []byte
	outputs  []byte
	merkers  []byte
	counters []uint16
	timers   []uint16
	dbs      map[int]*dbMemory

	conns   map[string]*s7Session
	nextID  atomic.Uint64
	stopCh  chan struct{}
	wg      sync.WaitGroup

	totalConns atomic.Uint64
	requests   atomic.Uint64
	readCount  atomic.Uint64
	writeCount atomic.Uint64
	szlCount   atomic.Uint64
	errorCount atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		cfg:      cfg,
		cpuState: cfg.CpuState,
		conns:    make(map[string]*s7Session),
		dbs:      make(map[int]*dbMemory),
	}
	s.initMemoryLocked(cfg)
	return s
}

func (s *Server) initMemoryLocked(cfg ServerConfig) {
	s.inputs = make([]byte, cfg.InputsSize)
	s.outputs = make([]byte, cfg.OutputsSize)
	s.merkers = make([]byte, cfg.MerkersSize)
	s.counters = make([]uint16, cfg.CountersCount)
	s.timers = make([]uint16, cfg.TimersCount)
	// Realistic initial sample values.
	if len(s.inputs) >= 4 {
		s.inputs[0] = 0x05
		s.inputs[1] = 0x10
	}
	if len(s.outputs) >= 2 {
		s.outputs[0] = 0x03
	}
	if len(s.merkers) >= 8 {
		s.merkers[0] = 0x81
		binary.BigEndian.PutUint16(s.merkers[2:4], 42)
		binary.BigEndian.PutUint32(s.merkers[4:8], 0x41F00000) // 30.0 float32
	}
	if len(s.counters) > 0 {
		s.counters[0] = 12
	}
	if len(s.timers) > 0 {
		s.timers[0] = 500
	}
	newDBs := make(map[int]*dbMemory, len(cfg.DataBlocks))
	for _, dbc := range cfg.DataBlocks {
		buf := make([]byte, dbc.Size)
		if strings.TrimSpace(dbc.InitHex) != "" {
			if raw, err := ParseHex(dbc.InitHex); err == nil {
				copy(buf, raw)
			}
		}
		newDBs[dbc.Number] = &dbMemory{cfg: dbc, data: buf}
	}
	s.dbs = newDBs
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.DataBlocks = append([]DBBlockConfig(nil), s.cfg.DataBlocks...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	if !s.running {
		s.cpuState = cfg.CpuState
		s.initMemoryLocked(cfg)
	} else {
		// Resize/add new DB blocks without wiping existing ones.
		keep := make(map[int]bool, len(cfg.DataBlocks))
		for _, dbc := range cfg.DataBlocks {
			keep[dbc.Number] = true
			if existing, ok := s.dbs[dbc.Number]; ok {
				existing.cfg = dbc
				if len(existing.data) != dbc.Size {
					nb := make([]byte, dbc.Size)
					copy(nb, existing.data)
					existing.data = nb
				}
			} else {
				buf := make([]byte, dbc.Size)
				if raw, err := ParseHex(dbc.InitHex); err == nil {
					copy(buf, raw)
				}
				s.dbs[dbc.Number] = &dbMemory{cfg: dbc, data: buf}
			}
		}
		for num := range s.dbs {
			if !keep[num] {
				delete(s.dbs, num)
			}
		}
	}
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) CPUState() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cpuState
}

func (s *Server) SetCPUState(state string) (string, error) {
	st := strings.ToUpper(strings.TrimSpace(state))
	if st != "RUN" && st != "STOP" {
		return "", fmt.Errorf(core.Tr("无效 CPU 状态: %s (仅支持 RUN / STOP)", "Invalid CPU state: %s (only RUN / STOP supported)"), state)
	}
	s.mu.Lock()
	s.cpuState = st
	s.mu.Unlock()
	s.host.Emit("s7:state", map[string]any{"cpuState": st})
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "CPU",
		Summary:   fmt.Sprintf(core.Tr("PLC CPU 状态已切换为 %s", "PLC CPU state switched to %s"), st),
	})
	return st, nil
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.conns)
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns: active,
		TotalConns:  s.totalConns.Load(),
		Requests:    s.requests.Load(),
		ReadCount:   s.readCount.Load(),
		WriteCount:  s.writeCount.Load(),
		SZLCount:    s.szlCount.Load(),
		ErrorCount:  s.errorCount.Load(),
	}
}

func (s *Server) ListDBSummaries() []DBSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DBSummary, 0, len(s.dbs))
	for _, db := range s.dbs {
		out = append(out, DBSummary{
			Number:   db.cfg.Number,
			Name:     db.cfg.Name,
			Size:     len(db.data),
			ReadOnly: db.cfg.ReadOnly,
			Comment:  db.cfg.Comment,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out
}

func (s *Server) ListConns() []ConnSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ConnSnapshot, 0, len(s.conns))
	for _, sess := range s.conns {
		out = append(out, ConnSnapshot{
			ID:           sess.id,
			RemoteAddr:   sess.remoteAddr,
			SrcTSAP:      FormatHex(sess.srcTSAP),
			DstTSAP:      FormatHex(sess.dstTSAP),
			COTPReady:    sess.cotpReady,
			SetupDone:    sess.setupDone,
			PDULength:    sess.pduLength,
			ConnectedAt:  sess.connectedAt.Format("15:04:05"),
			LastActiveAt: sess.lastActiveAt.Format("15:04:05"),
			Requests:     sess.requests,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) emitConns() {
	s.host.Emit("s7:conns", s.ListConns())
}

func (s *Server) DisconnectConn(id string) {
	s.mu.RLock()
	sess := s.conns[id]
	s.mu.RUnlock()
	if sess != nil {
		_ = sess.conn.Close()
	}
}

func (s *Server) ReadMemoryView(area string, dbNum, offset, length int) (map[string]any, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if offset < 0 {
		offset = 0
	}
	if length <= 0 {
		length = 64
	}
	if length > 512 {
		length = 512
	}
	a := strings.ToUpper(strings.TrimSpace(area))
	var src []byte
	totalLen := 0
	switch a {
	case "I":
		src = s.inputs
		totalLen = len(src)
	case "Q":
		src = s.outputs
		totalLen = len(src)
	case "M":
		src = s.merkers
		totalLen = len(src)
	case "DB":
		db, ok := s.dbs[dbNum]
		if !ok {
			return nil, fmt.Errorf(core.Tr("DB%d 不存在", "DB%d does not exist"), dbNum)
		}
		src = db.data
		totalLen = len(src)
	case "C":
		buf := make([]byte, len(s.counters)*2)
		for i, v := range s.counters {
			binary.BigEndian.PutUint16(buf[i*2:i*2+2], v)
		}
		src = buf
		totalLen = len(buf)
	case "T":
		buf := make([]byte, len(s.timers)*2)
		for i, v := range s.timers {
			binary.BigEndian.PutUint16(buf[i*2:i*2+2], v)
		}
		src = buf
		totalLen = len(buf)
	default:
		return nil, fmt.Errorf(core.Tr("未知存储区: %s", "Unknown memory area: %s"), area)
	}
	if offset > len(src) {
		offset = len(src)
	}
	end := offset + length
	if end > len(src) {
		end = len(src)
	}
	slice := src[offset:end]
	rows := make([]map[string]any, 0, (len(slice)+15)/16)
	for i := 0; i < len(slice); i += 16 {
		e := i + 16
		if e > len(slice) {
			e = len(slice)
		}
		ascii := make([]byte, e-i)
		for j, b := range slice[i:e] {
			if b >= 32 && b <= 126 {
				ascii[j] = b
			} else {
				ascii[j] = '.'
			}
		}
		rows = append(rows, map[string]any{
			"offset": offset + i,
			"hex":    FormatHex(slice[i:e]),
			"ascii":  string(ascii),
		})
	}
	return map[string]any{
		"area":     a,
		"db":       dbNum,
		"offset":   offset,
		"totalLen": totalLen,
		"hex":      FormatHex(slice),
		"rows":     rows,
	}, nil
}

func (s *Server) WriteMemoryByAddress(addr, dataType, valStr string) error {
	it, dt, err := ParseAddress(addr, 1)
	if err != nil {
		return err
	}
	if dataType == "" {
		dataType = dt
	}
	raw, err := EncodeTypedValue(dataType, valStr, it)
	if err != nil {
		return err
	}
	s.mu.Lock()
	rc := s.writeItemLocked(it, raw)
	s.mu.Unlock()
	if rc != RetOK {
		return fmt.Errorf(core.Tr("写入 %s 失败: %s", "Failed to write %s: %s"), addr, RetCodeName(rc))
	}
	s.host.Emit("s7:memory", map[string]any{"area": AreaShortName(it.Area), "db": it.DBNumber})
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("S7 服务端已在运行中", "S7 server is already running"))
	}
	s.cfg = cfg
	s.cpuState = cfg.CpuState
	s.initMemoryLocked(cfg)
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
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf(core.Tr("S7comm 服务端已启动，监听 %s (Rack=%d, Slot=%d, PDU=%d, CPU=%s)", "S7comm server started, listening on %s (Rack=%d, Slot=%d, PDU=%d, CPU=%s)"), s.listenAddr, cfg.Rack, cfg.Slot, cfg.PDULength, cfg.CpuState),
	})

	s.wg.Add(1)
	go s.acceptLoop(ln)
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
	conns := make([]net.Conn, 0, len(s.conns))
	for _, sess := range s.conns {
		conns = append(conns, sess.conn)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.emitConns()
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "STOP",
		Summary:   core.Tr("S7comm 服务端已停止", "S7comm server stopped"),
	})
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			s.host.Log(core.FrameLog{
				Direction: core.DirSYS,
				FC:        "ACCEPT",
				Summary:   fmt.Sprintf(core.Tr("接收连接失败: %v", "Accept failed: %v"), err),
				IsError:   true,
			})
			return
		}
		s.mu.Lock()
		maxConns := s.cfg.MaxConnections
		if len(s.conns) >= maxConns {
			s.mu.Unlock()
			s.host.Log(core.FrameLog{
				Direction: core.DirSYS,
				Peer:      conn.RemoteAddr().String(),
				FC:        "LIMIT",
				Summary:   fmt.Sprintf(core.Tr("拒绝连接: 达到最大连接数 %d", "Connection rejected: max connections %d reached"), maxConns),
				IsError:   true,
			})
			_ = conn.Close()
			continue
		}
		id := fmt.Sprintf("S7-%03d", s.nextID.Add(1))
		now := time.Now()
		sess := &s7Session{
			id:           id,
			conn:         conn,
			remoteAddr:   conn.RemoteAddr().String(),
			dstRef:       uint16(s.nextID.Load()),
			connectedAt:  now,
			lastActiveAt: now,
		}
		s.conns[id] = sess
		s.totalConns.Add(1)
		s.mu.Unlock()

		s.emitConns()
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      sess.remoteAddr,
			FC:        "CONN",
			Summary:   fmt.Sprintf(core.Tr("客户端已接入 (%s)", "Client connected (%s)"), sess.id),
		})

		s.wg.Add(1)
		go s.handleConn(sess)
	}
}

func (s *Server) handleConn(sess *s7Session) {
	defer s.wg.Done()
	defer func() {
		_ = sess.conn.Close()
		s.mu.Lock()
		delete(s.conns, sess.id)
		s.mu.Unlock()
		s.emitConns()
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      sess.remoteAddr,
			FC:        "DISC",
			Summary:   fmt.Sprintf(core.Tr("客户端连接已断开 (%s)", "Client disconnected (%s)"), sess.id),
		})
	}()

	for {
		s.mu.RLock()
		idleSec := s.cfg.IdleTimeoutSec
		s.mu.RUnlock()
		if idleSec > 0 {
			_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(idleSec) * time.Second))
		} else {
			_ = sess.conn.SetReadDeadline(time.Time{})
		}

		frame, cotpRaw, err := ReadTPKT(sess.conn)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-s.stopCh:
					return
				default:
				}
				s.host.Log(core.FrameLog{
					Direction: core.DirSYS,
					Peer:      sess.remoteAddr,
					FC:        "TPKT",
					Summary:   fmt.Sprintf(core.Tr("读取 TPKT 异常: %v", "TPKT read error: %v"), err),
					RawHex:    FormatHex(frame),
					IsError:   true,
				})
			}
			return
		}

		cotp, err := ParseCOTP(cotpRaw)
		if err != nil {
			s.errorCount.Add(1)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				FC:        "COTP",
				Summary:   fmt.Sprintf(core.Tr("非法 COTP 报文: %v", "Invalid COTP frame: %v"), err),
				RawHex:    FormatHex(frame),
				IsError:   true,
				Fields:    DescribeTPKTFields(frame),
			})
			return
		}

		s.mu.Lock()
		sess.lastActiveAt = time.Now()
		s.mu.Unlock()

		switch cotp.Type {
		case COTPCR:
			if !s.handleCOTPCR(sess, frame, cotp) {
				return
			}
		case COTPDR:
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				FC:        "COTP DR",
				Summary:   fmt.Sprintf(core.Tr("收到 COTP 断开请求 (reason=0x%02X)", "Received COTP Disconnect Request (reason=0x%02X)"), cotp.Reason),
				RawHex:    FormatHex(frame),
				Fields:    DescribeTPKTFields(frame),
			})
			dc := BuildTPKT(EncodeCOTPDC(cotp.SrcRef, sess.dstRef))
			_ = s.sendFrame(sess, "COTP DC", core.Tr("发送 COTP 断开确认", "Sent COTP Disconnect Confirm"), dc, nil)
			return
		case COTPDT:
			if !sess.cotpReady {
				s.errorCount.Add(1)
				s.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      sess.remoteAddr,
					FC:        "COTP DT",
					Summary:   core.Tr("协议错误: 未完成 COTP CR/CC 握手即发送 DT 数据", "Protocol error: DT data received before COTP CR/CC handshake"),
					RawHex:    FormatHex(frame),
					IsError:   true,
					Fields:    DescribeTPKTFields(frame),
				})
				dr := BuildTPKT(EncodeCOTPDR(sess.srcRef, sess.dstRef, COTPDiscRejected))
				_ = s.sendFrame(sess, "COTP DR", core.Tr("拒绝未握手的数据帧", "Rejected unhandshaked data frame"), dr, nil)
				return
			}
			sess.reasmBuf = append(sess.reasmBuf, cotp.Data...)
			if !cotp.EOT {
				if len(sess.reasmBuf) > 65536 {
					s.errorCount.Add(1)
					return
				}
				continue
			}
			s7Raw := sess.reasmBuf
			sess.reasmBuf = nil
			s.handleS7Data(sess, frame, s7Raw)
		default:
			s.errorCount.Add(1)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				FC:        fmt.Sprintf("COTP 0x%02X", cotp.Type),
				Summary:   fmt.Sprintf(core.Tr("不支持的 COTP 类型: 0x%02X", "Unsupported COTP type: 0x%02X"), cotp.Type),
				RawHex:    FormatHex(frame),
				IsError:   true,
				Fields:    DescribeTPKTFields(frame),
			})
		}
	}
}

func (s *Server) handleCOTPCR(sess *s7Session, frame []byte, cr COTPPacket) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		FC:        "COTP CR",
		Summary:   fmt.Sprintf(core.Tr("COTP 连接请求 (SrcTSAP=%s DstTSAP=%s TPDU=0x%02X)", "COTP Connect Request (SrcTSAP=%s DstTSAP=%s TPDU=0x%02X)"), FormatHex(cr.SrcTSAP), FormatHex(cr.DstTSAP), cr.TPDUSize),
		RawHex:    FormatHex(frame),
		Fields: []core.FieldDetail{
			{Name: "SrcRef", Raw: fmt.Sprintf("0x%04X", cr.SrcRef), Value: fmt.Sprintf("%d", cr.SrcRef)},
			{Name: "SrcTSAP", Raw: FormatHex(cr.SrcTSAP), Value: FormatHex(cr.SrcTSAP)},
			{Name: "DstTSAP", Raw: FormatHex(cr.DstTSAP), Value: FormatHex(cr.DstTSAP)},
		},
	})

	if cfg.StrictTSAP && len(cr.DstTSAP) >= 2 {
		expectedByte2 := byte(((cfg.Rack & 0x07) << 5) | (cfg.Slot & 0x1F))
		if cr.DstTSAP[1] != expectedByte2 {
			s.errorCount.Add(1)
			dr := BuildTPKT(EncodeCOTPDR(cr.SrcRef, sess.dstRef, COTPDiscInvalidTSAP))
			_ = s.sendFrame(sess, "COTP DR", fmt.Sprintf(core.Tr("TSAP Rack/Slot 不匹配 (期望 0x%02X，实际 0x%02X)", "TSAP Rack/Slot mismatch (expected 0x%02X, got 0x%02X)"), expectedByte2, cr.DstTSAP[1]), dr, nil)
			return false
		}
	}

	tpduExp := cr.TPDUSize
	if tpduExp == 0 || tpduExp > 0x0A {
		tpduExp = 0x0A // cap at 1024B
	}
	sess.srcRef = cr.SrcRef
	sess.srcTSAP = append([]byte(nil), cr.SrcTSAP...)
	sess.dstTSAP = append([]byte(nil), cr.DstTSAP...)
	sess.tpduSizeExp = tpduExp
	sess.cotpReady = true
	s.emitConns()

	cc := BuildTPKT(EncodeCOTPCC(cr.SrcRef, sess.dstRef, cr.DstTSAP, cr.SrcTSAP, tpduExp))
	return s.sendFrame(sess, "COTP CC", fmt.Sprintf(core.Tr("COTP 连接确认 (TPDU=0x%02X)", "COTP Connect Confirm (TPDU=0x%02X)"), tpduExp), cc, nil) == nil
}

func (s *Server) handleS7Data(sess *s7Session, fullFrame, s7Raw []byte) {
	pdu, err := ParseS7PDU(s7Raw)
	if err != nil {
		s.errorCount.Add(1)
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sess.remoteAddr,
			FC:        "S7 ERR",
			Summary:   fmt.Sprintf(core.Tr("解析 S7 PDU 失败: %v", "Failed to parse S7 PDU: %v"), err),
			RawHex:    FormatHex(fullFrame),
			IsError:   true,
			Fields:    DescribeTPKTFields(fullFrame),
		})
		return
	}

	s.requests.Add(1)
	s.mu.Lock()
	sess.requests++
	s.mu.Unlock()
	ref := pdu.Header.PDURef

	switch pdu.Header.ROSCTR {
	case ROSCTRJob:
		if len(pdu.Params) == 0 {
			s.sendS7(sess, ref, "ERR", core.Tr("空参数块", "Empty parameter block"), EncodeS7ErrorAck(ref, ErrCodeInvalidParam, 0), true)
			return
		}
		fn := pdu.Params[0]
		if fn != FuncSetupComm && !sess.setupDone {
			s.errorCount.Add(1)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				TxID:      &ref,
				FC:        fmt.Sprintf("0x%02X", fn),
				Summary:   core.Tr("协议错误: 未完成 Setup Communication (0xF0) 协商", "Protocol error: Setup Communication (0xF0) not negotiated"),
				RawHex:    FormatHex(fullFrame),
				IsError:   true,
				Fields:    DescribeS7PDUFields(pdu),
			})
			s.sendS7(sess, ref, "ERR", core.Tr("未协商 Setup Communication (0x8404)", "Setup Communication not negotiated (0x8404)"), EncodeS7ErrorAck(ref, ErrCodeInvalidState, fn), true)
			return
		}
		switch fn {
		case FuncSetupComm:
			s.handleSetupComm(sess, fullFrame, pdu)
		case FuncReadVar:
			s.handleReadVar(sess, fullFrame, pdu)
		case FuncWriteVar:
			s.handleWriteVar(sess, fullFrame, pdu)
		case FuncPLCStop:
			s.handlePLCStop(sess, fullFrame, pdu)
		case FuncPIService:
			s.handlePIService(sess, fullFrame, pdu)
		default:
			s.errorCount.Add(1)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				TxID:      &ref,
				FC:        fmt.Sprintf("0x%02X", fn),
				Summary:   fmt.Sprintf(core.Tr("不支持的 S7 功能码: 0x%02X", "Unsupported S7 function code: 0x%02X"), fn),
				RawHex:    FormatHex(fullFrame),
				IsError:   true,
				Fields:    DescribeS7PDUFields(pdu),
			})
			s.sendS7(sess, ref, "ERR", fmt.Sprintf(core.Tr("服务不支持 0x%02X (0x8104)", "Service not supported 0x%02X (0x8104)"), fn), EncodeS7ErrorAck(ref, ErrCodeNotSupported, fn), true)
		}

	case ROSCTRUserdata:
		if !sess.setupDone {
			s.errorCount.Add(1)
			s.sendS7(sess, ref, "ERR", core.Tr("未协商 Setup Communication (0x8404)", "Setup Communication not negotiated (0x8404)"), EncodeS7ErrorAck(ref, ErrCodeInvalidState, 0), true)
			return
		}
		s.handleUserdata(sess, fullFrame, pdu)

	default:
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "ERR", fmt.Sprintf(core.Tr("不支持的 ROSCTR: 0x%02X", "Unsupported ROSCTR: 0x%02X"), pdu.Header.ROSCTR), EncodeS7ErrorAck(ref, ErrCodeNotSupported, 0), true)
	}
}

func (s *Server) handleSetupComm(sess *s7Session, frame []byte, pdu S7PDU) {
	req, err := ParseSetupComm(pdu.Params)
	ref := pdu.Header.PDURef
	if err != nil {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "SETUP", err.Error(), EncodeS7ErrorAck(ref, ErrCodeInvalidParam, FuncSetupComm), true)
		return
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	negCaller := req.MaxAmQCaller
	if negCaller == 0 || int(negCaller) > cfg.MaxAmQCaller {
		negCaller = uint16(cfg.MaxAmQCaller)
	}
	negCallee := req.MaxAmQCallee
	if negCallee == 0 || int(negCallee) > cfg.MaxAmQCallee {
		negCallee = uint16(cfg.MaxAmQCallee)
	}
	negPDU := req.PDULength
	if negPDU == 0 || int(negPDU) > cfg.PDULength {
		negPDU = uint16(cfg.PDULength)
	}
	if negPDU < 240 {
		negPDU = 240
	}
	sess.maxAmQCaller = negCaller
	sess.maxAmQCallee = negCallee
	sess.pduLength = negPDU
	sess.setupDone = true
	s.emitConns()

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "0xF0",
		Summary:   fmt.Sprintf(core.Tr("SetupComm 请求 (AmQ=%d/%d, PDU=%d)", "SetupComm request (AmQ=%d/%d, PDU=%d)"), req.MaxAmQCaller, req.MaxAmQCallee, req.PDULength),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})

	respParams := EncodeSetupComm(SetupCommParams{
		MaxAmQCaller: negCaller,
		MaxAmQCallee: negCallee,
		PDULength:    negPDU,
	})
	resp := EncodeS7PDU(ROSCTRAckData, ref, 0, 0, respParams, nil)
	s.sendS7(sess, ref, "0xF0", fmt.Sprintf(core.Tr("SetupComm 应答 (AmQ=%d/%d, PDU=%d)", "SetupComm resp (AmQ=%d/%d, PDU=%d)"), negCaller, negCallee, negPDU), resp, false)
}

func (s *Server) handleReadVar(sess *s7Session, frame []byte, pdu S7PDU) {
	ref := pdu.Header.PDURef
	s.readCount.Add(1)
	items, err := ParseS7AnyItems(pdu.Params)
	if err != nil {
		s.errorCount.Add(1)
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sess.remoteAddr,
			TxID:      &ref,
			FC:        "0x04",
			Summary:   fmt.Sprintf(core.Tr("Read Var 解析失败: %v", "Failed to parse Read Var: %v"), err),
			RawHex:    FormatHex(frame),
			IsError:   true,
			Fields:    DescribeS7PDUFields(pdu),
		})
		s.sendS7(sess, ref, "0x04", err.Error(), EncodeS7ErrorAck(ref, ErrCodeInvalidParam, FuncReadVar), true)
		return
	}

	parts := make([]string, 0, len(items))
	for _, it := range items {
		parts = append(parts, it.String())
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "0x04",
		Summary:   fmt.Sprintf(core.Tr("Read Var (%d 项): %s", "Read Var (%d items): %s"), len(items), strings.Join(parts, ", ")),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})

	dataItems := make([]DataItem, 0, len(items))
	isBit := make([]bool, 0, len(items))
	s.mu.RLock()
	for _, it := range items {
		rc, raw := s.readItemLocked(it)
		dataItems = append(dataItems, DataItem{
			RetCode: rc,
			TSize:   it.DataTSize(),
			Data:    raw,
		})
		isBit = append(isBit, it.TSize == TSizeBit && it.Count == 1)
	}
	s.mu.RUnlock()

	respParams := []byte{FuncReadVar, byte(len(items))}
	respData := EncodeDataItemsWithPadding(dataItems, isBit)
	resp := EncodeS7PDU(ROSCTRAckData, ref, 0, 0, respParams, respData)
	if int(sess.pduLength) > 0 && len(resp) > int(sess.pduLength) {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "0x04", fmt.Sprintf(core.Tr("Read Var 应答超协商 PDU 长度 (%d > %d)", "Read Var response exceeds negotiated PDU length (%d > %d)"), len(resp), sess.pduLength), EncodeS7ErrorAck(ref, ErrCodePDUSize, FuncReadVar), true)
		return
	}
	s.sendS7(sess, ref, "0x04", fmt.Sprintf(core.Tr("Read Var 应答 (%d 项)", "Read Var resp (%d items)"), len(items)), resp, false)
}

func (s *Server) handleWriteVar(sess *s7Session, frame []byte, pdu S7PDU) {
	ref := pdu.Header.PDURef
	s.writeCount.Add(1)
	items, err := ParseS7AnyItems(pdu.Params)
	if err != nil {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "0x05", err.Error(), EncodeS7ErrorAck(ref, ErrCodeInvalidParam, FuncWriteVar), true)
		return
	}
	dataItems, err := ParseDataItems(pdu.Data, len(items))
	if err != nil {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "0x05", err.Error(), EncodeS7ErrorAck(ref, ErrCodeInvalidParam, FuncWriteVar), true)
		return
	}

	parts := make([]string, 0, len(items))
	for i, it := range items {
		parts = append(parts, fmt.Sprintf("%s=%s", it.String(), FormatHex(dataItems[i].Data)))
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "0x05",
		Summary:   fmt.Sprintf(core.Tr("Write Var (%d 项): %s", "Write Var (%d items): %s"), len(items), strings.Join(parts, ", ")),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})

	retCodes := make([]byte, len(items))
	s.mu.Lock()
	allowWrite := s.cfg.AllowWrite
	for i, it := range items {
		if !allowWrite {
			retCodes[i] = RetAccessNotAllowed
			continue
		}
		retCodes[i] = s.writeItemLocked(it, dataItems[i].Data)
	}
	s.mu.Unlock()

	respParams := []byte{FuncWriteVar, byte(len(items))}
	resp := EncodeS7PDU(ROSCTRAckData, ref, 0, 0, respParams, retCodes)
	s.sendS7(sess, ref, "0x05", fmt.Sprintf(core.Tr("Write Var 应答 (%d 项: %s)", "Write Var resp (%d items: %s)"), len(items), FormatHex(retCodes)), resp, false)
	s.host.Emit("s7:memory", map[string]any{"updated": true})
}

func (s *Server) readItemLocked(it S7AddressItem) (byte, []byte) {
	if it.Count == 0 {
		return RetSizeMismatch, nil
	}
	if it.Area == AreaC {
		if it.ByteAddr < 0 || it.ByteAddr+int(it.Count) > len(s.counters) {
			return RetOutOfRange, nil
		}
		out := make([]byte, int(it.Count)*2)
		for i := 0; i < int(it.Count); i++ {
			binary.BigEndian.PutUint16(out[i*2:i*2+2], s.counters[it.ByteAddr+i])
		}
		return RetOK, out
	}
	if it.Area == AreaT {
		if it.ByteAddr < 0 || it.ByteAddr+int(it.Count) > len(s.timers) {
			return RetOutOfRange, nil
		}
		out := make([]byte, int(it.Count)*2)
		for i := 0; i < int(it.Count); i++ {
			binary.BigEndian.PutUint16(out[i*2:i*2+2], s.timers[it.ByteAddr+i])
		}
		return RetOK, out
	}
	areaBuf, rc := s.getAreaBufLocked(it.Area, int(it.DBNumber), false)
	if rc != RetOK {
		return rc, nil
	}
	if it.TSize == TSizeBit {
		if it.Count == 1 {
			if it.ByteAddr < 0 || it.ByteAddr >= len(areaBuf) {
				return RetOutOfRange, nil
			}
			v := (areaBuf[it.ByteAddr] >> uint(it.BitAddr)) & 0x01
			return RetOK, []byte{v}
		}
		// Multi-bit read packed LSB-first per byte.
		byteLen := (int(it.Count) + 7) / 8
		out := make([]byte, byteLen)
		startBit := it.ByteAddr*8 + it.BitAddr
		for i := 0; i < int(it.Count); i++ {
			bIdx := (startBit + i) / 8
			bi := uint((startBit + i) % 8)
			if bIdx < 0 || bIdx >= len(areaBuf) {
				return RetOutOfRange, nil
			}
			if (areaBuf[bIdx] & (1 << bi)) != 0 {
				out[i/8] |= 1 << uint(i%8)
			}
		}
		return RetOK, out
	}
	byteLen := it.TotalByteLen()
	if it.ByteAddr < 0 || it.ByteAddr+byteLen > len(areaBuf) {
		return RetOutOfRange, nil
	}
	return RetOK, append([]byte(nil), areaBuf[it.ByteAddr:it.ByteAddr+byteLen]...)
}

func (s *Server) writeItemLocked(it S7AddressItem, data []byte) byte {
	if it.Count == 0 || len(data) == 0 {
		return RetSizeMismatch
	}
	if it.Area == AreaC {
		if len(data) < int(it.Count)*2 {
			return RetSizeMismatch
		}
		if it.ByteAddr < 0 || it.ByteAddr+int(it.Count) > len(s.counters) {
			return RetOutOfRange
		}
		for i := 0; i < int(it.Count); i++ {
			s.counters[it.ByteAddr+i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
		}
		return RetOK
	}
	if it.Area == AreaT {
		if len(data) < int(it.Count)*2 {
			return RetSizeMismatch
		}
		if it.ByteAddr < 0 || it.ByteAddr+int(it.Count) > len(s.timers) {
			return RetOutOfRange
		}
		for i := 0; i < int(it.Count); i++ {
			s.timers[it.ByteAddr+i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
		}
		return RetOK
	}
	areaBuf, rc := s.getAreaBufLocked(it.Area, int(it.DBNumber), true)
	if rc != RetOK {
		return rc
	}
	if it.TSize == TSizeBit {
		if it.Count == 1 {
			if it.ByteAddr < 0 || it.ByteAddr >= len(areaBuf) {
				return RetOutOfRange
			}
			mask := byte(1 << uint(it.BitAddr))
			if data[0] != 0 {
				areaBuf[it.ByteAddr] |= mask
			} else {
				areaBuf[it.ByteAddr] &^= mask
			}
			return RetOK
		}
		startBit := it.ByteAddr*8 + it.BitAddr
		for i := 0; i < int(it.Count); i++ {
			bIdx := (startBit + i) / 8
			bi := uint((startBit + i) % 8)
			if bIdx < 0 || bIdx >= len(areaBuf) {
				return RetOutOfRange
			}
			if i/8 >= len(data) {
				return RetSizeMismatch
			}
			mask := byte(1 << bi)
			if (data[i/8] & (1 << uint(i%8))) != 0 {
				areaBuf[bIdx] |= mask
			} else {
				areaBuf[bIdx] &^= mask
			}
		}
		return RetOK
	}
	byteLen := it.TotalByteLen()
	if len(data) < byteLen {
		return RetSizeMismatch
	}
	if it.ByteAddr < 0 || it.ByteAddr+byteLen > len(areaBuf) {
		return RetOutOfRange
	}
	copy(areaBuf[it.ByteAddr:it.ByteAddr+byteLen], data[:byteLen])
	return RetOK
}

func (s *Server) getAreaBufLocked(area byte, dbNum int, forWrite bool) ([]byte, byte) {
	switch area {
	case AreaI:
		return s.inputs, RetOK
	case AreaQ:
		return s.outputs, RetOK
	case AreaM:
		return s.merkers, RetOK
	case AreaDB, AreaDI:
		db, ok := s.dbs[dbNum]
		if !ok {
			return nil, RetObjectNotExist
		}
		if forWrite && db.cfg.ReadOnly {
			return nil, RetAccessNotAllowed
		}
		return db.data, RetOK
	default:
		return nil, RetNotSupported
	}
}

func (s *Server) handlePLCStop(sess *s7Session, frame []byte, pdu S7PDU) {
	ref := pdu.Header.PDURef
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "0x29",
		Summary:   core.Tr("PLC Stop 控制请求 (P_PROGRAM)", "PLC Stop request (P_PROGRAM)"),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})
	s.mu.Lock()
	allow := s.cfg.AllowPLCControl
	if allow {
		s.cpuState = "STOP"
	}
	s.mu.Unlock()
	if !allow {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "0x29", core.Tr("已禁止远程 PLC 控制 (0x8404)", "Remote PLC control disabled (0x8404)"), EncodeS7ErrorAck(ref, ErrCodeInvalidState, FuncPLCStop), true)
		return
	}
	s.host.Emit("s7:state", map[string]any{"cpuState": "STOP"})
	resp := EncodeS7PDU(ROSCTRAckData, ref, 0, 0, []byte{FuncPLCStop}, nil)
	s.sendS7(sess, ref, "0x29", core.Tr("PLC Stop 应答 (CPU=STOP)", "PLC Stop resp (CPU=STOP)"), resp, false)
}

func (s *Server) handlePIService(sess *s7Session, frame []byte, pdu S7PDU) {
	ref := pdu.Header.PDURef
	svcName := ""
	if strings.Contains(string(pdu.Params), "P_PROGRAM") {
		svcName = "P_PROGRAM"
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "0x28",
		Summary:   fmt.Sprintf(core.Tr("PI-Service 请求 (%s)", "PI-Service request (%s)"), svcName),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})
	if svcName != "P_PROGRAM" {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "0x28", core.Tr("不支持的 PI-Service (0x8104)", "Unsupported PI-Service (0x8104)"), EncodeS7ErrorAck(ref, ErrCodeNotSupported, FuncPIService), true)
		return
	}
	s.mu.Lock()
	allow := s.cfg.AllowPLCControl
	if allow {
		s.cpuState = "RUN"
	}
	s.mu.Unlock()
	if !allow {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "0x28", core.Tr("已禁止远程 PLC 控制 (0x8404)", "Remote PLC control disabled (0x8404)"), EncodeS7ErrorAck(ref, ErrCodeInvalidState, FuncPIService), true)
		return
	}
	s.host.Emit("s7:state", map[string]any{"cpuState": "RUN"})
	resp := EncodeS7PDU(ROSCTRAckData, ref, 0, 0, []byte{FuncPIService}, nil)
	s.sendS7(sess, ref, "0x28", core.Tr("PI-Service P_PROGRAM 应答 (CPU=RUN)", "PI-Service P_PROGRAM resp (CPU=RUN)"), resp, false)
}

func (s *Server) handleUserdata(sess *s7Session, frame []byte, pdu S7PDU) {
	ref := pdu.Header.PDURef
	uh, err := ParseUserdataParam(pdu.Params)
	if err != nil {
		s.errorCount.Add(1)
		s.sendS7(sess, ref, "UD ERR", err.Error(), EncodeS7ErrorAck(ref, ErrCodeInvalidParam, 0), true)
		return
	}

	switch uh.Group {
	case UDGroupCPU:
		if uh.Subfunc == UDSubReadSZL {
			s.handleReadSZL(sess, frame, pdu, uh)
			return
		}
	case UDGroupTime:
		switch uh.Subfunc {
		case UDSubReadClock:
			s.handleReadClock(sess, frame, pdu, uh)
			return
		case UDSubSetClock:
			s.handleSetClock(sess, frame, pdu, uh)
			return
		}
	}
	s.errorCount.Add(1)
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "UD",
		Summary:   fmt.Sprintf(core.Tr("不支持的 Userdata group=0x%02X subfunc=0x%02X", "Unsupported Userdata group=0x%02X subfunc=0x%02X"), uh.Group, uh.Subfunc),
		RawHex:    FormatHex(frame),
		IsError:   true,
		Fields:    DescribeS7PDUFields(pdu),
	})
	rp := EncodeUserdataParamRes(uh.Group, uh.Subfunc, uh.SeqNum, ErrCodeNotSupported)
	rd := []byte{RetObjectNotExist, DataTSizeOctet, 0x00, 0x00}
	s.sendS7(sess, ref, "UD ERR", core.Tr("不支持的 Userdata 服务", "Unsupported Userdata service"), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, rd), true)
}

func (s *Server) handleReadSZL(sess *s7Session, frame []byte, pdu S7PDU, uh UserdataHeader) {
	ref := pdu.Header.PDURef
	s.szlCount.Add(1)
	if len(pdu.Data) < 8 {
		s.errorCount.Add(1)
		rp := EncodeUserdataParamRes(UDGroupCPU, UDSubReadSZL, uh.SeqNum, ErrCodeInvalidParam)
		s.sendS7(sess, ref, "SZL", core.Tr("SZL 请求数据过短", "SZL request data too short"), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, []byte{RetOutOfRange, DataTSizeOctet, 0, 0}), true)
		return
	}
	szlID := binary.BigEndian.Uint16(pdu.Data[4:6])
	szlIdx := binary.BigEndian.Uint16(pdu.Data[6:8])

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "SZL",
		Summary:   fmt.Sprintf(core.Tr("读取 SZL 请求 ID=0x%04X Index=0x%04X", "Read SZL request ID=0x%04X Index=0x%04X"), szlID, szlIdx),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})

	s.mu.RLock()
	cfg := s.cfg
	cpuSt := s.cpuState
	clk := time.Now().Add(s.clockOffset)
	s.mu.RUnlock()

	var lenthdr, ndr uint16
	var records []byte
	switch szlID {
	case SZLModuleID: // 0x0011 (28B records per packet-s7comm_szl_ids.c)
		lenthdr = 28
		rec := make([]byte, 0, 28)
		var idx uint16 = 0x0001
		rec = binary.BigEndian.AppendUint16(rec, idx)
		rec = append(rec, fixedASCII(cfg.OrderCode, 20)...)
		rec = binary.BigEndian.AppendUint16(rec, 0x00C0) // BGTyp
		rec = binary.BigEndian.AppendUint16(rec, 0x0206) // Ausbg (HW rev)
		rec = binary.BigEndian.AppendUint16(rec, 0x0003) // Ausbe (FW patch)
		records = rec
		ndr = 1

	case SZLComponentID: // 0x001C (34B records per packet-s7comm_szl_ids.c)
		lenthdr = 34
		addRec := func(idx uint16, text string, txtWidth int) {
			rec := make([]byte, 0, 34)
			rec = binary.BigEndian.AppendUint16(rec, idx)
			rec = append(rec, fixedASCII(text, txtWidth)...)
			if txtWidth < 32 {
				rec = append(rec, make([]byte, 32-txtWidth)...)
			}
			records = append(records, rec...)
			ndr++
		}
		if szlIdx == 0 || szlIdx == 1 {
			addRec(0x0001, cfg.CpuName, 24)
		}
		if szlIdx == 0 || szlIdx == 2 {
			addRec(0x0002, cfg.ModuleName, 24)
		}
		if szlIdx == 0 || szlIdx == 3 {
			addRec(0x0003, cfg.PlantID, 32)
		}
		if szlIdx == 0 || szlIdx == 4 {
			addRec(0x0004, cfg.Copyright, 26)
		}
		if szlIdx == 0 || szlIdx == 5 {
			addRec(0x0005, cfg.SerialNumber, 24)
		}
		if szlIdx == 0 || szlIdx == 7 {
			addRec(0x0007, cfg.ModuleName, 32)
		}

	case SZLCPUStatus: // 0x0424 (20B record per packet-s7comm_szl_ids.c)
		lenthdr = 20
		bzu := CPUStateRun
		if cpuSt == "STOP" {
			bzu = CPUStateStopInternal
		}
		rec := make([]byte, 0, 20)
		rec = binary.BigEndian.AppendUint16(rec, 0x4300) // ereig
		rec = append(rec, 0x00, bzu)                     // ae, bzu_id
		rec = append(rec, 0x00, 0x00, 0x00, 0x00)        // reserved 4B
		rec = append(rec, 0x00, 0x00, 0x00, 0x00)        // anlinfo 1..4
		rec = append(rec, EncodeBCDTime8(clk)...)        // 8B BCD timestamp
		records = rec
		ndr = 1

	default:
		s.errorCount.Add(1)
		rp := EncodeUserdataParamRes(UDGroupCPU, UDSubReadSZL, uh.SeqNum, ErrCodeInvalidSZLID)
		rd := []byte{RetObjectNotExist, DataTSizeOctet, 0x00, 0x00}
		s.sendS7(sess, ref, "SZL", fmt.Sprintf(core.Tr("未知 SZL ID=0x%04X (0xD401)", "Unknown SZL ID=0x%04X (0xD401)"), szlID), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, rd), true)
		return
	}

	szlPayload := make([]byte, 8+len(records))
	binary.BigEndian.PutUint16(szlPayload[0:2], szlID)
	binary.BigEndian.PutUint16(szlPayload[2:4], szlIdx)
	binary.BigEndian.PutUint16(szlPayload[4:6], lenthdr)
	binary.BigEndian.PutUint16(szlPayload[6:8], ndr)
	copy(szlPayload[8:], records)

	rp := EncodeUserdataParamRes(UDGroupCPU, UDSubReadSZL, uh.SeqNum, ErrCodeOK)
	rd := EncodeDataItem(RetOK, DataTSizeOctet, szlPayload, false)
	s.sendS7(sess, ref, "SZL", fmt.Sprintf(core.Tr("SZL 0x%04X 应答 (LENTHDR=%d, N_DR=%d)", "SZL 0x%04X resp (LENTHDR=%d, N_DR=%d)"), szlID, lenthdr, ndr), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, rd), false)
}

func (s *Server) handleReadClock(sess *s7Session, frame []byte, pdu S7PDU, uh UserdataHeader) {
	ref := pdu.Header.PDURef
	s.mu.RLock()
	clk := time.Now().Add(s.clockOffset)
	s.mu.RUnlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "TIME RD",
		Summary:   core.Tr("读取 PLC 时钟请求", "Read PLC clock request"),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})
	rp := EncodeUserdataParamRes(UDGroupTime, UDSubReadClock, uh.SeqNum, ErrCodeOK)
	rd := EncodeDataItem(RetOK, DataTSizeOctet, EncodeBCDTime10(clk), false)
	s.sendS7(sess, ref, "TIME RD", fmt.Sprintf(core.Tr("PLC 时钟应答: %s", "PLC clock resp: %s"), clk.Format(time.RFC3339)), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, rd), false)
}

func (s *Server) handleSetClock(sess *s7Session, frame []byte, pdu S7PDU, uh UserdataHeader) {
	ref := pdu.Header.PDURef
	s.mu.RLock()
	allow := s.cfg.AllowClockSet
	s.mu.RUnlock()
	if !allow {
		s.errorCount.Add(1)
		rp := EncodeUserdataParamRes(UDGroupTime, UDSubSetClock, uh.SeqNum, ErrCodeInvalidState)
		s.sendS7(sess, ref, "TIME WR", core.Tr("已禁止远程校时", "Remote clock sync disabled"), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, []byte{RetAccessNotAllowed, DataTSizeOctet, 0, 0}), true)
		return
	}
	if len(pdu.Data) < 14 {
		s.errorCount.Add(1)
		rp := EncodeUserdataParamRes(UDGroupTime, UDSubSetClock, uh.SeqNum, ErrCodeInvalidParam)
		s.sendS7(sess, ref, "TIME WR", core.Tr("校时数据长度不足", "Clock data too short"), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, []byte{RetSizeMismatch, DataTSizeOctet, 0, 0}), true)
		return
	}
	t, err := DecodeBCDTime10(pdu.Data[4:14])
	if err != nil {
		s.errorCount.Add(1)
		rp := EncodeUserdataParamRes(UDGroupTime, UDSubSetClock, uh.SeqNum, ErrCodeInvalidParam)
		s.sendS7(sess, ref, "TIME WR", err.Error(), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, []byte{RetSizeMismatch, DataTSizeOctet, 0, 0}), true)
		return
	}
	s.mu.Lock()
	s.clockOffset = time.Until(t)
	s.mu.Unlock()
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		TxID:      &ref,
		FC:        "TIME WR",
		Summary:   fmt.Sprintf(core.Tr("设置 PLC 时钟: %s", "Set PLC clock: %s"), t.Format(time.RFC3339)),
		RawHex:    FormatHex(frame),
		Fields:    DescribeS7PDUFields(pdu),
	})
	rp := EncodeUserdataParamRes(UDGroupTime, UDSubSetClock, uh.SeqNum, ErrCodeOK)
	rd := []byte{RetOK, DataTSizeNull, 0x00, 0x00}
	s.sendS7(sess, ref, "TIME WR", core.Tr("设置 PLC 时钟成功", "PLC clock updated"), EncodeS7PDU(ROSCTRUserdata, ref, 0, 0, rp, rd), false)
}

func (s *Server) sendS7(sess *s7Session, pduRef uint16, fc, summary string, s7Bytes []byte, isErr bool) {
	frame := BuildTPKT(EncodeCOTPDT(s7Bytes, true))
	_ = s.sendFrameWithMeta(sess, &pduRef, fc, summary, frame, isErr)
}

func (s *Server) sendFrame(sess *s7Session, fc, summary string, frame []byte, fields []core.FieldDetail) error {
	return s.sendFrameWithMeta(sess, nil, fc, summary, frame, false)
}

func (s *Server) sendFrameWithMeta(sess *s7Session, pduRef *uint16, fc, summary string, frame []byte, isErr bool) error {
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sess.conn.Write(frame)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      sess.remoteAddr,
		TxID:      pduRef,
		FC:        fc,
		Summary:   summary,
		RawHex:    FormatHex(frame),
		IsError:   isErr,
		Fields:    DescribeTPKTFields(frame),
	})
	return err
}
