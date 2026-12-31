package beckhoffads

import (
	"bytes"
	"encoding/binary"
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
)

type adsSession struct {
	id          string
	conn        net.Conn
	remoteAddr  string
	writeMu     sync.Mutex
	clientNetID NetID
	clientPort  uint16
}

func (s *adsSession) writeFrame(frame []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := s.conn.Write(frame)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

type serverSub struct {
	handle      uint32
	session     *adsSession
	srcNetID    NetID
	srcPort     uint16
	tgtNetID    NetID
	tgtPort     uint16
	indexGroup  uint32
	indexOffset uint32
	length      uint32
	transMode   uint32
	maxDelay    time.Duration
	cycle       time.Duration
	lastCheck   time.Time
	lastSent    time.Time
	lastData    []byte
	sentOnce    bool
	forcePush   bool
	sentCount   uint64
	createdAt   string
}

type SubSnapshot struct {
	Handle      uint32 `json:"handle"`
	RemoteAddr  string `json:"remoteAddr"`
	IndexGroup  uint32 `json:"indexGroup"`
	IndexGrpHex string `json:"indexGroupHex"`
	IndexOffset uint32 `json:"indexOffset"`
	Length      uint32 `json:"length"`
	TransMode   string `json:"transMode"`
	CycleMs     int64  `json:"cycleMs"`
	SentCount   uint64 `json:"sentCount"`
	CreatedAt   string `json:"createdAt"`
}

type SymbolSnapshot struct {
	Name        string `json:"name"`
	DataType    string `json:"dataType"`
	IndexGroup  uint32 `json:"indexGroup"`
	IndexGrpHex string `json:"indexGroupHex"`
	IndexOffset uint32 `json:"indexOffset"`
	Size        uint32 `json:"size"`
	Value       string `json:"value"`
	RawHex      string `json:"rawHex"`
	ReadOnly    bool   `json:"readOnly"`
	Comment     string `json:"comment"`
	HandleCount int    `json:"handleCount"`
}

type ServerStats struct {
	core.ServerGovStats
	AdsState          string `json:"adsState"`
	AdsStateCode      uint16 `json:"adsStateCode"`
	DeviceState       uint16 `json:"deviceState"`
	SymbolCount       int    `json:"symbolCount"`
	ActiveHandles     int    `json:"activeHandles"`
	ActiveSubs        int    `json:"activeSubs"`
	NotificationsSent uint64 `json:"notificationsSent"`
}

// Server simulates a Beckhoff TwinCAT AMS/ADS TCP server (default port 48898).
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	localNetID NetID
	running    bool
	ln         net.Listener
	listenAddr string
	stopCh     chan struct{}
	notifyCh   chan struct{}
	wg         sync.WaitGroup

	adsState    uint16
	deviceState uint16

	inputs  []byte
	outputs []byte
	merkers []byte

	symbols    []SymbolConfig
	symIndex   map[string]int
	handles    map[uint32]string
	subs       map[uint32]*serverSub
	conns      map[string]*adsSession
	nextConnID atomic.Uint64
	nextHandle uint32
	nextSubHdl uint32
	simTicks   map[string]uint64
	simLastRun map[string]time.Time

	notifSent atomic.Uint64
	emitAt    atomic.Int64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	cfg.normalize()
	s := &Server{
		host:       host,
		cfg:        cfg,
		localNetID: MustParseNetID(cfg.LocalNetID, NetID{127, 0, 0, 1, 1, 1}),
		gov:        core.NewServerGov(cfg.Governance),
		adsState:   ADSStateRun,
		symIndex:   make(map[string]int),
		handles:    make(map[uint32]string),
		subs:       make(map[uint32]*serverSub),
		conns:      make(map[string]*adsSession),
		simTicks:   make(map[string]uint64),
		simLastRun: make(map[string]time.Time),
		notifyCh:   make(chan struct{}, 8),
	}
	s.initMemoryAndSymbolsLocked(cfg)
	return s
}

func (s *Server) initMemoryAndSymbolsLocked(cfg ServerConfig) {
	s.inputs = make([]byte, cfg.InputsSize)
	s.outputs = make([]byte, cfg.OutputsSize)
	s.merkers = make([]byte, cfg.MerkersSize)
	s.symbols = make([]SymbolConfig, len(cfg.Symbols))
	copy(s.symbols, cfg.Symbols)
	s.symIndex = make(map[string]int, len(s.symbols))
	for i, sym := range s.symbols {
		s.symIndex[strings.ToLower(sym.Name)] = i
		if sym.InitValue != "" {
			if raw, err := EncodeTypedValue(sym.DataType, sym.InitValue, sym.Size); err == nil {
				_, _ = s.writeAreaLocked(sym.IndexGroup, sym.IndexOffset, raw, true)
			}
		}
	}
	s.handles = make(map[uint32]string)
	s.nextHandle = 0
	if st, err := ParseADSState(cfg.AdsState); err == nil {
		s.adsState = st
	} else {
		s.adsState = ADSStateRun
	}
	s.deviceState = cfg.DeviceState
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	cfg.Symbols = append([]SymbolConfig(nil), s.symbols...)
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	wasRunning := s.running
	oldInputs, oldOutputs, oldMerkers := len(s.inputs), len(s.outputs), len(s.merkers)
	s.cfg = cfg
	s.localNetID = MustParseNetID(cfg.LocalNetID, NetID{127, 0, 0, 1, 1, 1})
	s.deviceState = cfg.DeviceState
	if st, err := ParseADSState(cfg.AdsState); err == nil {
		s.adsState = st
	}
	if !wasRunning || oldInputs != cfg.InputsSize || oldOutputs != cfg.OutputsSize || oldMerkers != cfg.MerkersSize {
		s.initMemoryAndSymbolsLocked(cfg)
	} else {
		// Update symbol table without wiping live PLC memory areas.
		s.symbols = make([]SymbolConfig, len(cfg.Symbols))
		copy(s.symbols, cfg.Symbols)
		s.symIndex = make(map[string]int, len(s.symbols))
		for i, sym := range s.symbols {
			s.symIndex[strings.ToLower(sym.Name)] = i
		}
	}
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
	s.emitSnapshot(false)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitSnapshot(false)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("Beckhoff ADS 服务端已在运行中", "Beckhoff ADS server is already running"))
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.cfg = cfg
	s.localNetID = MustParseNetID(cfg.LocalNetID, NetID{127, 0, 0, 1, 1, 1})
	s.initMemoryAndSymbolsLocked(cfg)
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	stopCh := s.stopCh
	s.wg.Add(3)
	go s.acceptLoop(ln)
	go s.notifyLoop(stopCh)
	go s.simLoop(stopCh)
	listenStr := s.listenAddr
	netIDStr := s.localNetID.String()
	amsPort := cfg.LocalPort
	s.mu.Unlock()

	s.logSys("START", "", fmt.Sprintf(core.Tr("Beckhoff ADS 服务端已启动，监听 %s (NetId=%s, Port=%d)", "Beckhoff ADS server started on %s (NetId=%s, Port=%d)"), listenStr, netIDStr, amsPort), false)
	s.emitSnapshot(false)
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
	stopCh := s.stopCh
	listenStr := s.listenAddr
	s.ln = nil
	s.stopCh = nil
	s.listenAddr = ""
	sessions := make([]*adsSession, 0, len(s.conns))
	for _, sess := range s.conns {
		sessions = append(sessions, sess)
	}
	s.conns = make(map[string]*adsSession)
	s.subs = make(map[uint32]*serverSub)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, sess := range sessions {
		_ = sess.conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", listenStr, core.Tr("Beckhoff ADS 服务端已停止", "Beckhoff ADS server stopped"), false)
	s.emitSnapshot(false)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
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
			continue
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", remote, reason, true)
			_ = conn.Close()
			continue
		}
		id := fmt.Sprintf("ads-%d", s.nextConnID.Add(1))
		sess := &adsSession{
			id:         id,
			conn:       conn,
			remoteAddr: remote,
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = sess
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, core.Tr("待通讯", "Idle"), func() {
			_ = conn.Close()
		})
		s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("客户端已接入 (%s)", "Client connected (%s)"), id), false)
		s.emitSnapshot(false)
		go s.serveConn(sess)
	}
}

func (s *Server) serveConn(sess *adsSession) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, sess.id)
		for h, sub := range s.subs {
			if sub.session == sess {
				delete(s.subs, h)
			}
		}
		s.mu.Unlock()
		s.gov.UnregisterConn(sess.id)
		_ = sess.conn.Close()
		s.logSys("DISCONNECT", sess.remoteAddr, fmt.Sprintf(core.Tr("客户端已断开 (%s)", "Client disconnected (%s)"), sess.id), false)
		s.emitSnapshot(false)
		s.wg.Done()
	}()

	for {
		frame, err := ReadAMSTCPFrame(sess.conn)
		if err != nil {
			return
		}
		hdr, payload, err := ParseAMSTCPFrame(frame)
		if err != nil {
			s.gov.IncError()
			s.gov.TouchConn(sess.id, len(frame), 0, true)
			s.logFrame(core.DirRX, sess.remoteAddr, "ERR", err.Error(), frame, true)
			continue
		}

		// Record client identity.
		sess.clientNetID = hdr.SourceNetID
		sess.clientPort = hdr.SourcePort
		s.gov.SetConnIdentity(sess.id, fmt.Sprintf("%s:%d", hdr.SourceNetID.String(), hdr.SourcePort))
		s.gov.IncRx(len(frame))
		s.gov.TouchConn(sess.id, len(frame), 0, false)
		s.gov.SetLastSummary(fmt.Sprintf("%s (Invoke=%d)", CmdName(hdr.CommandID), hdr.InvokeID))

		s.logFrame(core.DirRX, sess.remoteAddr, cmdFC(hdr.CommandID, hdr.StateFlags&FlagResponse != 0), s.reqSummary(hdr, payload), frame, false)

		if hdr.CommandID == CmdDeviceNotification {
			// One-way notification frame; no response.
			continue
		}

		// Global response delay.
		if d := s.gov.ResponseDelay(); d > 0 {
			if !s.sleepInterruptible(d) {
				return
			}
		}

		opKey := CmdOpKey(hdr.CommandID)
		target := s.faultTarget(hdr, payload)

		if s.gov.IsOpDisabled(opKey) {
			s.sendADSResponse(sess, hdr, ErrDeviceSrvNotSupp, EncodeResultResp(ErrDeviceSrvNotSupp), true)
			continue
		}

		// Fault injection evaluation.
		if f, matched := s.gov.MatchFault(opKey, target); matched {
			s.logSys("FAULT", sess.remoteAddr, fmt.Sprintf(core.Tr("命中故障规则 [%s]: %s (%s)", "Matched fault rule [%s]: %s (%s)"), f.RuleID, f.Action, opKey), true)
			switch f.Action {
			case core.FaultDrop:
				s.gov.IncDropped()
				continue
			case core.FaultDisconnect:
				return
			case core.FaultDelay:
				if !s.sleepInterruptible(f.Delay) {
					return
				}
			case core.FaultErrorCode:
				code := uint32(ErrDeviceError)
				if f.ErrorCode != "" {
					if parsed, perr := ParseUint32Auto(f.ErrorCode); perr == nil {
						code = parsed
					}
				}
				s.sendADSResponse(sess, hdr, code, EncodeResultResp(code), true)
				continue
			case core.FaultCorruptChecksum, core.FaultTruncate:
				respPayload, errCode := s.dispatchCommand(sess, hdr, payload)
				raw := s.buildResponseFrame(hdr, errCode, respPayload)
				mut := core.ApplyFrameFault(f.Action, raw, AMSTCPHeaderLen+18, AMSTCPHeaderLen+19)
				_ = sess.writeFrame(mut)
				s.gov.IncTx(len(mut))
				s.gov.TouchConn(sess.id, 0, len(mut), true)
				s.logFrame(core.DirTX, sess.remoteAddr, cmdFC(hdr.CommandID, true), fmt.Sprintf(core.Tr("已注入 %s 畸形响应", "Injected %s malformed response"), f.Action), mut, true)
				continue
			}
		}

		// Optional strict AMS NetId/Port validation.
		s.mu.RLock()
		strict := s.cfg.StrictNetID
		localNet := s.localNetID
		localPort := s.cfg.LocalPort
		s.mu.RUnlock()
		if strict && !hdr.TargetNetID.IsZero() && hdr.TargetNetID != localNet {
			s.sendADSResponse(sess, hdr, ErrTargetMachineNotFound, EncodeResultResp(ErrTargetMachineNotFound), true)
			continue
		}
		if strict && hdr.TargetPort != localPort {
			s.sendADSResponse(sess, hdr, ErrTargetPortNotFound, EncodeResultResp(ErrTargetPortNotFound), true)
			continue
		}

		respPayload, adsErr := s.dispatchCommand(sess, hdr, payload)
		s.sendADSResponse(sess, hdr, adsErr, respPayload, adsErr != ErrNoError)
	}
}

func (s *Server) faultTarget(hdr AMSHeader, payload []byte) string {
	switch hdr.CommandID {
	case CmdRead, CmdWrite, CmdReadWrite, CmdAddDeviceNotification:
		if len(payload) >= 8 {
			ig := binary.LittleEndian.Uint32(payload[0:4])
			ioff := binary.LittleEndian.Uint32(payload[4:8])
			return fmt.Sprintf("0x%04X:%d", ig, ioff)
		}
	}
	return fmt.Sprintf("%s:%d", hdr.SourceNetID.String(), hdr.SourcePort)
}

func (s *Server) reqSummary(hdr AMSHeader, payload []byte) string {
	switch hdr.CommandID {
	case CmdReadDeviceInfo:
		return "ReadDeviceInfo"
	case CmdReadState:
		return "ReadState"
	case CmdRead:
		if len(payload) >= 12 {
			ig := binary.LittleEndian.Uint32(payload[0:4])
			ioff := binary.LittleEndian.Uint32(payload[4:8])
			ln := binary.LittleEndian.Uint32(payload[8:12])
			return fmt.Sprintf("Read IGrp=0x%04X(%s) IOffs=%d Len=%d", ig, IndexGroupName(ig), ioff, ln)
		}
	case CmdWrite:
		if len(payload) >= 12 {
			ig := binary.LittleEndian.Uint32(payload[0:4])
			ioff := binary.LittleEndian.Uint32(payload[4:8])
			ln := binary.LittleEndian.Uint32(payload[8:12])
			return fmt.Sprintf("Write IGrp=0x%04X(%s) IOffs=%d Len=%d", ig, IndexGroupName(ig), ioff, ln)
		}
	case CmdWriteControl:
		if len(payload) >= 4 {
			st := binary.LittleEndian.Uint16(payload[0:2])
			dev := binary.LittleEndian.Uint16(payload[2:4])
			return fmt.Sprintf("WriteControl AdsState=%s(%d) DevState=%d", StateName(st), st, dev)
		}
	case CmdAddDeviceNotification:
		if len(payload) >= 24 {
			ig := binary.LittleEndian.Uint32(payload[0:4])
			ioff := binary.LittleEndian.Uint32(payload[4:8])
			ln := binary.LittleEndian.Uint32(payload[8:12])
			tm := binary.LittleEndian.Uint32(payload[12:16])
			return fmt.Sprintf("AddNotification 0x%04X:%d Len=%d Mode=%s", ig, ioff, ln, TransModeName(tm))
		}
	case CmdDelDeviceNotification:
		if len(payload) >= 4 {
			h := binary.LittleEndian.Uint32(payload[0:4])
			return fmt.Sprintf("DeleteNotification Handle=0x%08X", h)
		}
	case CmdReadWrite:
		if len(payload) >= 16 {
			ig := binary.LittleEndian.Uint32(payload[0:4])
			ioff := binary.LittleEndian.Uint32(payload[4:8])
			rl := binary.LittleEndian.Uint32(payload[8:12])
			wl := binary.LittleEndian.Uint32(payload[12:16])
			if (ig == GrpSymHndByName || ig == GrpSymValByName || ig == GrpSymInfoByName || ig == GrpSymInfoByNameEx) && len(payload) > 16 {
				name := strings.TrimRight(string(payload[16:]), "\x00")
				return fmt.Sprintf("ReadWrite %s %q (R=%d W=%d)", IndexGroupName(ig), name, rl, wl)
			}
			return fmt.Sprintf("ReadWrite IGrp=0x%04X(%s) IOffs=%d R=%d W=%d", ig, IndexGroupName(ig), ioff, rl, wl)
		}
	}
	return CmdName(hdr.CommandID)
}

func (s *Server) dispatchCommand(sess *adsSession, hdr AMSHeader, payload []byte) ([]byte, uint32) {
	switch hdr.CommandID {
	case CmdReadDeviceInfo:
		s.mu.RLock()
		info := DeviceInfo{
			Result:       ErrNoError,
			MajorVersion: s.cfg.MajorVersion,
			MinorVersion: s.cfg.MinorVersion,
			Build:        s.cfg.Build,
			DeviceName:   s.cfg.DeviceName,
		}
		s.mu.RUnlock()
		return EncodeReadDeviceInfoResp(info), ErrNoError

	case CmdRead:
		if len(payload) < 12 {
			return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
		}
		ig := binary.LittleEndian.Uint32(payload[0:4])
		ioff := binary.LittleEndian.Uint32(payload[4:8])
		ln := binary.LittleEndian.Uint32(payload[8:12])
		if ln > MaxAMSFrameLen/2 {
			return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
		}
		s.mu.RLock()
		data, code := s.readAreaLocked(ig, ioff, ln)
		s.mu.RUnlock()
		if code != ErrNoError {
			return EncodeReadResp(code, nil), code
		}
		return EncodeReadResp(ErrNoError, data), ErrNoError

	case CmdWrite:
		if len(payload) < 12 {
			return EncodeResultResp(ErrDeviceInvalidSize), ErrDeviceInvalidSize
		}
		ig := binary.LittleEndian.Uint32(payload[0:4])
		ioff := binary.LittleEndian.Uint32(payload[4:8])
		ln := binary.LittleEndian.Uint32(payload[8:12])
		if int(12+ln) > len(payload) {
			return EncodeResultResp(ErrDeviceInvalidSize), ErrDeviceInvalidSize
		}
		data := payload[12 : 12+ln]
		if ig == GrpSymReleaseHnd {
			if len(data) < 4 {
				return EncodeResultResp(ErrDeviceInvalidSize), ErrDeviceInvalidSize
			}
			h := binary.LittleEndian.Uint32(data[0:4])
			s.mu.Lock()
			if _, ok := s.handles[h]; !ok {
				s.mu.Unlock()
				return EncodeResultResp(ErrDeviceInvalidOffset), ErrDeviceInvalidOffset
			}
			delete(s.handles, h)
			s.mu.Unlock()
			s.emitSnapshotThrottled()
			return EncodeResultResp(ErrNoError), ErrNoError
		}
		s.mu.Lock()
		allowWrite := s.cfg.AllowWrite
		if !allowWrite {
			s.mu.Unlock()
			return EncodeResultResp(ErrDeviceInvalidAccess), ErrDeviceInvalidAccess
		}
		changed, code := s.writeAreaLocked(ig, ioff, data, false)
		s.mu.Unlock()
		if changed {
			s.wakeNotify()
			s.emitSnapshotThrottled()
		}
		return EncodeResultResp(code), code

	case CmdReadState:
		s.mu.RLock()
		st, dev := s.adsState, s.deviceState
		s.mu.RUnlock()
		return EncodeReadStateResp(ErrNoError, st, dev), ErrNoError

	case CmdWriteControl:
		if len(payload) < 8 {
			return EncodeResultResp(ErrDeviceInvalidSize), ErrDeviceInvalidSize
		}
		adsSt := binary.LittleEndian.Uint16(payload[0:2])
		devSt := binary.LittleEndian.Uint16(payload[2:4])
		s.mu.Lock()
		allow := s.cfg.AllowStateControl
		if !allow {
			s.mu.Unlock()
			return EncodeResultResp(ErrDeviceInvalidAccess), ErrDeviceInvalidAccess
		}
		oldSt := s.adsState
		s.adsState = adsSt
		s.deviceState = devSt
		s.cfg.AdsState = StateName(adsSt)
		s.cfg.DeviceState = devSt
		s.mu.Unlock()
		if oldSt != adsSt {
			s.logSys("STATE", sess.remoteAddr, fmt.Sprintf(core.Tr("ADS 状态切换: %s → %s (DeviceState=%d)", "ADS state changed: %s → %s (DeviceState=%d)"), StateName(oldSt), StateName(adsSt), devSt), false)
		}
		s.emitSnapshot(false)
		return EncodeResultResp(ErrNoError), ErrNoError

	case CmdAddDeviceNotification:
		if len(payload) < 24 {
			return EncodeAddNotificationResp(ErrDeviceInvalidSize, 0), ErrDeviceInvalidSize
		}
		ig := binary.LittleEndian.Uint32(payload[0:4])
		ioff := binary.LittleEndian.Uint32(payload[4:8])
		ln := binary.LittleEndian.Uint32(payload[8:12])
		tm := binary.LittleEndian.Uint32(payload[12:16])
		maxDelay100ns := binary.LittleEndian.Uint32(payload[16:20])
		cycle100ns := binary.LittleEndian.Uint32(payload[20:24])
		if ln == 0 || ln > 4096 {
			return EncodeAddNotificationResp(ErrDeviceInvalidSize, 0), ErrDeviceInvalidSize
		}
		switch tm {
		case TransServerCycle, TransServerOnCha, TransServerCycle2, TransServerOnCha2, TransClientCycle, TransClientOnCha:
		default:
			return EncodeAddNotificationResp(ErrDeviceTransNotSupp, 0), ErrDeviceTransNotSupp
		}
		cycle := time.Duration(cycle100ns) * 100 * time.Nanosecond
		if cycle <= 0 {
			cycle = 500 * time.Millisecond
		} else if cycle < 50*time.Millisecond {
			cycle = 50 * time.Millisecond
		}
		maxDelay := time.Duration(maxDelay100ns) * 100 * time.Nanosecond
		s.mu.Lock()
		if len(s.subs) >= 1024 {
			s.mu.Unlock()
			return EncodeAddNotificationResp(ErrDeviceNoMoreHdls, 0), ErrDeviceNoMoreHdls
		}
		if _, code := s.readAreaLocked(ig, ioff, ln); code != ErrNoError {
			s.mu.Unlock()
			return EncodeAddNotificationResp(code, 0), code
		}
		s.nextSubHdl++
		hdl := s.nextSubHdl
		s.subs[hdl] = &serverSub{
			handle:      hdl,
			session:     sess,
			srcNetID:    hdr.SourceNetID,
			srcPort:     hdr.SourcePort,
			tgtNetID:    s.localNetID,
			tgtPort:     s.cfg.LocalPort,
			indexGroup:  ig,
			indexOffset: ioff,
			length:      ln,
			transMode:   tm,
			maxDelay:    maxDelay,
			cycle:       cycle,
			forcePush:   true,
			createdAt:   time.Now().Format("15:04:05"),
		}
		s.mu.Unlock()
		s.wakeNotify()
		s.emitSnapshot(false)
		return EncodeAddNotificationResp(ErrNoError, hdl), ErrNoError

	case CmdDelDeviceNotification:
		if len(payload) < 4 {
			return EncodeResultResp(ErrDeviceInvalidSize), ErrDeviceInvalidSize
		}
		hdl := binary.LittleEndian.Uint32(payload[0:4])
		s.mu.Lock()
		if _, ok := s.subs[hdl]; !ok {
			s.mu.Unlock()
			return EncodeResultResp(ErrDeviceNotifyHndInvalid), ErrDeviceNotifyHndInvalid
		}
		delete(s.subs, hdl)
		s.mu.Unlock()
		s.emitSnapshot(false)
		return EncodeResultResp(ErrNoError), ErrNoError

	case CmdReadWrite:
		return s.handleReadWrite(payload)

	default:
		return EncodeResultResp(ErrUnknownCmdID), ErrUnknownCmdID
	}
}

func (s *Server) handleReadWrite(payload []byte) ([]byte, uint32) {
	if len(payload) < 16 {
		return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
	}
	ig := binary.LittleEndian.Uint32(payload[0:4])
	ioff := binary.LittleEndian.Uint32(payload[4:8])
	readLen := binary.LittleEndian.Uint32(payload[8:12])
	writeLen := binary.LittleEndian.Uint32(payload[12:16])
	if int(16+writeLen) > len(payload) {
		return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
	}
	wdata := payload[16 : 16+writeLen]

	switch ig {
	case GrpSymHndByName:
		name := strings.TrimRight(string(wdata), "\x00 ")
		s.mu.Lock()
		idx, ok := s.symIndex[strings.ToLower(name)]
		if !ok {
			s.mu.Unlock()
			return EncodeReadResp(ErrDeviceSymbolNotFound, nil), ErrDeviceSymbolNotFound
		}
		canonical := s.symbols[idx].Name
		var existing uint32
		for h, n := range s.handles {
			if strings.EqualFold(n, canonical) {
				existing = h
				break
			}
		}
		if existing == 0 {
			s.nextHandle++
			existing = s.nextHandle
			s.handles[existing] = canonical
		}
		s.mu.Unlock()
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], existing)
		s.emitSnapshotThrottled()
		return EncodeReadResp(ErrNoError, buf[:]), ErrNoError

	case GrpSymValByName:
		name := strings.TrimRight(string(wdata), "\x00 ")
		s.mu.RLock()
		idx, ok := s.symIndex[strings.ToLower(name)]
		if !ok {
			s.mu.RUnlock()
			return EncodeReadResp(ErrDeviceSymbolNotFound, nil), ErrDeviceSymbolNotFound
		}
		sym := s.symbols[idx]
		sz := sym.Size
		if readLen > 0 {
			sz = readLen
		}
		data, code := s.readAreaLocked(sym.IndexGroup, sym.IndexOffset, sz)
		s.mu.RUnlock()
		if code != ErrNoError {
			return EncodeReadResp(code, nil), code
		}
		return EncodeReadResp(ErrNoError, data), ErrNoError

	case GrpSymInfoByName:
		name := strings.TrimRight(string(wdata), "\x00 ")
		s.mu.RLock()
		idx, ok := s.symIndex[strings.ToLower(name)]
		if !ok {
			s.mu.RUnlock()
			return EncodeReadResp(ErrDeviceSymbolNotFound, nil), ErrDeviceSymbolNotFound
		}
		sym := s.symbols[idx]
		s.mu.RUnlock()
		var buf [12]byte
		binary.LittleEndian.PutUint32(buf[0:4], sym.IndexGroup)
		binary.LittleEndian.PutUint32(buf[4:8], sym.IndexOffset)
		binary.LittleEndian.PutUint32(buf[8:12], sym.Size)
		return EncodeReadResp(ErrNoError, buf[:]), ErrNoError

	case GrpSymInfoByNameEx:
		name := strings.TrimRight(string(wdata), "\x00 ")
		s.mu.RLock()
		idx, ok := s.symIndex[strings.ToLower(name)]
		if !ok {
			s.mu.RUnlock()
			return EncodeReadResp(ErrDeviceSymbolNotFound, nil), ErrDeviceSymbolNotFound
		}
		entry := encodeSymbolEntry(s.symbols[idx])
		s.mu.RUnlock()
		return EncodeReadResp(ErrNoError, entry), ErrNoError

	case GrpSymValByHnd:
		s.mu.Lock()
		changed := false
		if len(wdata) > 0 {
			if !s.cfg.AllowWrite {
				s.mu.Unlock()
				return EncodeReadResp(ErrDeviceInvalidAccess, nil), ErrDeviceInvalidAccess
			}
			var wcode uint32
			changed, wcode = s.writeAreaLocked(GrpSymValByHnd, ioff, wdata, false)
			if wcode != ErrNoError {
				s.mu.Unlock()
				return EncodeReadResp(wcode, nil), wcode
			}
		}
		var rdata []byte
		if readLen > 0 {
			var rcode uint32
			rdata, rcode = s.readAreaLocked(GrpSymValByHnd, ioff, readLen)
			if rcode != ErrNoError {
				s.mu.Unlock()
				return EncodeReadResp(rcode, nil), rcode
			}
		}
		s.mu.Unlock()
		if changed {
			s.wakeNotify()
			s.emitSnapshotThrottled()
		}
		return EncodeReadResp(ErrNoError, rdata), ErrNoError

	case GrpSumUpRead:
		return s.handleSumUpRead(ioff, wdata, false)

	case GrpSumUpReadEx2:
		return s.handleSumUpRead(ioff, wdata, true)

	case GrpSumUpWrite:
		return s.handleSumUpWrite(ioff, wdata)

	case GrpSumUpReadWrite:
		return s.handleSumUpReadWrite(ioff, wdata)

	default:
		// Generic ReadWrite against area.
		s.mu.Lock()
		changed := false
		if len(wdata) > 0 {
			if !s.cfg.AllowWrite {
				s.mu.Unlock()
				return EncodeReadResp(ErrDeviceInvalidAccess, nil), ErrDeviceInvalidAccess
			}
			var wcode uint32
			changed, wcode = s.writeAreaLocked(ig, ioff, wdata, false)
			if wcode != ErrNoError {
				s.mu.Unlock()
				return EncodeReadResp(wcode, nil), wcode
			}
		}
		var rdata []byte
		if readLen > 0 {
			var rcode uint32
			rdata, rcode = s.readAreaLocked(ig, ioff, readLen)
			if rcode != ErrNoError {
				s.mu.Unlock()
				return EncodeReadResp(rcode, nil), rcode
			}
		}
		s.mu.Unlock()
		if changed {
			s.wakeNotify()
			s.emitSnapshotThrottled()
		}
		return EncodeReadResp(ErrNoError, rdata), ErrNoError
	}
}

func (s *Server) handleSumUpRead(count uint32, wdata []byte, ex2 bool) ([]byte, uint32) {
	includeResults := count != 0
	if count == 0 {
		count = uint32(len(wdata) / 12)
	}
	if int(count)*12 > len(wdata) || count > 256 {
		return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
	}
	var hdrBuf bytes.Buffer
	var dataBuf bytes.Buffer
	s.mu.RLock()
	for i := uint32(0); i < count; i++ {
		off := int(i) * 12
		ig := binary.LittleEndian.Uint32(wdata[off : off+4])
		ioff := binary.LittleEndian.Uint32(wdata[off+4 : off+8])
		ln := binary.LittleEndian.Uint32(wdata[off+8 : off+12])
		d, code := s.readAreaLocked(ig, ioff, ln)
		if includeResults || ex2 {
			var r [4]byte
			binary.LittleEndian.PutUint32(r[:], code)
			hdrBuf.Write(r[:])
			if ex2 {
				binary.LittleEndian.PutUint32(r[:], uint32(len(d)))
				hdrBuf.Write(r[:])
			}
		}
		if code == ErrNoError {
			dataBuf.Write(d)
		} else if !ex2 && includeResults {
			dataBuf.Write(make([]byte, ln))
		}
	}
	s.mu.RUnlock()
	out := append(hdrBuf.Bytes(), dataBuf.Bytes()...)
	return EncodeReadResp(ErrNoError, out), ErrNoError
}

func (s *Server) handleSumUpWrite(count uint32, wdata []byte) ([]byte, uint32) {
	if int(count)*12 > len(wdata) || count > 256 {
		return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
	}
	dataOff := int(count) * 12
	var resBuf bytes.Buffer
	anyChanged := false
	s.mu.Lock()
	allow := s.cfg.AllowWrite
	for i := uint32(0); i < count; i++ {
		off := int(i) * 12
		ig := binary.LittleEndian.Uint32(wdata[off : off+4])
		ioff := binary.LittleEndian.Uint32(wdata[off+4 : off+8])
		ln := binary.LittleEndian.Uint32(wdata[off+8 : off+12])
		var code uint32
		if !allow {
			code = ErrDeviceInvalidAccess
		} else if dataOff+int(ln) > len(wdata) {
			code = ErrDeviceInvalidSize
		} else {
			ch, wc := s.writeAreaLocked(ig, ioff, wdata[dataOff:dataOff+int(ln)], false)
			dataOff += int(ln)
			code = wc
			if ch {
				anyChanged = true
			}
		}
		var r [4]byte
		binary.LittleEndian.PutUint32(r[:], code)
		resBuf.Write(r[:])
	}
	s.mu.Unlock()
	if anyChanged {
		s.wakeNotify()
		s.emitSnapshotThrottled()
	}
	return EncodeReadResp(ErrNoError, resBuf.Bytes()), ErrNoError
}

func (s *Server) handleSumUpReadWrite(count uint32, wdata []byte) ([]byte, uint32) {
	if int(count)*16 > len(wdata) || count > 256 {
		return EncodeReadResp(ErrDeviceInvalidSize, nil), ErrDeviceInvalidSize
	}
	dataOff := int(count) * 16
	var hdrBuf bytes.Buffer
	var dataBuf bytes.Buffer
	anyChanged := false
	s.mu.Lock()
	allow := s.cfg.AllowWrite
	for i := uint32(0); i < count; i++ {
		off := int(i) * 16
		ig := binary.LittleEndian.Uint32(wdata[off : off+4])
		ioff := binary.LittleEndian.Uint32(wdata[off+4 : off+8])
		rlen := binary.LittleEndian.Uint32(wdata[off+8 : off+12])
		wlen := binary.LittleEndian.Uint32(wdata[off+12 : off+16])
		var code uint32 = ErrNoError
		var rdata []byte
		if dataOff+int(wlen) > len(wdata) {
			code = ErrDeviceInvalidSize
		} else {
			wd := wdata[dataOff : dataOff+int(wlen)]
			dataOff += int(wlen)
			if wlen > 0 {
				if !allow {
					code = ErrDeviceInvalidAccess
				} else {
					ch, wc := s.writeAreaLocked(ig, ioff, wd, false)
					code = wc
					if ch {
						anyChanged = true
					}
				}
			}
			if code == ErrNoError && rlen > 0 {
				rdata, code = s.readAreaLocked(ig, ioff, rlen)
			}
		}
		var pair [8]byte
		binary.LittleEndian.PutUint32(pair[0:4], code)
		binary.LittleEndian.PutUint32(pair[4:8], uint32(len(rdata)))
		hdrBuf.Write(pair[:])
		if len(rdata) > 0 {
			dataBuf.Write(rdata)
		}
	}
	s.mu.Unlock()
	if anyChanged {
		s.wakeNotify()
		s.emitSnapshotThrottled()
	}
	out := append(hdrBuf.Bytes(), dataBuf.Bytes()...)
	return EncodeReadResp(ErrNoError, out), ErrNoError
}

func (s *Server) readAreaLocked(ig, ioff, ln uint32) ([]byte, uint32) {
	switch ig {
	case GrpSymValByHnd:
		name, ok := s.handles[ioff]
		if !ok {
			return nil, ErrDeviceInvalidOffset
		}
		idx, ok := s.symIndex[strings.ToLower(name)]
		if !ok {
			return nil, ErrDeviceSymbolVerInvalid
		}
		sym := s.symbols[idx]
		if ln == 0 {
			ln = sym.Size
		}
		return s.readAreaLocked(sym.IndexGroup, sym.IndexOffset, ln)

	case GrpIOImageRWIB:
		return readBytesSlice(s.inputs, ioff, ln)
	case GrpIOImageRWIX:
		return readBitsSlice(s.inputs, ioff, ln)
	case GrpIOImageRISize:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(len(s.inputs)))
		return b[:], ErrNoError

	case GrpIOImageRWOB:
		return readBytesSlice(s.outputs, ioff, ln)
	case GrpIOImageRWOX:
		return readBitsSlice(s.outputs, ioff, ln)
	case GrpIOImageROSize:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(len(s.outputs)))
		return b[:], ErrNoError

	case GrpMBytes:
		return readBytesSlice(s.merkers, ioff, ln)
	case GrpMBits, GrpMXCompat:
		return readBitsSlice(s.merkers, ioff, ln)

	case GrpSymUploadInfo:
		stream := s.encodeSymbolTableLocked()
		var b [8]byte
		binary.LittleEndian.PutUint32(b[0:4], uint32(len(s.symbols)))
		binary.LittleEndian.PutUint32(b[4:8], uint32(len(stream)))
		if ln > 0 && int(ln) < len(b) {
			return b[:ln], ErrNoError
		}
		return b[:], ErrNoError

	case GrpSymUpload:
		stream := s.encodeSymbolTableLocked()
		if int(ioff) > len(stream) {
			return nil, ErrDeviceInvalidOffset
		}
		end := len(stream)
		if ln > 0 && int(ioff)+int(ln) < end {
			end = int(ioff) + int(ln)
		}
		out := make([]byte, end-int(ioff))
		copy(out, stream[ioff:end])
		return out, ErrNoError

	case GrpDeviceData:
		var b [4]byte
		if ioff == OffsDevDataAdsState {
			binary.LittleEndian.PutUint16(b[0:2], s.adsState)
			binary.LittleEndian.PutUint16(b[2:4], s.deviceState)
		} else if ioff == OffsDevDataDevState {
			binary.LittleEndian.PutUint16(b[0:2], s.deviceState)
		} else {
			return nil, ErrDeviceInvalidOffset
		}
		if ln > 0 && int(ln) <= len(b) {
			return b[:ln], ErrNoError
		}
		return b[:2], ErrNoError

	default:
		return nil, ErrDeviceInvalidGrp
	}
}

func (s *Server) writeAreaLocked(ig, ioff uint32, data []byte, bypassRO bool) (bool, uint32) {
	switch ig {
	case GrpSymValByHnd:
		name, ok := s.handles[ioff]
		if !ok {
			return false, ErrDeviceInvalidOffset
		}
		idx, ok := s.symIndex[strings.ToLower(name)]
		if !ok {
			return false, ErrDeviceSymbolVerInvalid
		}
		sym := s.symbols[idx]
		if sym.ReadOnly && !bypassRO {
			return false, ErrDeviceInvalidAccess
		}
		return s.writeAreaLocked(sym.IndexGroup, sym.IndexOffset, data, bypassRO)

	case GrpIOImageRWIB:
		return writeBytesSlice(s.inputs, ioff, data)
	case GrpIOImageRWIX:
		return writeBitsSlice(s.inputs, ioff, data)
	case GrpIOImageRWOB:
		return writeBytesSlice(s.outputs, ioff, data)
	case GrpIOImageRWOX:
		return writeBitsSlice(s.outputs, ioff, data)
	case GrpMBytes:
		return writeBytesSlice(s.merkers, ioff, data)
	case GrpMBits, GrpMXCompat:
		return writeBitsSlice(s.merkers, ioff, data)
	default:
		return false, ErrDeviceInvalidGrp
	}
}

func readBytesSlice(mem []byte, off, ln uint32) ([]byte, uint32) {
	if uint64(off)+uint64(ln) > uint64(len(mem)) {
		return nil, ErrDeviceInvalidOffset
	}
	out := make([]byte, ln)
	copy(out, mem[off:off+ln])
	return out, ErrNoError
}

func writeBytesSlice(mem []byte, off uint32, data []byte) (bool, uint32) {
	if uint64(off)+uint64(len(data)) > uint64(len(mem)) {
		return false, ErrDeviceInvalidOffset
	}
	changed := !bytes.Equal(mem[off:off+uint32(len(data))], data)
	copy(mem[off:], data)
	return changed, ErrNoError
}

func readBitsSlice(mem []byte, bitOff, ln uint32) ([]byte, uint32) {
	totalBits := uint64(len(mem)) * 8
	if uint64(bitOff)+uint64(ln) > totalBits {
		return nil, ErrDeviceInvalidOffset
	}
	out := make([]byte, ln)
	for i := uint32(0); i < ln; i++ {
		bpos := bitOff + i
		if (mem[bpos/8] & (1 << (bpos % 8))) != 0 {
			out[i] = 1
		}
	}
	return out, ErrNoError
}

func writeBitsSlice(mem []byte, bitOff uint32, data []byte) (bool, uint32) {
	totalBits := uint64(len(mem)) * 8
	if uint64(bitOff)+uint64(len(data)) > totalBits {
		return false, ErrDeviceInvalidOffset
	}
	changed := false
	for i, v := range data {
		bpos := bitOff + uint32(i)
		bi, bit := bpos/8, byte(1<<(bpos%8))
		oldSet := (mem[bi] & bit) != 0
		newSet := v != 0
		if oldSet != newSet {
			changed = true
		}
		if newSet {
			mem[bi] |= bit
		} else {
			mem[bi] &^= bit
		}
	}
	return changed, ErrNoError
}

func encodeSymbolEntry(sym SymbolConfig) []byte {
	name := sym.Name
	typeName := NormalizeDataType(sym.DataType)
	comment := sym.Comment
	total := 30 + len(name) + 1 + len(typeName) + 1 + len(comment) + 1
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(total))
	binary.LittleEndian.PutUint32(buf[4:8], sym.IndexGroup)
	binary.LittleEndian.PutUint32(buf[8:12], sym.IndexOffset)
	binary.LittleEndian.PutUint32(buf[12:16], sym.Size)
	binary.LittleEndian.PutUint32(buf[16:20], DataTypeCode(sym.DataType))
	var flags uint32
	if sym.ReadOnly {
		flags |= SymFlagReadOnly
	}
	if sym.IndexGroup == GrpMBits || sym.IndexGroup == GrpMXCompat || sym.IndexGroup == GrpIOImageRWIX || sym.IndexGroup == GrpIOImageRWOX {
		flags |= SymFlagBitValue
	}
	binary.LittleEndian.PutUint32(buf[20:24], flags)
	binary.LittleEndian.PutUint16(buf[24:26], uint16(len(name)))
	binary.LittleEndian.PutUint16(buf[26:28], uint16(len(typeName)))
	binary.LittleEndian.PutUint16(buf[28:30], uint16(len(comment)))
	off := 30
	copy(buf[off:], name)
	off += len(name) + 1
	copy(buf[off:], typeName)
	off += len(typeName) + 1
	copy(buf[off:], comment)
	return buf
}

func (s *Server) encodeSymbolTableLocked() []byte {
	var buf bytes.Buffer
	for _, sym := range s.symbols {
		buf.Write(encodeSymbolEntry(sym))
	}
	return buf.Bytes()
}

func (s *Server) wakeNotify() {
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *Server) notifyLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-s.notifyCh:
			s.flushNotifications(time.Now())
		case now := <-ticker.C:
			s.flushNotifications(now)
		}
	}
}

func (s *Server) flushNotifications(now time.Time) {
	type pendingPush struct {
		sess    *adsSession
		srcNet  NetID
		srcPort uint16
		tgtNet  NetID
		tgtPort uint16
		samples []NotificationSample
	}
	groups := make(map[*adsSession]*pendingPush)

	s.mu.Lock()
	for _, sub := range s.subs {
		isOnChange := sub.transMode == TransServerOnCha || sub.transMode == TransServerOnCha2 || sub.transMode == TransClientOnCha
		due := false
		if sub.forcePush || !sub.sentOnce {
			due = true
		} else if isOnChange {
			if now.Sub(sub.lastCheck) >= sub.cycle {
				due = true
			}
		} else {
			if now.Sub(sub.lastSent) >= sub.cycle {
				due = true
			}
		}
		if !due {
			continue
		}
		sub.lastCheck = now
		data, code := s.readAreaLocked(sub.indexGroup, sub.indexOffset, sub.length)
		if code != ErrNoError {
			continue
		}
		if isOnChange && sub.sentOnce && !sub.forcePush && bytes.Equal(sub.lastData, data) {
			continue
		}
		sub.forcePush = false
		sub.sentOnce = true
		sub.lastSent = now
		sub.lastData = append([]byte(nil), data...)
		sub.sentCount++
		g := groups[sub.session]
		if g == nil {
			g = &pendingPush{
				sess:    sub.session,
				srcNet:  sub.srcNetID,
				srcPort: sub.srcPort,
				tgtNet:  sub.tgtNetID,
				tgtPort: sub.tgtPort,
			}
			groups[sub.session] = g
		}
		g.samples = append(g.samples, NotificationSample{Handle: sub.handle, Data: data})
	}
	s.mu.Unlock()

	if len(groups) == 0 {
		return
	}
	ft := FileTimeNow()
	for _, g := range groups {
		payload := EncodeDeviceNotification([]NotificationStamp{{Timestamp: ft, Samples: g.samples}})
		hdr := AMSHeader{
			TargetNetID: g.srcNet,
			TargetPort:  g.srcPort,
			SourceNetID: g.tgtNet,
			SourcePort:  g.tgtPort,
			CommandID:   CmdDeviceNotification,
			StateFlags:  StateFlagsRequest,
			ErrorCode:   ErrNoError,
			InvokeID:    0,
		}
		frame := EncodeAMSTCPFrame(hdr, payload)
		if err := g.sess.writeFrame(frame); err != nil {
			continue
		}
		s.notifSent.Add(uint64(len(g.samples)))
		s.gov.IncTx(len(frame))
		s.gov.TouchConn(g.sess.id, 0, len(frame), false)
		s.logFrame(core.DirTX, g.sess.remoteAddr, "DEVNOTE", fmt.Sprintf("DeviceNotification (%d samples)", len(g.samples)), frame, false)
	}
}

func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			gcfg := s.gov.GetConfig()
			if len(gcfg.SimRules) == 0 {
				continue
			}
			anyChanged := false
			anyPush := false
			for _, rule := range gcfg.SimRules {
				if !rule.Enabled || rule.Target == "" {
					continue
				}
				interval := time.Duration(rule.IntervalMs) * time.Millisecond
				if interval < 200*time.Millisecond {
					interval = 200 * time.Millisecond
				}
				s.mu.Lock()
				last := s.simLastRun[rule.ID]
				if !last.IsZero() && now.Sub(last) < interval {
					s.mu.Unlock()
					continue
				}
				s.simLastRun[rule.ID] = now
				tick := s.simTicks[rule.ID] + 1
				s.simTicks[rule.ID] = tick
				changed := s.applySimRuleLocked(rule, tick)
				s.mu.Unlock()
				if changed {
					anyChanged = true
					if rule.AutoPush {
						anyPush = true
					}
				}
			}
			if anyChanged {
				if anyPush {
					s.wakeNotify()
				}
				s.emitSnapshotThrottled()
			}
		}
	}
}

func (s *Server) applySimRuleLocked(rule core.SimRule, tick uint64) bool {
	target := strings.TrimSpace(rule.Target)
	// First check symbol name match.
	if idx, ok := s.symIndex[strings.ToLower(target)]; ok {
		sym := s.symbols[idx]
		curRaw, code := s.readAreaLocked(sym.IndexGroup, sym.IndexOffset, sym.Size)
		if code != ErrNoError {
			return false
		}
		curVal := ParseFloatValue(sym.DataType, curRaw)
		nextVal := core.EvalSimValue(rule, curVal, tick)
		newRaw := EncodeFloatValue(sym.DataType, nextVal, sym.Size)
		ch, wc := s.writeAreaLocked(sym.IndexGroup, sym.IndexOffset, newRaw, true)
		return ch && wc == ErrNoError
	}
	// Fallback: "IGrp:Offset" or "M:8", "I:0", "Q:0", "MX:0".
	ig, ioff, dt, ok := parseSimTarget(target)
	if !ok {
		return false
	}
	sz := DataTypeSize(dt)
	curRaw, code := s.readAreaLocked(ig, ioff, sz)
	if code != ErrNoError {
		return false
	}
	nextVal := core.EvalSimValue(rule, ParseFloatValue(dt, curRaw), tick)
	newRaw := EncodeFloatValue(dt, nextVal, sz)
	ch, wc := s.writeAreaLocked(ig, ioff, newRaw, true)
	return ch && wc == ErrNoError
}

func parseSimTarget(t string) (uint32, uint32, string, bool) {
	parts := strings.Split(t, ":")
	if len(parts) < 2 {
		return 0, 0, "", false
	}
	area := strings.ToUpper(strings.TrimSpace(parts[0]))
	off, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 32)
	if err != nil {
		return 0, 0, "", false
	}
	dt := "REAL"
	if len(parts) >= 3 {
		dt = NormalizeDataType(parts[2])
	}
	switch area {
	case "I", "IB", "0XF020":
		return GrpIOImageRWIB, uint32(off), dt, true
	case "Q", "OB", "0XF030":
		return GrpIOImageRWOB, uint32(off), dt, true
	case "M", "MB", "0X4020":
		return GrpMBytes, uint32(off), dt, true
	case "MX", "0X4040", "0X4021":
		return GrpMXCompat, uint32(off), "BOOL", true
	default:
		ig, gerr := ParseUint32Auto(parts[0])
		if gerr != nil {
			return 0, 0, "", false
		}
		return ig, uint32(off), dt, true
	}
}

func (s *Server) buildResponseFrame(req AMSHeader, errCode uint32, payload []byte) []byte {
	s.mu.RLock()
	srcNet := s.localNetID
	srcPort := s.cfg.LocalPort
	s.mu.RUnlock()
	if !req.TargetNetID.IsZero() && !s.cfg.StrictNetID {
		srcNet = req.TargetNetID
	}
	if req.TargetPort != 0 && !s.cfg.StrictNetID {
		srcPort = req.TargetPort
	}
	hdr := AMSHeader{
		TargetNetID: req.SourceNetID,
		TargetPort:  req.SourcePort,
		SourceNetID: srcNet,
		SourcePort:  srcPort,
		CommandID:   req.CommandID,
		StateFlags:  StateFlagsResponse,
		ErrorCode:   errCode,
		InvokeID:    req.InvokeID,
	}
	return EncodeAMSTCPFrame(hdr, payload)
}

func (s *Server) sendADSResponse(sess *adsSession, req AMSHeader, errCode uint32, payload []byte, isErr bool) {
	frame := s.buildResponseFrame(req, errCode, payload)
	if err := sess.writeFrame(frame); err != nil {
		s.gov.IncError()
		return
	}
	s.gov.IncTx(len(frame))
	if isErr {
		s.gov.IncError()
	}
	s.gov.TouchConn(sess.id, 0, len(frame), isErr)
	summary := fmt.Sprintf("%s Res=%s(0x%04X)", CmdName(req.CommandID), ErrorCodeName(errCode), errCode)
	s.logFrame(core.DirTX, sess.remoteAddr, cmdFC(req.CommandID, true), summary, frame, isErr)
}

func (s *Server) sleepInterruptible(d time.Duration) bool {
	if d <= 0 {
		return true
	}
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-stopCh:
		return false
	}
}

func (s *Server) SetADSState(stateStr string, devState uint16) error {
	st, err := ParseADSState(stateStr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	old := s.adsState
	s.adsState = st
	s.deviceState = devState
	s.cfg.AdsState = StateName(st)
	s.cfg.DeviceState = devState
	s.mu.Unlock()
	s.logSys("STATE", "", fmt.Sprintf(core.Tr("手动切换 ADS 状态: %s → %s", "Manually switched ADS state: %s → %s"), StateName(old), StateName(st)), false)
	s.emitSnapshot(false)
	return nil
}

func (s *Server) SetSymbolValue(name, value string) error {
	s.mu.Lock()
	idx, ok := s.symIndex[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到符号 %q", "Symbol %q not found"), name)
	}
	sym := s.symbols[idx]
	raw, err := EncodeTypedValue(sym.DataType, value, sym.Size)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	changed, code := s.writeAreaLocked(sym.IndexGroup, sym.IndexOffset, raw, true)
	s.mu.Unlock()
	if code != ErrNoError {
		return fmt.Errorf(core.Tr("写入符号失败: %s (0x%04X)", "Failed to write symbol: %s (0x%04X)"), ErrorCodeName(code), code)
	}
	if changed {
		s.wakeNotify()
	}
	s.emitSnapshot(false)
	return nil
}

func (s *Server) AddOrUpdateSymbol(sym SymbolConfig) error {
	sym.Name = strings.TrimSpace(sym.Name)
	if sym.Name == "" {
		return errors.New(core.Tr("符号名不能为空", "Symbol name cannot be empty"))
	}
	sym.DataType = NormalizeDataType(sym.DataType)
	if sym.IndexGroup == 0 {
		sym.IndexGroup = GrpMBytes
	}
	if sym.Size == 0 {
		sym.Size = DataTypeSize(sym.DataType)
	}
	s.mu.Lock()
	key := strings.ToLower(sym.Name)
	if idx, ok := s.symIndex[key]; ok {
		s.symbols[idx] = sym
	} else {
		s.symIndex[key] = len(s.symbols)
		s.symbols = append(s.symbols, sym)
	}
	// Keep cfg.Symbols aligned for persistence.
	s.cfg.Symbols = append([]SymbolConfig(nil), s.symbols...)
	if sym.InitValue != "" {
		if raw, err := EncodeTypedValue(sym.DataType, sym.InitValue, sym.Size); err == nil {
			_, _ = s.writeAreaLocked(sym.IndexGroup, sym.IndexOffset, raw, true)
		}
	}
	s.mu.Unlock()
	s.wakeNotify()
	s.emitSnapshot(false)
	return nil
}

func (s *Server) DeleteSymbol(name string) error {
	key := strings.ToLower(strings.TrimSpace(name))
	s.mu.Lock()
	idx, ok := s.symIndex[key]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到符号 %q", "Symbol %q not found"), name)
	}
	s.symbols = append(s.symbols[:idx], s.symbols[idx+1:]...)
	s.symIndex = make(map[string]int, len(s.symbols))
	for i, sym := range s.symbols {
		s.symIndex[strings.ToLower(sym.Name)] = i
	}
	for h, n := range s.handles {
		if strings.EqualFold(n, name) {
			delete(s.handles, h)
		}
	}
	s.cfg.Symbols = append([]SymbolConfig(nil), s.symbols...)
	s.mu.Unlock()
	s.emitSnapshot(false)
	return nil
}

func (s *Server) ReadMemory(ig, off, length uint32) (map[string]any, error) {
	if length == 0 || length > 512 {
		length = 64
	}
	s.mu.RLock()
	data, code := s.readAreaLocked(ig, off, length)
	s.mu.RUnlock()
	if code != ErrNoError {
		return nil, fmt.Errorf("%s (0x%04X)", ErrorCodeName(code), code)
	}
	return map[string]any{
		"indexGroup":    ig,
		"indexGroupHex": fmt.Sprintf("0x%04X", ig),
		"offset":        off,
		"length":        len(data),
		"hex":           core.FormatHexBytes(data),
		"bytes":         toIntSlice(data),
	}, nil
}

func (s *Server) WriteMemory(ig, off uint32, hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("写入数据不能为空", "Write data cannot be empty"))
	}
	s.mu.Lock()
	changed, code := s.writeAreaLocked(ig, off, raw, true)
	s.mu.Unlock()
	if code != ErrNoError {
		return fmt.Errorf("%s (0x%04X)", ErrorCodeName(code), code)
	}
	if changed {
		s.wakeNotify()
	}
	s.emitSnapshot(false)
	return nil
}

func toIntSlice(b []byte) []int {
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.notifSent.Store(0)
	s.emitSnapshot(false)
}

func (s *Server) DisconnectConn(id string) error {
	err := s.gov.DisconnectConn(id)
	s.emitSnapshot(false)
	return err
}

func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	cfg.Symbols = append([]SymbolConfig(nil), s.symbols...)
	cfg.Governance = s.gov.GetConfig()

	handleCounts := make(map[string]int)
	for _, n := range s.handles {
		handleCounts[strings.ToLower(n)]++
	}
	syms := make([]SymbolSnapshot, 0, len(s.symbols))
	for _, sym := range s.symbols {
		raw, _ := s.readAreaLocked(sym.IndexGroup, sym.IndexOffset, sym.Size)
		syms = append(syms, SymbolSnapshot{
			Name:        sym.Name,
			DataType:    sym.DataType,
			IndexGroup:  sym.IndexGroup,
			IndexGrpHex: fmt.Sprintf("0x%04X", sym.IndexGroup),
			IndexOffset: sym.IndexOffset,
			Size:        sym.Size,
			Value:       DecodeTypedValue(sym.DataType, raw),
			RawHex:      core.FormatHexBytes(raw),
			ReadOnly:    sym.ReadOnly,
			Comment:     sym.Comment,
			HandleCount: handleCounts[strings.ToLower(sym.Name)],
		})
	}
	subs := make([]SubSnapshot, 0, len(s.subs))
	for _, sub := range s.subs {
		subs = append(subs, SubSnapshot{
			Handle:      sub.handle,
			RemoteAddr:  sub.session.remoteAddr,
			IndexGroup:  sub.indexGroup,
			IndexGrpHex: fmt.Sprintf("0x%04X", sub.indexGroup),
			IndexOffset: sub.indexOffset,
			Length:      sub.length,
			TransMode:   TransModeName(sub.transMode),
			CycleMs:     sub.cycle.Milliseconds(),
			SentCount:   sub.sentCount,
			CreatedAt:   sub.createdAt,
		})
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].Handle < subs[j].Handle })
	stats := ServerStats{
		ServerGovStats:    gst,
		AdsState:          StateName(s.adsState),
		AdsStateCode:      s.adsState,
		DeviceState:       s.deviceState,
		SymbolCount:       len(s.symbols),
		ActiveHandles:     len(s.handles),
		ActiveSubs:        len(s.subs),
		NotificationsSent: s.notifSent.Load(),
	}
	listenAddr := s.listenAddr
	running := s.running
	s.mu.RUnlock()

	return map[string]any{
		"running":       running,
		"listenAddr":    listenAddr,
		"config":        cfg,
		"stats":         stats,
		"conns":         conns,
		"symbols":       syms,
		"subscriptions": subs,
	}
}

func (s *Server) emitSnapshotThrottled() {
	now := time.Now().UnixMilli()
	prev := s.emitAt.Load()
	if now-prev < 200 {
		return
	}
	if s.emitAt.CompareAndSwap(prev, now) {
		s.emitSnapshot(false)
	}
}

func (s *Server) emitSnapshot(_ bool) {
	if s.host != nil {
		s.host.Emit("beckhoff-ads:server_data", s.SnapshotMap())
	}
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

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, frame []byte, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(frame),
		Fields:    DescribeFrameFields(frame),
		IsError:   isErr,
	})
}
