package iccp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/mms"
)

type iccpServerConn struct {
	id         string
	numID      uint64
	conn       net.Conn
	remoteAddr string
	remoteIP   string
	writeMu    sync.Mutex
	doneCh     chan struct{}

	mu         sync.Mutex
	state      string // "tcp" | "tls" | "cotp" | "associated"
	apTitle    string
	aeQual     int
	blt        *BilateralTable
	tlsFP      string
	tlsSubject string
	tpduSize   int
	maxPDUSize int
	localRef   uint16
	remoteRef  uint16
	acseCtxID  uint8
	mmsCtxID   uint8
	calledSSEL []byte
	calledPSEL []byte
}

func (sc *iccpServerConn) writeFrames(frames [][]byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for _, f := range frames {
		if _, err := sc.conn.Write(f); err != nil {
			return err
		}
	}
	return nil
}

func (sc *iccpServerConn) sendSessionData(presPayload []byte) error {
	sc.mu.Lock()
	tpdu := sc.tpduSize
	sc.mu.Unlock()
	frames, err := mms.EncodeCOTPDataFrames(mms.EncodeSessionDT(presPayload), tpdu)
	if err != nil {
		return err
	}
	return sc.writeFrames(frames)
}

func (sc *iccpServerConn) sendMMSData(mmsPDU []byte) error {
	sc.mu.Lock()
	ctxID := sc.mmsCtxID
	sc.mu.Unlock()
	return sc.sendSessionData(mms.EncodePresData(ctxID, mmsPDU))
}

func (sc *iccpServerConn) close() {
	_ = sc.conn.Close()
}

// Server implements an IEC 60870-6 (ICCP / TASE.2) server with Blocks 1/2/4/5, BLT, and optional TLS/mTLS.
type Server struct {
	host  core.Host
	store *ICCPStore
	gov   *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	certPaths  CertBundlePaths
	stopCh     chan struct{}
	conns      map[string]*iccpServerConn
	nextConnID uint64
	wg         sync.WaitGroup

	totalReports  atomic.Uint64
	totalControls atomic.Uint64
	totalIM       atomic.Uint64
	lastEmitAt    atomic.Int64
	simTick       atomic.Uint64
	rngMu         sync.Mutex
	rng           *rand.Rand
}

func NewServer(host core.Host, store *ICCPStore) *Server {
	cfg := DefaultServerConfig()
	if store == nil {
		store = NewICCPStore()
	}
	return &Server{
		host:  host,
		store: store,
		gov:   core.NewServerGov(cfg.Governance),
		cfg:   cfg,
		conns: make(map[string]*iccpServerConn),
		rng:   rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (s *Server) Store() *ICCPStore { return s.store }

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.PinnedFingerprints = append([]string(nil), s.cfg.PinnedFingerprints...)
	cp.EnabledBlocks = append([]int(nil), s.cfg.EnabledBlocks...)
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
		cfg.TLSMode = s.cfg.TLSMode
		cfg.TLSPort = s.cfg.TLSPort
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

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalReports.Store(0)
	s.totalControls.Store(0)
	s.totalIM.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("ICCP 服务端已在运行", "ICCP server is already running"))
	}
	s.mu.Unlock()

	port := cfg.effectivePort()
	rawAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))

	var ln net.Listener
	var certPaths CertBundlePaths
	var err error
	scheme := "tcp"
	if cfg.TLSMode != TLSModeOff {
		tcfg, paths, terr := buildServerTLSConfig(cfg)
		if terr != nil {
			s.logSys("ERROR", core.Tr("初始化 ICCP TLS 证书失败: ", "Failed to initialize ICCP TLS certs: ")+terr.Error(), true)
			return terr
		}
		certPaths = paths
		ln, err = tls.Listen("tcp", rawAddr, tcfg)
		scheme = cfg.TLSMode
	} else {
		ln, err = net.Listen("tcp", rawAddr)
	}
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("监听 %s 失败: %v", "Failed to listen on %s: %v"), rawAddr, err), true)
		return err
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.listenAddr = scheme + "://" + ln.Addr().String()
	s.certPaths = certPaths
	s.stopCh = stopCh
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(3)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("ICCP 服务端已启动: %s (Blocks=%v)", "ICCP server started: %s (Blocks=%v)"), s.listenAddr, cfg.EnabledBlocks), false)
	go s.acceptLoop(ln, stopCh)
	go s.dstsLoop(stopCh)
	go s.simLoop(stopCh)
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
	stopCh := s.stopCh
	conns := make([]*iccpServerConn, 0, len(s.conns))
	for _, sc := range s.conns {
		conns = append(conns, sc)
	}
	s.conns = make(map[string]*iccpServerConn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, sc := range conns {
		sc.close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("ICCP 服务端已停止", "ICCP server stopped"), false)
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
			s.mu.Lock()
			wasRunning := s.running
			s.running = false
			s.mu.Unlock()
			if wasRunning && s.host != nil {
				s.host.NotifyStopped(core.Tr("监听异常: ", "Listener error: ") + err.Error())
			}
			return
		}

		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		cfg := s.cfg
		s.nextConnID++
		cid := fmt.Sprintf("iccp-%d", s.nextConnID)
		ipHost, _, _ := net.SplitHostPort(remote)
		state := "tcp"
		if cfg.TLSMode != TLSModeOff {
			state = "tls"
		}
		sc := &iccpServerConn{
			id:         cid,
			numID:      s.nextConnID,
			conn:       conn,
			remoteAddr: remote,
			remoteIP:   ipHost,
			doneCh:     make(chan struct{}),
			state:      state,
			tpduSize:   cfg.TPDUSize,
			maxPDUSize: cfg.MaxPDUSize,
			localRef:   uint16(s.nextConnID),
			acseCtxID:  1,
			mmsCtxID:   3,
			calledSSEL: []byte{0x00, 0x01},
			calledPSEL: []byte{0x00, 0x00, 0x00, 0x01},
		}
		s.conns[cid] = sc
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(cid, remote, state, sc.close)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), remote, cid), false)
		s.emitData(false)
		go s.serveConn(sc, stopCh)
	}
}

func (s *Server) serveConn(sc *iccpServerConn, stopCh <-chan struct{}) {
	defer func() {
		close(sc.doneCh)
		sc.close()
		s.store.ReleaseConn(sc.id)
		s.gov.UnregisterConn(sc.id)
		s.mu.Lock()
		if cur, ok := s.conns[sc.id]; ok && cur == sc {
			delete(s.conns, sc.id)
		}
		s.mu.Unlock()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), sc.remoteAddr, sc.id), false)
		s.emitData(false)
		s.wg.Done()
	}()

	// Complete TLS handshake eagerly so client cert fingerprint can be inspected for mTLS pinning/BLT.
	if tc, ok := sc.conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			s.gov.IncRejected()
			s.logSys("REJECT", fmt.Sprintf(core.Tr("TLS 握手失败 (%s): %v", "TLS handshake failed (%s): %v"), sc.remoteAddr, err), true)
			return
		}
		_ = tc.SetDeadline(time.Time{})
		cs := tc.ConnectionState()
		if len(cs.PeerCertificates) > 0 {
			fp := certFingerprintSHA256(cs.PeerCertificates[0].Raw)
			subj := cs.PeerCertificates[0].Subject.CommonName
			cfg := s.GetConfig()
			if !isFingerprintAllowed(fp, cfg.PinnedFingerprints) {
				s.gov.IncRejected()
				s.logSys("REJECT", fmt.Sprintf(core.Tr("客户端证书指纹未在白名单: %s (%s)", "Client cert fingerprint not pinned: %s (%s)"), subj, fp[:16]), true)
				return
			}
			sc.mu.Lock()
			sc.tlsFP = fp
			sc.tlsSubject = subj
			sc.mu.Unlock()
		}
	}

	var reasm []byte
	for {
		cotpBytes, rawTPKT, err := mms.ReadTPKT(sc.conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.gov.IncError()
				s.logSys("ERROR", fmt.Sprintf(core.Tr("读取异常 (%s): %v", "Read error (%s): %v"), sc.remoteAddr, err), true)
			}
			return
		}
		s.gov.IncRx(len(rawTPKT))
		s.gov.TouchConn(sc.id, len(rawTPKT), 0, false)

		pkt, err := ParseCOTPExt(cotpBytes)
		if err != nil {
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("COTP 解析失败 (%s): %v", "COTP decode failed (%s): %v"), sc.remoteAddr, err), true)
			return
		}

		switch pkt.Code {
		case mms.COTPCodeCR:
			sum, fields := DescribeCOTPExt(rawTPKT, pkt)
			s.logFrame(core.DirRX, sc.remoteAddr, "CR", nil, sum, rawTPKT, fields, false)
			cfg := s.GetConfig()
			negTPDU := pkt.TPDUSize
			if cfg.TPDUSize < negTPDU {
				negTPDU = cfg.TPDUSize
			}
			localTSAP, _ := mms.ParseHexString(cfg.LocalTSAP)
			if len(pkt.CalledSel) > 0 {
				localTSAP = pkt.CalledSel
			}
			sc.mu.Lock()
			sc.remoteRef = pkt.SrcRef
			sc.tpduSize = negTPDU
			sc.state = "cotp"
			sc.mu.Unlock()
			ccFrame, err := mms.EncodeCOTPConnect(mms.COTPCodeCC, pkt.SrcRef, sc.localRef, negTPDU, pkt.CallingSel, localTSAP)
			if err != nil {
				return
			}
			if err := sc.writeFrames([][]byte{ccFrame}); err != nil {
				return
			}
			s.gov.IncTx(len(ccFrame))
			s.gov.TouchConn(sc.id, 0, len(ccFrame), false)
			ccPkt, _ := ParseCOTPExt(ccFrame[4:])
			ccSum, ccFields := DescribeCOTPExt(ccFrame, ccPkt)
			s.logFrame(core.DirTX, sc.remoteAddr, "CC", nil, ccSum, ccFrame, ccFields, false)

		case mms.COTPCodeDR, COTPCodeER:
			sum, fields := DescribeCOTPExt(rawTPKT, pkt)
			s.logFrame(core.DirRX, sc.remoteAddr, "DR", nil, sum, rawTPKT, fields, pkt.Code == COTPCodeER)
			return

		case mms.COTPCodeDT:
			reasm = append(reasm, pkt.Payload...)
			if len(reasm) > 2*1024*1024 {
				s.gov.IncError()
				s.logSys("ERROR", core.Tr("COTP 重组缓冲区超出 2MB", "COTP reassembly exceeded 2MB"), true)
				return
			}
			if !pkt.EOT {
				continue
			}
			spduBytes := reasm
			reasm = nil
			if !s.handleSession(sc, spduBytes, stopCh) {
				return
			}
		}
	}
}

func (s *Server) handleSession(sc *iccpServerConn, data []byte, stopCh <-chan struct{}) bool {
	spdu, err := ParseSessionExt(data)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("Session 解析失败 (%s): %v", "Session decode failed (%s): %v"), sc.remoteAddr, err), true)
		return false
	}
	cfg := s.GetConfig()

	switch spdu.Code {
	case mms.SPDUConnect:
		presInfo, ok, _, err := ParsePresConnectExt(spdu.UserData)
		if err != nil || !ok {
			s.gov.IncError()
			return false
		}
		acse, err := ParseACSEExt(presInfo.UserData)
		if err != nil || acse.Tag != mms.ACSEAARQ {
			s.gov.IncError()
			return false
		}
		// Redact password in RawHex before logging!
		safeRaw := RedactAARQPasswordBytes(presInfo.UserData)
		s.logICCP(core.DirRX, sc.remoteAddr, acse.MMSUserData, safeRaw, "TPKT+COTP+Sess(CN)+Pres(CP)+ACSE(AARQ)+MMS", &acse)

		sendReject := func(reason string) bool {
			s.gov.IncRejected()
			s.logSys("REJECT", reason, true)
			errPDU := mms.EncodeContext(mms.PDUInitiateError, true, mms.EncodeContext(0, true, mms.EncodeContext(mms.ErrClassAppRef, false, mms.EncodeInt(0))))
			aare := EncodeAAREExt(1, 1, cfg.LocalAPTitle, cfg.LocalAEQual, presInfo.MMSCtxID, errPDU)
			cpa := mms.EncodePresCPA(presInfo.CalledPSEL, presInfo.ACSECtxID, aare)
			ac := mms.EncodeSessionAC(spdu.CalledSSEL, cpa)
			frames, _ := mms.EncodeCOTPDataFrames(ac, sc.tpduSize)
			_ = sc.writeFrames(frames)
			s.logICCP(core.DirTX, sc.remoteAddr, errPDU, aare, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE-REJECT)+MMS", nil)
			return false
		}

		if cfg.AuthEnabled {
			if !acse.HasAuth || !HasOIDAuthPass(acse.AuthMechOID) || acse.Password != cfg.AuthPassword {
				return sendReject(fmt.Sprintf(core.Tr("ACSE 密码认证失败 (%s)", "ACSE password auth failed (%s)"), sc.remoteAddr))
			}
		}

		sc.mu.Lock()
		fp := sc.tlsFP
		sc.mu.Unlock()
		blt := s.store.MatchBLT(acse.CallingAPTitle, int(acse.CallingAEQual), acse.HasCallingAE, fp, sc.remoteIP)
		if blt == nil {
			return sendReject(fmt.Sprintf(core.Tr("未匹配双边表 BLT (APTitle=%s, %s)", "No matching BLT (APTitle=%s, %s)"), acse.CallingAPTitle, sc.remoteAddr))
		}

		initReq := mms.DefaultInitiateParams(cfg.MaxPDUSize)
		if tlv, _, err := mms.DecodeTLV(acse.MMSUserData); err == nil && tlv.Match(mms.ClassContext, mms.PDUInitiateRequest) {
			initReq, _ = mms.ParseInitiatePDU(tlv)
		}
		neg := mms.DefaultInitiateParams(cfg.MaxPDUSize)
		if initReq.LocalDetail > 0 && initReq.LocalDetail < neg.LocalDetail {
			neg.LocalDetail = initReq.LocalDetail
		}
		if initReq.MaxOutstandingCall > 0 && initReq.MaxOutstandingCall < neg.MaxOutstandingCall {
			neg.MaxOutstandingCall = initReq.MaxOutstandingCall
		}
		if int64(cfg.MaxOutstanding) < neg.MaxOutstandingCall {
			neg.MaxOutstandingCall = int64(cfg.MaxOutstanding)
		}
		neg.MaxOutstandingCalled = neg.MaxOutstandingCall
		initRsp := mms.EncodeInitiatePDU(true, neg)

		sc.mu.Lock()
		sc.acseCtxID = presInfo.ACSECtxID
		sc.mmsCtxID = presInfo.MMSCtxID
		sc.calledSSEL = spdu.CalledSSEL
		sc.calledPSEL = presInfo.CalledPSEL
		sc.apTitle = acse.CallingAPTitle
		sc.aeQual = int(acse.CallingAEQual)
		sc.blt = blt
		sc.maxPDUSize = int(neg.LocalDetail)
		sc.state = "associated"
		tpdu := sc.tpduSize
		sc.mu.Unlock()

		s.gov.SetConnIdentity(sc.id, fmt.Sprintf("%s (%s)", blt.ID, acse.CallingAPTitle))
		aare := EncodeAAREExt(0, 0, cfg.LocalAPTitle, cfg.LocalAEQual, presInfo.MMSCtxID, initRsp)
		cpa := mms.EncodePresCPA(presInfo.CalledPSEL, presInfo.ACSECtxID, aare)
		ac := mms.EncodeSessionAC(spdu.CalledSSEL, cpa)
		frames, err := mms.EncodeCOTPDataFrames(ac, tpdu)
		if err != nil {
			return false
		}
		if err := sc.writeFrames(frames); err != nil {
			return false
		}
		aareParsed, _ := ParseACSEExt(aare)
		s.gov.IncTx(len(ac))
		s.gov.TouchConn(sc.id, 0, len(ac), false)
		s.logICCP(core.DirTX, sc.remoteAddr, initRsp, aare, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE)+MMS", &aareParsed)
		s.emitData(false)
		return true

	case mms.SPDUFinish:
		rlre := mms.EncodeRLRE()
		pres := mms.EncodePresData(sc.acseCtxID, rlre)
		dn := mms.EncodeSessionSimple(mms.SPDUDisconnect, pres)
		frames, _ := mms.EncodeCOTPDataFrames(dn, sc.tpduSize)
		_ = sc.writeFrames(frames)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("正常释放 ICCP 关联 (%s)", "Released ICCP association (%s)"), sc.remoteAddr), false)
		return false

	case mms.SPDUAbort, SPDUNotFinish, SPDURefuse, SPDUAbortAcc:
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("收到 Session 控制中止 (0x%02X, %s)", "Received Session abort/control (0x%02X, %s)"), spdu.Code, sc.remoteAddr), true)
		return false

	case mms.SPDUData:
		ctxID, payload, err := mms.ParsePresData(spdu.UserData)
		if err != nil {
			s.gov.IncError()
			return false
		}
		if ctxID == sc.acseCtxID {
			if acse, err := ParseACSEExt(payload); err == nil && acse.Tag == mms.ACSERLRQ {
				_ = sc.sendSessionData(mms.EncodePresData(sc.acseCtxID, mms.EncodeRLRE()))
			}
			return false
		}
		return s.handleMMSPDU(sc, payload, stopCh)
	}
	return true
}

func (s *Server) handleMMSPDU(sc *iccpServerConn, mmsPDU []byte, stopCh <-chan struct{}) bool {
	cfg := s.GetConfig()
	s.logICCP(core.DirRX, sc.remoteAddr, mmsPDU, mmsPDU, "TPKT+COTP+Sess(DT)+Pres+MMS", nil)

	if delay := s.gov.ResponseDelay(); delay > 0 {
		t := time.NewTimer(delay)
		select {
		case <-t.C:
		case <-stopCh:
			t.Stop()
			return false
		}
	}

	tlv, _, err := mms.DecodeTLV(mmsPDU)
	if err != nil {
		s.gov.IncError()
		return false
	}

	if tlv.Number == mms.PDUConcludeRequest {
		rsp := mms.EncodeConcludeResponse()
		_ = sc.sendMMSData(rsp)
		s.gov.IncTx(len(rsp))
		s.logICCP(core.DirTX, sc.remoteAddr, rsp, rsp, "TPKT+COTP+Sess(DT)+Pres+MMS", nil)
		return true
	}

	// Bidirectional support: accept client-pushed Block 4 InformationReport!
	if tlv.Number == mms.PDUUnconfirmed {
		if ir, derr := mms.DecodeInformationReport(tlv); derr == nil {
			s.handleIncomingIM(sc, ir, cfg)
		}
		return true
	}

	if tlv.Number != mms.PDUConfirmedRequest {
		return true
	}

	dec, err := mms.DecodeConfirmedPDU(tlv)
	if err != nil {
		s.gov.IncError()
		return true
	}

	opName := strings.ToUpper(mms.ServiceName(dec.ServiceTag))
	if s.gov.IsOpDisabled(opName) {
		rsp := mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 0, "service disabled by server")
		s.sendResp(sc, rsp, true)
		return true
	}
	if fo, hit := s.gov.MatchFault(opName, sc.remoteIP); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return true
		case core.FaultDisconnect:
			return false
		case core.FaultDelay:
			if fo.Delay > 0 {
				time.Sleep(fo.Delay)
			}
		case core.FaultErrorCode:
			code, _ := strconv.ParseInt(fo.ErrorCode, 10, 64)
			rsp := mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, code, fo.Note)
			s.sendResp(sc, rsp, true)
			return true
		}
	}

	sc.mu.Lock()
	blt := sc.blt
	sc.mu.Unlock()

	var rsp []byte
	var isErr bool
	var evToSend *EventNotificationMsg

	switch dec.ServiceTag {
	case mms.SvcStatus:
		rsp = mms.EncodeStatusRsp(dec.InvokeID, 0, 0)

	case mms.SvcIdentify:
		id := s.store.Identify()
		rsp = mms.EncodeIdentifyRsp(dec.InvokeID, id.VendorName, id.ModelName, id.Revision)

	case mms.SvcGetNameList:
		cls, scope, dom, ca, derr := DecodeGetNameListReqExt(dec.ServiceTLV)
		if derr != nil {
			rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, derr.Error()), true
		} else {
			names, more := s.store.GetNameList(blt, cls, scope, dom, ca, cfg.GetNameListPage, cfg.compat())
			rsp = mms.EncodeGetNameListRsp(dec.InvokeID, names, more)
		}

	case mms.SvcRead:
		rsp, isErr = s.handleRead(sc, blt, dec, cfg)

	case mms.SvcWrite:
		rsp, evToSend, isErr = s.handleWrite(sc, blt, dec, cfg)

	case mms.SvcGetVariableAccessAttributes:
		rsp, isErr = s.handleGetVarAttrs(blt, dec, cfg)

	case mms.SvcDefineNamedVariableList:
		ln, mems, derr := CheckDefineNVLNoAltAccess(dec.ServiceTLV)
		if derr != nil {
			rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassDefinition, 5, derr.Error()), true
		} else {
			cls, code, msg := s.store.DefineDataSet(blt, ln, mems)
			if code >= 0 {
				rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, cls, code, msg), true
			} else {
				rsp = mms.EncodeDefineNamedVarListRsp(dec.InvokeID)
				s.emitData(false)
			}
		}

	case mms.SvcGetNamedVariableListAttributes:
		onTLV, _, derr := mms.DecodeTLV(dec.ServiceTLV.Value)
		if derr != nil {
			rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, derr.Error()), true
		} else if on, derr := mms.DecodeObjectName(onTLV); derr != nil {
			rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassDefinition, 1, derr.Error()), true
		} else {
			ds, code := s.store.GetDataSet(blt, on)
			if code >= 0 {
				rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassAccess, code, mms.DataAccessErrorName(code)), true
			} else {
				rsp = mms.EncodeGetNamedVarListAttrsRsp(dec.InvokeID, ds.Deletable, ds.Members)
			}
		}

	case mms.SvcDeleteNamedVariableList:
		rsp, isErr = s.handleDeleteDataSet(blt, dec)

	default:
		rsp, isErr = mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 0, fmt.Sprintf("unsupported service %d", dec.ServiceTag)), true
	}

	s.sendResp(sc, rsp, isErr)
	if evToSend != nil {
		evPDU := EncodeEventNotification(*evToSend)
		if err := sc.sendMMSData(evPDU); err == nil {
			s.gov.IncTx(len(evPDU))
			s.gov.TouchConn(sc.id, 0, len(evPDU), false)
			s.logICCP(core.DirTX, sc.remoteAddr, evPDU, evPDU, "TPKT+COTP+Sess(DT)+Pres+MMS(EventNotification)", nil)
		}
	}
	return true
}

func (s *Server) sendResp(sc *iccpServerConn, rsp []byte, isErr bool) {
	if isErr {
		s.gov.IncError()
		s.gov.TouchConn(sc.id, 0, 0, true)
	}
	if err := sc.sendMMSData(rsp); err != nil {
		return
	}
	s.gov.IncTx(len(rsp))
	s.gov.TouchConn(sc.id, 0, len(rsp), false)
	s.logICCP(core.DirTX, sc.remoteAddr, rsp, rsp, "TPKT+COTP+Sess(DT)+Pres+MMS", nil)
}

func (s *Server) handleRead(sc *iccpServerConn, blt *BilateralTable, dec mms.DecodedConfirmed, cfg ServerConfig) ([]byte, bool) {
	sub, err := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, err.Error()), true
	}
	specWithResult := false
	var spec mms.VariableAccessSpec
	hasSpec := false
	for _, f := range sub {
		if f.Match(mms.ClassContext, 0) {
			specWithResult = mms.DecodeBool(f.Value)
		} else if f.Match(mms.ClassContext, 1) {
			vasTLV, _, derr := mms.DecodeTLV(f.Value)
			if derr != nil {
				return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, derr.Error()), true
			}
			spec, derr = mms.DecodeVarAccessSpec(vasTLV)
			if derr != nil {
				return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassDefinition, 1, derr.Error()), true
			}
			hasSpec = true
		}
	}
	if !hasSpec {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, "missing variableAccessSpecification"), true
	}
	var results []mms.AccessResult
	if spec.IsListName {
		var code int64
		var ok bool
		results, ok, code = s.store.ReadDataSet(sc.id, blt, spec.ListName, cfg)
		if !ok {
			return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassAccess, code, mms.DataAccessErrorName(code)), true
		}
	} else {
		results = make([]mms.AccessResult, len(spec.Variables))
		for i, v := range spec.Variables {
			r, _ := s.store.ReadVariable(sc.id, blt, v, cfg)
			results[i] = r
		}
	}
	var optSpec *mms.VariableAccessSpec
	if specWithResult {
		optSpec = &spec
	}
	rsp, err := mms.EncodeReadRsp(dec.InvokeID, optSpec, results)
	if err != nil {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassResource, 0, err.Error()), true
	}
	return rsp, false
}

func (s *Server) handleWrite(sc *iccpServerConn, blt *BilateralTable, dec mms.DecodedConfirmed, cfg ServerConfig) ([]byte, *EventNotificationMsg, bool) {
	sub, err := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil || len(sub) < 2 {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, "invalid Write"), nil, true
	}
	spec, err := mms.DecodeVarAccessSpec(sub[0])
	if err != nil || spec.IsListName {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassDefinition, 1, "invalid Write target"), nil, true
	}
	dataTLVs, err := mms.DecodeAllTLVs(sub[1].Value)
	if err != nil {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, err.Error()), nil, true
	}
	results := make([]mms.WriteResult, len(spec.Variables))
	var ev *EventNotificationMsg
	changed := false
	for i, on := range spec.Variables {
		if i >= len(dataTLVs) {
			results[i] = mms.WriteResult{OK: false, ErrorCode: mms.DAEObjectAttrInconsistent}
			continue
		}
		dv, derr := mms.DecodeData(dataTLVs[i])
		if derr != nil {
			results[i] = mms.WriteResult{OK: false, ErrorCode: mms.DAETypeInconsistent}
			continue
		}
		wr, e, ch := s.store.WriteVariable(sc.id, blt, on, dv, cfg)
		results[i] = wr
		if e != nil {
			ev = e
			s.totalControls.Add(1)
		}
		if ch {
			changed = true
		}
	}
	if changed {
		s.emitData(false)
	}
	return mms.EncodeWriteRsp(dec.InvokeID, results), ev, false
}

func (s *Server) handleGetVarAttrs(blt *BilateralTable, dec mms.DecodedConfirmed, cfg ServerConfig) ([]byte, bool) {
	sub, err := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil || len(sub) == 0 {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, "invalid request"), true
	}
	onTLV, _, err := mms.DecodeTLV(sub[0].Value)
	if err != nil {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, err.Error()), true
	}
	on, err := mms.DecodeObjectName(onTLV)
	if err != nil {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassDefinition, 1, err.Error()), true
	}
	spec, code := s.store.TypeSpecForObject(blt, on, cfg.compat())
	if code >= 0 {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassAccess, code, mms.DataAccessErrorName(code)), true
	}
	return EncodeGetVarAccessAttrsRspExact(dec.InvokeID, false, spec), false
}

func (s *Server) handleDeleteDataSet(blt *BilateralTable, dec mms.DecodedConfirmed) ([]byte, bool) {
	sub, err := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, err.Error()), true
	}
	var names []mms.ObjectName
	for _, f := range sub {
		if f.Match(mms.ClassContext, 0) {
			scope := mms.DecodeInt(f.Value)
			if scope != 0 {
				return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassService, 1, "only specific(0) scopeOfDelete allowed"), true
			}
		} else if f.Match(mms.ClassContext, 1) {
			items, _ := mms.DecodeAllTLVs(f.Value)
			for _, it := range items {
				if on, derr := mms.DecodeObjectName(it); derr == nil {
					names = append(names, on)
				}
			}
		}
	}
	matched, deleted, code := s.store.DeleteDataSets(blt, names)
	if code >= 0 {
		return mms.EncodeConfirmedError(dec.InvokeID, mms.ErrClassAccess, code, mms.DataAccessErrorName(code)), true
	}
	if deleted > 0 {
		s.emitData(false)
	}
	return mms.EncodeDeleteNamedVarListRsp(dec.InvokeID, matched, deleted), false
}

func (s *Server) handleIncomingIM(sc *iccpServerConn, ir mms.DecodedInfoReport, cfg ServerConfig) {
	if ir.Spec.IsListName || len(ir.Spec.Variables) < 2 || ir.Spec.Variables[0].ItemID != VarInfoMessHeader || len(ir.Results) < 2 {
		return
	}
	hdrDV := ir.Results[0].Value
	bufDV := ir.Results[1].Value
	if hdrDV == nil || bufDV == nil {
		return
	}
	hdr, err := DecodeInfoMessHeaderDV(*hdrDV)
	if err != nil {
		return
	}
	capBytes, ok := ParseInfoBuffCapacity(ir.Spec.Variables[1].ItemID)
	raw, _ := mms.ParseHexString(bufDV.StrVal)
	valid := ok && len(raw) == capBytes && hdr.MsgSize >= 0 && int(hdr.MsgSize) <= capBytes
	rec := InfoMessageRecord{
		Direction:  "in",
		Domain:     ir.Spec.Variables[0].DomainID,
		Header:     hdr,
		BufferName: ir.Spec.Variables[1].ItemID,
		Capacity:   capBytes,
		Valid:      valid,
	}
	if cfg.ShowIMPayloadInLog {
		rec.PayloadHex = TruncStr(bufDV.StrVal, 256)
		trimmed := raw
		if hdr.MsgSize >= 0 && int(hdr.MsgSize) <= len(raw) {
			trimmed = raw[:hdr.MsgSize]
		}
		rec.PayloadText = TruncStr(string(trimmed), 256)
	} else {
		rec.PayloadText = fmt.Sprintf("<redacted %d bytes>", hdr.MsgSize)
	}
	s.store.RecordIM(rec)
	s.totalIM.Add(1)
	s.emitData(false)
}

// --- Manual & Scheduled Server Push ---

func (s *Server) SendInfoMessage(domain string, infoRef, localRef, msgID int32, capacity int, text string) (int, error) {
	if capacity <= 0 {
		capacity = 64
	}
	if capacity > 4096 {
		capacity = 4096
	}
	payload := []byte(text)
	if len(payload) > capacity {
		return 0, fmt.Errorf(core.Tr("消息长度 %d 超出缓冲区容量 %d", "Message length %d exceeds buffer capacity %d"), len(payload), capacity)
	}
	padded := make([]byte, capacity)
	copy(padded, payload)
	hdr := InfoMessHeader{InfoRef: infoRef, LocalRef: localRef, MsgID: msgID, MsgSize: int32(len(payload))}
	bufName := fmt.Sprintf("Info_Buff_%d", capacity)
	scope := "domain"
	if domain == "" {
		scope = "vmd"
	}
	spec := mms.VariableAccessSpec{
		Variables: []mms.ObjectName{
			{Scope: scope, DomainID: domain, ItemID: VarInfoMessHeader},
			{Scope: scope, DomainID: domain, ItemID: bufName},
		},
	}
	hdrDV := EncodeInfoMessHeaderDV(hdr)
	bufDV := mms.DataValue{Type: "octet-string", StrVal: mms.FormatHex(padded)}
	pdu, err := mms.EncodeUnconfirmedInfoReport(mms.EncodeVarAccessSpec(spec), []mms.AccessResult{
		{OK: true, Value: &hdrDV},
		{OK: true, Value: &bufDV},
	})
	if err != nil {
		return 0, err
	}
	cfg := s.GetConfig()
	rec := InfoMessageRecord{
		Direction:  "out",
		Domain:     domain,
		Header:     hdr,
		BufferName: bufName,
		Capacity:   capacity,
		Valid:      true,
	}
	if cfg.ShowIMPayloadInLog {
		rec.PayloadText = TruncStr(text, 256)
		rec.PayloadHex = TruncStr(mms.FormatHex(padded), 256)
	} else {
		rec.PayloadText = fmt.Sprintf("<redacted %d bytes>", len(payload))
	}
	s.store.RecordIM(rec)

	s.mu.RLock()
	targets := make([]*iccpServerConn, 0, len(s.conns))
	for _, sc := range s.conns {
		sc.mu.Lock()
		assoc := sc.state == "associated"
		sc.mu.Unlock()
		if assoc {
			targets = append(targets, sc)
		}
	}
	s.mu.RUnlock()

	sent := 0
	for _, sc := range targets {
		if err := sc.sendMMSData(pdu); err == nil {
			s.gov.IncTx(len(pdu))
			s.gov.TouchConn(sc.id, 0, len(pdu), false)
			s.totalIM.Add(1)
			s.logICCP(core.DirTX, sc.remoteAddr, pdu, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS(IM)", nil)
			sent++
		}
	}
	s.emitData(false)
	return sent, nil
}

func (s *Server) PushDataSetReport(domain, dsName string) (int, error) {
	cfg := s.GetConfig()
	dr := DueReport{
		Domain:         domain,
		TSName:         "DSTransferSet1",
		DataSetName:    mms.ObjectName{Scope: "domain", DomainID: domain, ItemID: dsName},
		ConditionsMask: DSCondOperatorRequest,
	}
	pdu, _, err := s.store.BuildReportPDU(dr, cfg)
	if err != nil {
		return 0, err
	}
	s.mu.RLock()
	targets := make([]*iccpServerConn, 0, len(s.conns))
	for _, sc := range s.conns {
		sc.mu.Lock()
		assoc := sc.state == "associated"
		sc.mu.Unlock()
		if assoc {
			targets = append(targets, sc)
		}
	}
	s.mu.RUnlock()
	sent := 0
	for _, sc := range targets {
		if err := sc.sendMMSData(pdu); err == nil {
			s.gov.IncTx(len(pdu))
			s.gov.TouchConn(sc.id, 0, len(pdu), false)
			s.totalReports.Add(1)
			s.logICCP(core.DirTX, sc.remoteAddr, pdu, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS(Report)", nil)
			sent++
		}
	}
	s.emitData(false)
	return sent, nil
}

func (s *Server) TriggerOperatorRequest(domain, tsName string) int {
	due := s.store.TriggerOperatorRequest(domain, tsName)
	return s.dispatchDueReports(due)
}

func (s *Server) SendEventNotification(domain, devName, suffix string) (int, error) {
	ev := EventNotificationMsg{
		Enrollment:      mms.ObjectName{Scope: "domain", DomainID: domain, ItemID: devName},
		Condition:       mms.ObjectName{Scope: "vmd", ItemID: devName + suffix},
		Severity:        0,
		CurrentState:    2,
		HasCurrentState: true,
	}
	if domain == "" {
		ev.Enrollment.Scope = "vmd"
	}
	pdu := EncodeEventNotification(ev)
	s.mu.RLock()
	targets := make([]*iccpServerConn, 0, len(s.conns))
	for _, sc := range s.conns {
		sc.mu.Lock()
		assoc := sc.state == "associated"
		sc.mu.Unlock()
		if assoc {
			targets = append(targets, sc)
		}
	}
	s.mu.RUnlock()
	sent := 0
	for _, sc := range targets {
		if err := sc.sendMMSData(pdu); err == nil {
			s.gov.IncTx(len(pdu))
			s.gov.TouchConn(sc.id, 0, len(pdu), false)
			s.logICCP(core.DirTX, sc.remoteAddr, pdu, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS(EventNotification)", nil)
			sent++
		}
	}
	return sent, nil
}

func (s *Server) dispatchDueReports(due []DueReport) int {
	if len(due) == 0 {
		return 0
	}
	cfg := s.GetConfig()
	sent := 0
	for _, dr := range due {
		if cfg.DropReportPct > 0 {
			s.rngMu.Lock()
			roll := s.rng.Intn(100)
			s.rngMu.Unlock()
			if roll < cfg.DropReportPct {
				s.gov.IncDropped()
				continue
			}
		}
		pdu, _, err := s.store.BuildReportPDU(dr, cfg)
		if err != nil {
			continue
		}
		s.mu.RLock()
		sc, ok := s.conns[dr.ConnID]
		s.mu.RUnlock()
		if !ok {
			continue
		}
		if err := sc.sendMMSData(pdu); err == nil {
			s.gov.IncTx(len(pdu))
			s.gov.TouchConn(sc.id, 0, len(pdu), false)
			s.totalReports.Add(1)
			s.logICCP(core.DirTX, sc.remoteAddr, pdu, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS(DSTS)", nil)
			sent++
		}
	}
	if sent > 0 {
		s.emitData(false)
	}
	return sent
}

func (s *Server) dstsLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			due := s.store.TickScheduler(now)
			s.dispatchDueReports(due)
		}
	}
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			rules := s.gov.GetConfig().SimRules
			changed := false
			for _, r := range rules {
				if !r.Enabled || r.Target == "" {
					continue
				}
				iv := time.Duration(r.IntervalMs) * time.Millisecond
				if iv < 200*time.Millisecond {
					iv = time.Second
				}
				if prev, ok := last[r.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				last[r.ID] = now
				tick := s.simTick.Add(1)
				if ok, _ := s.store.ApplySimTick(r, tick); ok {
					changed = true
				}
			}
			if changed {
				s.emitData(false)
			}
		}
	}
}

// --- Snapshot & Logging ---

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	running := s.running
	addr := s.listenAddr
	cpaths := s.certPaths
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return map[string]any{
		"running":    running,
		"listenAddr": addr,
		"certPaths":  cpaths,
		"config":     cfg,
		"stats": map[string]any{
			"startedAt":          st.StartedAt,
			"uptimeSec":          st.UptimeSec,
			"activeConns":        st.ActiveConns,
			"totalRx":            st.TotalRx,
			"totalTx":            st.TotalTx,
			"rxBytes":            st.RxBytes,
			"txBytes":            st.TxBytes,
			"totalErrors":        st.TotalErrors,
			"droppedFrames":      st.DroppedFrames,
			"rejectedConns":      st.RejectedConns,
			"faultHits":          st.FaultHits,
			"lastSummary":        st.LastSummary,
			"totalReports":       s.totalReports.Load(),
			"totalControls":      s.totalControls.Load(),
			"totalIM":            s.totalIM.Load(),
			"activeTransferSets": s.store.ActiveTransferSetCount(),
		},
		"conns": conns,
		"model": s.store.Snapshot(),
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 250 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("iccp:data", s.SnapshotMap())
}

func (s *Server) logICCP(dir core.Direction, peer string, mmsPDU, rawForHex []byte, layerNote string, acseOpt *ACSEExt) {
	if s.host == nil {
		return
	}
	cfg := s.GetConfig()
	sum, invID, fc, fields, isErr := DescribeICCP(mmsPDU, layerNote, acseOpt, cfg.ShowIMPayloadInLog, cfg.compat())
	s.gov.SetLastSummary(sum)
	var tx *uint16
	if invID != nil {
		v := uint16(*invID)
		tx = &v
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      tx,
		FC:        fc,
		Summary:   sum,
		RawHex:    mms.FormatHex(rawForHex),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc string, txID *uint16, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	s.gov.SetLastSummary(summary)
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      txID,
		FC:        fc,
		Summary:   summary,
		RawHex:    mms.FormatHex(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}
