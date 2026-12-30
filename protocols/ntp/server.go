package ntp

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	conn        *net.UDPConn
	stopCh      chan struct{}
	bcastWakeCh chan struct{}
	wg          sync.WaitGroup
	lastEmitAt  atomic.Int64

	clientReqCnt  atomic.Uint64
	symActiveCnt  atomic.Uint64
	broadcastCnt  atomic.Uint64
	kodSentCnt    atomic.Uint64
	badPacketCnt  atomic.Uint64
	ignoredReqCnt atomic.Uint64
	lastRefTime   atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		bcastWakeCh: make(chan struct{}, 1),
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
	select {
	case s.bcastWakeCh <- struct{}{}:
	default:
	}
	s.emitData(true)
}

func (s *Server) ApplyClock(u ClockUpdate) {
	s.mu.Lock()
	cfg := s.cfg
	if u.TimeOffsetMs != nil {
		cfg.TimeOffsetMs = *u.TimeOffsetMs
	}
	if u.Stratum != nil {
		cfg.Stratum = *u.Stratum
	}
	if u.LeapIndicator != nil {
		cfg.LeapIndicator = *u.LeapIndicator
	}
	if u.RefID != nil {
		cfg.RefID = *u.RefID
	}
	if u.Poll != nil {
		cfg.Poll = *u.Poll
	}
	if u.Precision != nil {
		cfg.Precision = *u.Precision
	}
	if u.RootDelayMs != nil {
		cfg.RootDelayMs = *u.RootDelayMs
	}
	if u.RootDispersionMs != nil {
		cfg.RootDispersionMs = *u.RootDispersionMs
	}
	if u.KoDEnabled != nil {
		cfg.KoDEnabled = *u.KoDEnabled
	}
	if u.KoDCode != nil {
		cfg.KoDCode = *u.KoDCode
	}
	cfg.normalize()
	s.cfg = cfg
	s.mu.Unlock()

	s.logSys("CLOCK", fmt.Sprintf(core.Tr("实时更新时钟参数: offset=%+dms stratum=%d LI=%d refId=%s kod=%v(%s)", "Live-updated clock params: offset=%+dms stratum=%d LI=%d refId=%s kod=%v(%s)"),
		cfg.TimeOffsetMs, cfg.Stratum, cfg.LeapIndicator, cfg.RefID, cfg.KoDEnabled, cfg.KoDCode), false)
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

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn != nil {
		return "udp://" + s.conn.LocalAddr().String()
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) serverNow(offsetMs int64) time.Time {
	return time.Now().UTC().Add(time.Duration(offsetMs) * time.Millisecond)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("NTP 服务端已在运行", "NTP server is already running"))
	}
	s.mu.Unlock()

	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("NTP UDP 监听 %s 失败: %v", "NTP UDP listen on %s failed: %v"), addr.String(), err), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.conn = conn
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.lastRefTime.Store(TimeToNTP(s.serverNow(cfg.TimeOffsetMs)))
	s.wg.Add(2)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("NTP 服务启动: udp://%s (VN=%d, Stratum=%d, RefID=%s, offset=%+dms, KoD=%v/%s, broadcast=%v)", "NTP server started: udp://%s (VN=%d, Stratum=%d, RefID=%s, offset=%+dms, KoD=%v/%s, broadcast=%v)"),
		conn.LocalAddr().String(), cfg.Version, cfg.Stratum, cfg.RefID, cfg.TimeOffsetMs, cfg.KoDEnabled, cfg.KoDCode, cfg.BroadcastEnabled), false)

	go s.serveLoop(conn, stopCh)
	go s.broadcastLoop(conn, stopCh)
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
	stopCh := s.stopCh
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("NTP 服务已停止", "NTP server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.clientReqCnt.Store(0)
	s.symActiveCnt.Store(0)
	s.broadcastCnt.Store(0)
	s.kodSentCnt.Store(0)
	s.badPacketCnt.Store(0)
	s.ignoredReqCnt.Store(0)
	s.emitData(true)
}

func (s *Server) serveLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		cfg := s.GetConfig()
		rxTime := s.serverNow(cfg.TimeOffsetMs)
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()

		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logFrame(core.DirRX, peer, raw)

		req, derr := DecodePacket(raw)
		if derr != nil {
			s.gov.IncError()
			s.badPacketCnt.Add(1)
			s.gov.TouchPeer(peer, 0, 0, true)
			s.emitData(false)
			continue
		}

		opName := "OTHER"
		var replyMode uint8
		switch req.Mode {
		case ModeClient:
			opName = "CLIENT"
			replyMode = ModeServer
			s.clientReqCnt.Add(1)
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("NTPv%d Client", req.Version))
		case ModeSymmetricActive:
			opName = "SYM_ACTIVE"
			replyMode = ModeSymmetricPassive
			s.symActiveCnt.Add(1)
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("NTPv%d SymActive", req.Version))
		case ModeBroadcast:
			opName = "BROADCAST"
			s.ignoredReqCnt.Add(1)
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("NTPv%d Broadcast", req.Version))
			s.emitData(false)
			continue
		default:
			s.ignoredReqCnt.Add(1)
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("NTPv%d %s", req.Version, ModeShortName(req.Mode)))
			s.emitData(false)
			continue
		}

		if s.gov.IsOpDisabled(opName) {
			s.gov.IncDropped()
			s.emitData(false)
			continue
		}

		if d := s.gov.ResponseDelay(); d > 0 {
			if !sleepCancelable(d, stopCh) {
				return
			}
		}

		if fo, hit := s.gov.MatchFault(opName, peer); hit {
			switch fo.Action {
			case core.FaultDrop:
				s.gov.IncDropped()
				s.emitData(false)
				continue
			case core.FaultDelay:
				if !sleepCancelable(fo.Delay, stopCh) {
					return
				}
			case core.FaultErrorCode:
				kod := normalizeKoDCode(fo.ErrorCode)
				resp := s.buildKoD(req, replyMode, kod, cfg)
				rawResp, _ := resp.Encode()
				s.kodSentCnt.Add(1)
				s.txPacket(conn, raddr, rawResp, true)
				continue
			case core.FaultCorruptChecksum:
				// Flip byte 31 (within Origin Timestamp T1) so clients catch anti-spoof mismatch.
				resp := s.buildNormalReply(req, replyMode, rxTime, cfg)
				rawResp, _ := resp.Encode()
				bad := core.ApplyFrameFault(core.FaultCorruptChecksum, rawResp, 31)
				s.txPacket(conn, raddr, bad, true)
				continue
			case core.FaultTruncate:
				resp := s.buildNormalReply(req, replyMode, rxTime, cfg)
				rawResp, _ := resp.Encode()
				bad := core.ApplyFrameFault(core.FaultTruncate, rawResp)
				s.txPacket(conn, raddr, bad, true)
				continue
			}
		}

		var resp Packet
		isKoD := false
		if cfg.KoDEnabled || cfg.Stratum == StratumKoD {
			resp = s.buildKoD(req, replyMode, cfg.KoDCode, cfg)
			s.kodSentCnt.Add(1)
			isKoD = true
		} else {
			resp = s.buildNormalReply(req, replyMode, rxTime, cfg)
		}
		rawResp, eerr := resp.Encode()
		if eerr != nil {
			s.gov.IncError()
			continue
		}
		s.txPacket(conn, raddr, rawResp, isKoD)
	}
}

func (s *Server) buildNormalReply(req Packet, replyMode uint8, rxTime time.Time, cfg ServerConfig) Packet {
	vn := req.Version
	if vn < 1 || vn > 4 {
		vn = cfg.Version
	}
	txTime := s.serverNow(cfg.TimeOffsetMs)
	refTS := TimeToNTP(txTime)
	s.lastRefTime.Store(refTS)
	return Packet{
		Leap:           cfg.LeapIndicator,
		Version:        vn,
		Mode:           replyMode,
		Stratum:        cfg.Stratum,
		Poll:           req.Poll,
		Precision:      cfg.Precision,
		RootDelay:      MsToShortSigned(cfg.RootDelayMs),
		RootDispersion: MsToShortUnsigned(cfg.RootDispersionMs),
		RefID:          EncodeRefID(cfg.Stratum, cfg.RefID),
		RefTS:          refTS,
		OriginTS:       req.TransmitTS,
		ReceiveTS:      TimeToNTP(rxTime),
		TransmitTS:     TimeToNTP(txTime),
	}
}

func (s *Server) buildKoD(req Packet, replyMode uint8, code string, cfg ServerConfig) Packet {
	vn := req.Version
	if vn < 1 || vn > 4 {
		vn = cfg.Version
	}
	// RFC 5905 §7.4: Stratum 0, RefID = ASCII kiss code, ReceiveTS/TransmitTS undefined (zeroed).
	return Packet{
		Leap:           LIAlarm,
		Version:        vn,
		Mode:           replyMode,
		Stratum:        StratumKoD,
		Poll:           req.Poll,
		Precision:      cfg.Precision,
		RootDelay:      0,
		RootDispersion: 0,
		RefID:          EncodeRefID(StratumKoD, code),
		RefTS:          0,
		OriginTS:       req.TransmitTS,
		ReceiveTS:      0,
		TransmitTS:     0,
	}
}

func (s *Server) broadcastLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		cfg := s.GetConfig()
		interval := time.Duration(cfg.BroadcastIntervalMs) * time.Millisecond
		if interval < 200*time.Millisecond {
			interval = 200 * time.Millisecond
		}
		timer := time.NewTimer(interval)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-s.bcastWakeCh:
			timer.Stop()
			continue
		case <-timer.C:
		}
		cfg = s.GetConfig()
		if !cfg.BroadcastEnabled || s.gov.IsOpDisabled("BROADCAST") {
			continue
		}
		dst, err := net.ResolveUDPAddr("udp", strings.TrimSpace(cfg.BroadcastAddr))
		if err != nil {
			s.gov.IncError()
			s.logSys("ERROR", core.Tr("广播目标地址无效: ", "Invalid broadcast target address: ")+err.Error(), true)
			continue
		}
		now := s.serverNow(cfg.TimeOffsetMs)
		refTS := TimeToNTP(now)
		s.lastRefTime.Store(refTS)
		pkt := Packet{
			Leap:           cfg.LeapIndicator,
			Version:        cfg.Version,
			Mode:           ModeBroadcast,
			Stratum:        cfg.Stratum,
			Poll:           cfg.Poll,
			Precision:      cfg.Precision,
			RootDelay:      MsToShortSigned(cfg.RootDelayMs),
			RootDispersion: MsToShortUnsigned(cfg.RootDispersionMs),
			RefID:          EncodeRefID(cfg.Stratum, cfg.RefID),
			RefTS:          refTS,
			OriginTS:       0,
			ReceiveTS:      0,
			TransmitTS:     refTS,
		}
		raw, eerr := pkt.Encode()
		if eerr != nil {
			s.gov.IncError()
			continue
		}
		if _, werr := conn.WriteToUDP(raw, dst); werr != nil {
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("NTP 广播发送至 %s 失败: %v", "Failed to send NTP broadcast to %s: %v"), dst.String(), werr), true)
			continue
		}
		s.broadcastCnt.Add(1)
		s.gov.IncTx(len(raw))
		s.gov.TouchPeer(dst.String(), 0, len(raw), false)
		s.gov.SetPeerIdentity(dst.String(), "Broadcast Dst")
		s.logFrame(core.DirTX, dst.String(), raw)
		s.emitData(false)
	}
}

func (s *Server) txPacket(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte, isErr bool) {
	if _, err := conn.WriteToUDP(raw, raddr); err != nil {
		s.gov.IncError()
		return
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchPeer(raddr.String(), 0, len(raw), isErr)
	s.logFrame(core.DirTX, raddr.String(), raw)
	s.emitData(false)
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeNTPPacket(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	hexLimit := raw
	if len(hexLimit) > 128 {
		hexLimit = raw[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(hexLimit)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	cfg := s.GetConfig()
	simNow := s.serverNow(cfg.TimeOffsetMs)
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"conns":      conns,
		"clock": map[string]any{
			"serverTimeUtc": simNow.Format(time.RFC3339Nano),
			"hostTimeUtc":   time.Now().UTC().Format(time.RFC3339Nano),
			"timeOffsetMs":  cfg.TimeOffsetMs,
			"stratum":       cfg.Stratum,
			"leapIndicator": cfg.LeapIndicator,
			"refId":         DecodeRefID(cfg.Stratum, EncodeRefID(cfg.Stratum, cfg.RefID)),
			"kodEnabled":    cfg.KoDEnabled,
			"kodCode":       cfg.KoDCode,
		},
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"clientReqs":    s.clientReqCnt.Load(),
			"symActiveReqs": s.symActiveCnt.Load(),
			"broadcastSent": s.broadcastCnt.Load(),
			"kodSent":       s.kodSentCnt.Load(),
			"badPackets":    s.badPacketCnt.Load(),
			"ignoredReqs":   s.ignoredReqCnt.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 200 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("ntp:data", s.SnapshotMap())
}

func sleepCancelable(d time.Duration, stopCh <-chan struct{}) bool {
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
