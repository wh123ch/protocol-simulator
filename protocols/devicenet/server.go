package devicenet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"protosim/core"
	"protosim/protocols/can"
)

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	bus        *can.BusTransport
	listenAddr string
	inputBuf   []byte
	outputBuf  []byte
	ucmmConnID uint16
	dupChecks  uint64
	rejected   uint64
	simTick    uint64
	simCur     float64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host: host,
		gov:  core.NewServerGov(cfg.Governance),
		cfg:  cfg,
	}
	s.inputBuf, _ = parseHex(cfg.InputHex)
	s.outputBuf, _ = parseHex(cfg.OutputHex)
	return s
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
	s.cfg = cfg
	s.inputBuf, _ = parseHex(cfg.InputHex)
	s.outputBuf, _ = parseHex(cfg.OutputHex)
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
	s.mu.Lock()
	s.dupChecks = 0
	s.rejected = 0
	s.mu.Unlock()
}

func (s *Server) UpdateInput(inputHex string) error {
	b, err := parseHex(inputHex)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.inputBuf = b
	s.cfg.InputHex = formatHex(b)
	s.mu.Unlock()
	return nil
}

func (s *Server) SnapshotMap() map[string]any {
	gst, _ := s.gov.Snapshot(false)
	s.mu.RLock()
	la := s.listenAddr
	inH, outH := formatHex(s.inputBuf), formatHex(s.outputBuf)
	dc, rej := s.dupChecks, s.rejected
	mac, bps := s.cfg.MACID, s.cfg.CanBitrate
	s.mu.RUnlock()
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": la,
		"device": map[string]any{
			"macId":     mac,
			"bitrate":   bps,
			"inputHex":  inH,
			"outputHex": outH,
		},
		"stats": map[string]any{
			"startedAt":     gst.StartedAt,
			"uptimeSec":     gst.UptimeSec,
			"activeConns":   gst.ActiveConns,
			"totalRx":       gst.TotalRx,
			"totalTx":       gst.TotalTx,
			"rxBytes":       gst.RxBytes,
			"txBytes":       gst.TxBytes,
			"totalErrors":   gst.TotalErrors,
			"droppedFrames": gst.DroppedFrames,
			"rejectedConns": gst.RejectedConns,
			"faultHits":     gst.FaultHits,
			"lastSummary":   gst.LastSummary,
			"dupChecks":     dc,
			"rejected":      rej,
		},
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	port, err := core.OpenSerial(cfg.SerialConfig)
	if err != nil {
		return err
	}
	return s.StartWithIO(cfg, port, true)
}

func (s *Server) StartWithIO(cfg ServerConfig, rwc io.ReadWriteCloser, runDupCheck bool) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("DeviceNet 服务端已在运行", "DeviceNet server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.inputBuf, _ = parseHex(cfg.InputHex)
	s.outputBuf, _ = parseHex(cfg.OutputHex)
	s.listenAddr = fmt.Sprintf("%s (%s, MAC=%d, %dk)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.MACID, cfg.CanBitrate/1000)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.bus = can.NewBusTransport(rwc, s.onFrame, nil, s.onErr)
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: core.Tr("DeviceNet 服务端已启动: ", "DeviceNet server started: ") + s.listenAddr})
	if runDupCheck {
		go s.sendDupMACCheck(stopCh)
	}
	go s.simLoop(stopCh)
	return nil
}

func (s *Server) sendDupMACCheck(stopCh <-chan struct{}) {
	cfg := s.GetConfig()
	id := MakeGroup2ID(cfg.MACID, 7)
	f := can.Frame{ID: id, DLC: 7, Data: EncodeDupMAC(false, 0, cfg.VendorID, cfg.SerialNumber)}
	for i := 0; i < 2; i++ {
		s.sendFrame(f, "DUP_MAC")
		s.mu.Lock()
		s.dupChecks++
		s.mu.Unlock()
		if i == 0 && cfg.DupCheckDelay > 0 {
			select {
			case <-stopCh:
				return
			case <-time.After(time.Duration(cfg.DupCheckDelay) * time.Millisecond):
			}
		}
	}
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	bus := s.bus
	s.bus = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if bus != nil {
		_ = bus.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("DeviceNet 服务端已停止", "DeviceNet server stopped")})
	return nil
}

func (s *Server) sendFrame(f can.Frame, fc string) {
	s.mu.RLock()
	bus := s.bus
	bfmt := s.cfg.BodyFormat
	s.mu.RUnlock()
	if bus == nil {
		return
	}
	line, err := bus.SendFrame(f)
	if err != nil {
		return
	}
	s.gov.IncTx(len(line))
	s.host.Log(core.FrameLog{
		Direction: core.DirTX, FC: fc,
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(line, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(line, "\r"), bfmt),
	})
}

func (s *Server) onErr(rawLine string, err error) {
	s.gov.IncError()
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: "BAD", Summary: err.Error(),
		RawHex: rawLine, Fields: []core.FieldDetail{{Name: "SLCAN Error", Raw: rawLine, Value: err.Error()}}, IsError: true,
	})
}

func (s *Server) onFrame(rawLine string, f can.Frame) {
	s.gov.IncRx(len(rawLine))
	bfmt := s.GetConfig().BodyFormat
	// Strictly reject EFF / RTR / ERR per packet-devicenet.c:413-417
	if f.IsExt || f.IsRTR || f.IsErr {
		s.mu.Lock()
		s.rejected++
		s.mu.Unlock()
		s.gov.IncError()
		s.host.Log(core.FrameLog{
			Direction: core.DirRX, FC: "REJECT",
			Summary: core.Tr("DeviceNet 拒绝非 11-bit 标准数据帧 (EFF/RTR/ERR)", "DeviceNet rejected non-11-bit standard data frame (EFF/RTR/ERR)"),
			RawHex:  strings.TrimRight(rawLine, "\r"),
			Fields:  DescribeFrameFields(f, strings.TrimRight(rawLine, "\r"), bfmt),
			IsError: true,
		})
		return
	}
	p, err := ParseCANID(f.ID)
	if err != nil {
		s.mu.Lock()
		s.rejected++
		s.mu.Unlock()
		s.gov.IncError()
		s.host.Log(core.FrameLog{
			Direction: core.DirRX, FC: "BAD_ID", Summary: err.Error(),
			RawHex:  strings.TrimRight(rawLine, "\r"),
			Fields:  DescribeFrameFields(f, strings.TrimRight(rawLine, "\r"), bfmt),
			IsError: true,
		})
		return
	}
	op := fmt.Sprintf("G%d:%d", p.Group, p.MsgID)
	s.gov.SetLastSummary(p.Name)
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: op, Summary: p.Name,
		RawHex: strings.TrimRight(rawLine, "\r"),
		Fields: DescribeFrameFields(f, strings.TrimRight(rawLine, "\r"), bfmt),
	})

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		return
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if fo, hit := s.gov.MatchFault(op, ""); hit && fo.Action == core.FaultDrop {
		s.gov.IncDropped()
		return
	}

	s.mu.Lock()
	myMAC := s.cfg.MACID
	vid, ser := s.cfg.VendorID, s.cfg.SerialNumber
	s.mu.Unlock()

	switch {
	case p.Group == 2 && p.MsgID == 7 && p.MAC == myMAC && len(f.Data) >= 7 && f.Data[0]&0x80 == 0:
		// Duplicate MAC ID conflict response
		s.sendFrame(can.Frame{ID: MakeGroup2ID(myMAC, 7), DLC: 7, Data: EncodeDupMAC(true, 0, vid, ser)}, "DUP_MAC_RES")

	case p.Group == 2 && p.MsgID == 5 && p.MAC == myMAC:
		// Poll Command -> reply Group 1 Poll Response (0x3C0 | mac)
		s.mu.Lock()
		if len(f.Data) > 0 {
			s.outputBuf = append([]byte(nil), f.Data...)
			s.cfg.OutputHex = formatHex(s.outputBuf)
		}
		inCopy := append([]byte(nil), s.inputBuf...)
		s.mu.Unlock()
		s.sendFrame(can.Frame{ID: MakeGroup1ID(0x3C0, myMAC), DLC: byte(len(inCopy)), Data: inCopy}, "POLL_RES")

	case p.Group == 2 && p.MsgID == 0:
		// Bit-Strobe Command -> reply Group 1 Bit-Strobe Response (0x380 | mac)
		s.mu.RLock()
		inCopy := append([]byte(nil), s.inputBuf...)
		s.mu.RUnlock()
		s.sendFrame(can.Frame{ID: MakeGroup1ID(0x380, myMAC), DLC: byte(len(inCopy)), Data: inCopy}, "STROBE_RES")

	case p.Group == 3 && p.MsgID == 0x180 && len(f.Data) >= 2:
		// Group 3 UCMM Open/Close Explicit (0x4B / 0x4C)
		srcMAC := f.Data[0] & 0x3F
		svc := f.Data[1] & 0x7F
		if svc == SvcOpenExplicit && len(f.Data) >= 4 {
			s.mu.Lock()
			s.ucmmConnID++
			cid := s.ucmmConnID
			s.cfg.BodyFormat = f.Data[2] & 0x0F
			s.mu.Unlock()
			res := make([]byte, 6)
			res[0] = myMAC & 0x3F
			res[1] = SvcOpenExplicit | 0x80
			res[2] = f.Data[2] & 0x0F
			res[3] = 0x34 // dst/src msg IDs
			binary.LittleEndian.PutUint16(res[4:6], cid)
			s.sendFrame(can.Frame{ID: MakeGroup3ID(0x140, srcMAC), DLC: 6, Data: res}, "UCMM_OPEN_RES")
		} else if svc == SvcCloseExplicit {
			res := []byte{myMAC & 0x3F, SvcCloseExplicit | 0x80}
			s.sendFrame(can.Frame{ID: MakeGroup3ID(0x140, srcMAC), DLC: 2, Data: res}, "UCMM_CLOSE_RES")
		}

	case p.Group == 2 && (p.MsgID == 4 || p.MsgID == 6) && p.MAC == myMAC:
		if len(f.Data) >= 2 && f.Data[0]&0x80 != 0 {
			// Fragmentation ACK boundary (status code unverified in local Wireshark source)
			_, fc := DecodeFragHeader(f.Data[1])
			res := []byte{myMAC | 0x80, EncodeFragHeader(FragAck, fc), 0x00}
			s.sendFrame(can.Frame{ID: MakeGroup2ID(myMAC, 3), DLC: 3, Data: res}, "FRAG_ACK")
			return
		}
		req, err := DecodeExplicitReq(f.Data, bfmt)
		if err != nil {
			s.sendFrame(can.Frame{ID: MakeGroup2ID(myMAC, 3), DLC: 3, Data: EncodeCIPResp(myMAC, 0, CIPStatusInvalidParam, nil)}, "EXP_ERR")
			return
		}
		status, payload := s.dispatchCIP(req)
		resp := EncodeCIPResp(myMAC, req.Service, status, payload)
		if len(resp) > 8 {
			resp = resp[:8] // non-fragmented single CAN frame cap
		}
		s.sendFrame(can.Frame{ID: MakeGroup2ID(myMAC, 3), DLC: byte(len(resp)), Data: resp}, "EXP_RES")
	}
}

func (s *Server) dispatchCIP(req ExplicitReq) (byte, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Class {
	case 0x01: // Identity Object (verified packet-cip.c:5590-5628)
		if req.Service == SvcReset {
			return CIPStatusOK, nil
		}
		if req.Service == SvcGetAttrSingle && req.Instance == 1 {
			switch req.Attr {
			case 1:
				b := make([]byte, 2)
				binary.LittleEndian.PutUint16(b, s.cfg.VendorID)
				return CIPStatusOK, b
			case 2:
				b := make([]byte, 2)
				binary.LittleEndian.PutUint16(b, s.cfg.DeviceType)
				return CIPStatusOK, b
			case 3:
				b := make([]byte, 2)
				binary.LittleEndian.PutUint16(b, s.cfg.ProductCode)
				return CIPStatusOK, b
			case 4:
				return CIPStatusOK, []byte{1, 1} // Rev 1.1
			case 5:
				return CIPStatusOK, []byte{0x05, 0x00} // Owned + Configured
			case 6:
				b := make([]byte, 4)
				binary.LittleEndian.PutUint32(b, s.cfg.SerialNumber)
				return CIPStatusOK, b
			case 7:
				nm := s.cfg.ProductName
				if len(nm) > 4 {
					nm = nm[:4] // keep non-fragmented <=8B
				}
				return CIPStatusOK, append([]byte{byte(len(nm))}, nm...)
			case 8:
				return CIPStatusOK, []byte{0x03} // Operational
			}
			return CIPStatusAttrUnsup, nil
		}
		return CIPStatusSvcUnsup, nil

	case 0x02: // Message Router Object (verified packet-cip.c:5630-5644)
		if req.Service == SvcGetAttrSingle && req.Instance == 1 {
			switch req.Attr {
			case 1:
				return CIPStatusOK, []byte{0x04, 0x00, 0x01, 0x00, 0x02, 0x00} // partial list in 8B
			case 2:
				return CIPStatusOK, []byte{0x04, 0x00}
			case 3:
				return CIPStatusOK, []byte{0x01, 0x00}
			}
			return CIPStatusAttrUnsup, nil
		}
		return CIPStatusSvcUnsup, nil

	case 0x03: // DeviceNet Object (basic public-doc boundary: Attr 1 MAC ID, Attr 2 Baud)
		if req.Service == SvcGetAttrSingle && req.Instance == 1 {
			switch req.Attr {
			case 1:
				return CIPStatusOK, []byte{s.cfg.MACID}
			case 2:
				code := byte(2)
				if s.cfg.CanBitrate == 125000 {
					code = 0
				} else if s.cfg.CanBitrate == 250000 {
					code = 1
				}
				return CIPStatusOK, []byte{code}
			}
			return CIPStatusAttrUnsup, nil
		}
		if req.Service == SvcSetAttrSingle && req.Instance == 1 && req.Attr == 1 && len(req.Data) >= 1 && req.Data[0] <= 63 {
			s.cfg.MACID = req.Data[0]
			return CIPStatusOK, nil
		}
		return CIPStatusSvcUnsup, nil

	case 0x04: // Assembly Object (public-doc boundary: Inst 100 Out, Inst 101 In, Attr 3)
		if req.Attr == 3 && req.Service == SvcGetAttrSingle {
			if req.Instance == 101 {
				return CIPStatusOK, append([]byte(nil), s.inputBuf...)
			}
			if req.Instance == 100 {
				return CIPStatusOK, append([]byte(nil), s.outputBuf...)
			}
		}
		if req.Attr == 3 && req.Service == SvcSetAttrSingle && req.Instance == 100 {
			s.outputBuf = append([]byte(nil), req.Data...)
			s.cfg.OutputHex = formatHex(s.outputBuf)
			return CIPStatusOK, nil
		}
		return CIPStatusAttrUnsup, nil

	default:
		return CIPStatusObjNotExist, nil
	}
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 || !rules[0].Enabled {
				continue
			}
			if !last.IsZero() && now.Sub(last) < time.Duration(rules[0].IntervalMs)*time.Millisecond {
				continue
			}
			last = now
			s.mu.Lock()
			s.simTick++
			s.simCur = core.EvalSimValue(rules[0], s.simCur, s.simTick)
			if len(s.inputBuf) < 2 {
				s.inputBuf = make([]byte, 2)
			}
			binary.LittleEndian.PutUint16(s.inputBuf[0:2], uint16(int(s.simCur)&0xFFFF))
			s.cfg.InputHex = formatHex(s.inputBuf)
			s.mu.Unlock()
		}
	}
}
