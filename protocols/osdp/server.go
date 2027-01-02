package osdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// Server implements a pure-serial SIA OSDP v2.2 Peripheral Device (PD / Reader).
type Server struct {
	host       core.Host
	gov        *core.ServerGov
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu            sync.RWMutex
	cfg           ServerConfig
	running       bool
	port          io.ReadWriteCloser
	stopCh        chan struct{}
	wg            sync.WaitGroup
	writeMu       sync.Mutex
	sc            SecureChannel
	lastSeq       uint8 // 0 means reset/unset
	lastCmdID     byte
	lastReplyWire []byte
	lastMark      bool
	lastUseCRC    bool

	// Simulated PD state
	tamper       bool
	powerFail    bool
	readerTamper []int
	inputs       []int
	outputs      []int
	leds         []LEDState
	buzzer       BuzzerState
	display      TextState
	eventQueue   []QueuedEvent
	lastEmitAt   atomic.Int64

	// Serial-specific diagnostics counters
	crcErrCnt       atomic.Uint64
	cksumErrCnt     atomic.Uint64
	addrMismatchCnt atomic.Uint64
	seqErrCnt       atomic.Uint64
	nakCnt          atomic.Uint64
	broadcastCnt    atomic.Uint64
	scHandshakes    atomic.Uint64
	activeAddr      atomic.Int32
	activeBaud      atomic.Int32
	eventSeq        atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		openStream: core.OpenSerial,
		cfg:        cfg,
	}
	s.resetHardwareStateLocked(cfg)
	return s
}

func (s *Server) resetHardwareStateLocked(cfg ServerConfig) {
	s.readerTamper = make([]int, cfg.NumReaders)
	s.inputs = make([]int, cfg.NumInputs)
	s.outputs = make([]int, cfg.NumOutputs)
	s.leds = make([]LEDState, cfg.NumLEDs)
	for i := range s.leds {
		s.leds[i] = LEDState{Reader: 0, LEDNumber: uint8(i), PermOnColor: LEDColorAmber}
	}
	s.activeAddr.Store(int32(cfg.PDAddress))
	s.activeBaud.Store(int32(cfg.BaudRate))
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
		cfg.SerialConfig = s.cfg.SerialConfig
	}
	sizeChanged := len(s.inputs) != cfg.NumInputs || len(s.outputs) != cfg.NumOutputs ||
		len(s.leds) != cfg.NumLEDs || len(s.readerTamper) != cfg.NumReaders
	s.cfg = cfg
	if sizeChanged {
		s.resetHardwareStateLocked(cfg)
	} else {
		s.activeAddr.Store(int32(cfg.PDAddress))
		s.activeBaud.Store(int32(cfg.BaudRate))
	}
	if cfg.SCBKHex != "" {
		if k, err := ParseKey16Hex(cfg.SCBKHex); err == nil && IsUsableSCBK(k) {
			s.sc.SCBK = k
		}
	} else {
		clear(s.sc.SCBK[:])
	}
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

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fmt.Sprintf("serial://%s (%s, PD=%d)", s.cfg.PortName, core.FormatSerialSummary(s.cfg.SerialConfig), s.activeAddr.Load())
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("OSDP PD 服务端已在运行", "OSDP PD server is already running"))
	}
	openFn := s.openStream
	s.mu.Unlock()

	p, err := openFn(cfg.SerialConfig)
	if err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.port = p
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.sc.ResetSession()
	clear(s.sc.SCBK[:])
	if cfg.SCBKHex != "" {
		if k, kerr := ParseKey16Hex(cfg.SCBKHex); kerr == nil && IsUsableSCBK(k) {
			s.sc.SCBK = k
		}
	}
	s.lastSeq = 0
	s.lastCmdID = 0
	s.lastReplyWire = nil
	s.lastMark = cfg.IncludeMarkByte
	s.lastUseCRC = cfg.UseCRC
	if len(s.inputs) != cfg.NumInputs || len(s.outputs) != cfg.NumOutputs ||
		len(s.leds) != cfg.NumLEDs || len(s.readerTamper) != cfg.NumReaders {
		s.resetHardwareStateLocked(cfg)
	} else {
		s.activeAddr.Store(int32(cfg.PDAddress))
		s.activeBaud.Store(int32(cfg.BaudRate))
	}
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("OSDP PD 读卡器服务启动: %s (%s, ADDR=%d, CRC=%v, SC=%v, InstallMode=%v)", "OSDP PD server started: %s (%s, ADDR=%d, CRC=%v, SC=%v, InstallMode=%v)"),
		cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.PDAddress, cfg.UseCRC, cfg.SCSupported, cfg.InstallMode), false)

	go s.readLoop(p, stopCh)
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
	p := s.port
	s.port = nil
	s.sc.ResetSession()
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if p != nil {
		_ = p.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("OSDP PD 读卡器服务已停止", "OSDP PD server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.crcErrCnt.Store(0)
	s.cksumErrCnt.Store(0)
	s.addrMismatchCnt.Store(0)
	s.seqErrCnt.Store(0)
	s.nakCnt.Store(0)
	s.broadcastCnt.Store(0)
	s.scHandshakes.Store(0)
	s.emitData(true)
}

func (s *Server) ResetSC() {
	s.mu.Lock()
	s.sc.ResetSession()
	s.lastReplyWire = nil
	s.mu.Unlock()
	s.logSys("SC_RESET", core.Tr("PD 安全信道已手动复位", "PD Secure Channel manually reset"), false)
	s.emitData(true)
}

func (s *Server) SetPDState(tamper, powerFail bool, readerTamper, inputs, outputs []int) {
	s.mu.Lock()
	s.tamper = tamper
	s.powerFail = powerFail
	if len(readerTamper) > 0 {
		for i := 0; i < len(s.readerTamper) && i < len(readerTamper); i++ {
			s.readerTamper[i] = readerTamper[i]
		}
	}
	if len(inputs) > 0 {
		for i := 0; i < len(s.inputs) && i < len(inputs); i++ {
			s.inputs[i] = inputs[i]
		}
	}
	if len(outputs) > 0 {
		for i := 0; i < len(s.outputs) && i < len(outputs); i++ {
			s.outputs[i] = outputs[i]
		}
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) QueueCard(readerNo, format uint8, bitLength uint16, dataHex string) error {
	raw, err := core.ParseHexString(dataHex)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("卡数据不能为空", "Card data cannot be empty"))
	}
	if bitLength == 0 {
		bitLength = uint16(len(raw) * 8)
	}
	ev := QueuedEvent{
		ID:        fmt.Sprintf("ev-%d", s.eventSeq.Add(1)),
		Kind:      "raw",
		ReaderNo:  readerNo,
		Format:    format,
		BitLength: bitLength,
		DataHex:   UpperHex(raw),
		CreatedAt: time.Now().Format("15:04:05"),
	}
	s.mu.Lock()
	s.eventQueue = append(s.eventQueue, ev)
	s.mu.Unlock()
	s.logSys("EVENT", fmt.Sprintf(core.Tr("已入队刷卡事件 RAW (读卡器#%d, %d bits)，等待下次 POLL", "Queued RAW card swipe (reader#%d, %d bits) for next POLL"), readerNo, bitLength), false)
	s.emitData(true)
	return nil
}

func (s *Server) QueueKeypad(readerNo uint8, keys string) error {
	if keys == "" {
		return errors.New(core.Tr("按键内容不能为空", "Keypad string cannot be empty"))
	}
	ev := QueuedEvent{
		ID:        fmt.Sprintf("ev-%d", s.eventSeq.Add(1)),
		Kind:      "keypad",
		ReaderNo:  readerNo,
		Keys:      keys,
		CreatedAt: time.Now().Format("15:04:05"),
	}
	s.mu.Lock()
	s.eventQueue = append(s.eventQueue, ev)
	s.mu.Unlock()
	s.logSys("EVENT", fmt.Sprintf(core.Tr("已入队按键事件 KEYPAD (读卡器#%d, %d 键)，等待下次 POLL", "Queued KEYPAD press (reader#%d, %d keys) for next POLL"), readerNo, len(keys)), false)
	s.emitData(true)
	return nil
}

func (s *Server) ClearEvents() {
	s.mu.Lock()
	s.eventQueue = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) readLoop(p io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer s.wg.Done()
	sr := core.NewSerialFrameReader(p)
	defer sr.Close()

	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return
			}
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if len(raw) > 0 {
			s.handleFrame(raw)
		}
	}
}

func (s *Server) handleFrame(raw []byte) {
	s.mu.RLock()
	cfg := s.cfg
	myAddr := uint8(s.activeAddr.Load())
	s.mu.RUnlock()

	p, err := DecodePacket(raw)
	s.gov.IncRx(len(raw))

	if err != nil {
		if p.BodyRaw != nil && !p.CheckOK {
			s.gov.IncError()
			if p.UseCRC {
				s.crcErrCnt.Add(1)
			} else {
				s.cksumErrCnt.Add(1)
			}
			desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
			s.logFrame(core.DirRX, desc)
			if !p.IsReply && (p.Address == myAddr || (cfg.AllowBroadcast && p.Address == AddrBroadcast)) {
				s.sendPlainReply(p.HasMark, p.Address, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKMsgChk})
			}
			s.emitData(false)
			return
		}
		s.gov.IncError()
		desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
		s.logFrame(core.DirRX, desc)
		s.emitData(false)
		return
	}

	// Ignore replies echoed on shared RS-485 bus.
	if p.IsReply {
		return
	}

	isBroadcast := p.Address == AddrBroadcast
	if isBroadcast {
		s.broadcastCnt.Add(1)
		if !cfg.AllowBroadcast {
			s.gov.IncDropped()
			s.emitData(false)
			return
		}
	} else if p.Address != myAddr {
		s.addrMismatchCnt.Add(1)
		s.gov.IncDropped()
		s.emitData(false)
		return
	}

	replyAddr := myAddr
	if isBroadcast {
		replyAddr = AddrBroadcast
	}

	s.mu.Lock()
	// Handle SQN=0 reset per OSDP v2.2 & libosdp osdp_phy.c.
	if p.SQN == 0 {
		s.lastSeq = 0
		s.lastCmdID = 0
		s.lastReplyWire = nil
		s.sc.ResetSession()
	} else if p.SQN == s.lastSeq && !cfg.SkipSeqCheck {
		// Sequence repeat: retransmit cached reply verbatim without advancing SC MAC chain.
		if len(s.lastReplyWire) > 0 && p.MsgID == s.lastCmdID {
			cached := append([]byte(nil), s.lastReplyWire...)
			s.mu.Unlock()
			desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
			s.logFrame(core.DirRX, desc)
			s.writeAndLogRaw(cached, nil, false, cfg.RedactCardData)
			return
		}
		// Sequence mismatch if command changed.
		if p.MsgID != s.lastCmdID && s.lastSeq != 0 {
			s.seqErrCnt.Add(1)
			s.gov.IncError()
			s.mu.Unlock()
			desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
			s.logFrame(core.DirRX, desc)
			s.sendReplySmart(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSeqNum})
			return
		}
	} else if !cfg.SkipSeqCheck && s.lastSeq != 0 {
		exp := s.lastSeq + 1
		if exp > 3 {
			exp = 1
		}
		if p.SQN != exp {
			s.seqErrCnt.Add(1)
			s.gov.IncError()
			s.mu.Unlock()
			desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
			s.logFrame(core.DirRX, desc)
			s.sendReplySmart(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSeqNum})
			return
		}
	}

	scActive := s.sc.Active
	scDecrypted := false
	plainPayload := p.Payload

	// Security check & decryption.
	if p.HasSCB {
		if !cfg.SCSupported {
			s.mu.Unlock()
			desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
			s.logFrame(core.DirRX, desc)
			s.sendPlainReply(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSCUnsup})
			return
		}
		if p.SCBType >= SCS15 && p.SCBType <= SCS18 {
			if !scActive {
				s.mu.Unlock()
				desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
				s.logFrame(core.DirRX, desc)
				s.sendPlainReply(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSCCond})
				return
			}
			pt, uerr := s.sc.UnwrapPacket(p)
			if uerr != nil {
				s.sc.ResetSession()
				s.gov.IncError()
				s.mu.Unlock()
				desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
				desc.IsError = true
				desc.Summary = core.Tr("[SC 验签/解密失败] ", "[SC Auth/Decrypt Failed] ") + desc.Summary
				s.logFrame(core.DirRX, desc)
				s.sendPlainReply(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSCCond})
				return
			}
			plainPayload = pt
			scDecrypted = true
		} else if p.SCBType > SCS18 || p.SCBType < SCS11 {
			s.mu.Unlock()
			desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
			s.logFrame(core.DirRX, desc)
			s.sendPlainReply(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSCCond})
			return
		}
	} else if scActive || (cfg.RequireSC && p.MsgID != CmdCHLNG && p.MsgID != CmdSCRYPT && p.MsgID != CmdID && p.MsgID != CmdCAP) {
		s.mu.Unlock()
		desc := DescribePacketFields(raw, nil, false, cfg.RedactCardData)
		s.logFrame(core.DirRX, desc)
		s.sendPlainReply(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKSCCond})
		return
	}

	s.lastSeq = p.SQN
	if s.lastSeq == 0 {
		s.lastSeq = 0
	}
	s.lastCmdID = p.MsgID
	s.lastMark = p.HasMark
	s.lastUseCRC = p.UseCRC
	s.mu.Unlock()

	// Log RX frame (with decrypted plaintext fields if SCS_17).
	rxDesc := DescribePacketFields(raw, plainPayload, scDecrypted, cfg.RedactCardData)
	s.logFrame(core.DirRX, rxDesc)

	opKey := CmdName(p.MsgID)
	targetKey := strconv.Itoa(int(p.Address))

	// Global delay
	if d := s.gov.ResponseDelay(); d > 0 {
		s.sleepStoppable(d)
	}

	// Disabled op check
	if s.gov.IsOpDisabled(opKey) || s.gov.IsOpDisabled(fmt.Sprintf("0x%02X", p.MsgID)) {
		s.gov.IncDropped()
		s.sendReplySmart(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{NAKCmdUnknown})
		return
	}

	// Fault injection check
	faultAction := ""
	if f, matched := s.gov.MatchFault(opKey, targetKey); matched {
		switch f.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入: 静默丢弃 %s", "Fault injected: drop %s"), opKey), true)
			s.emitData(false)
			return
		case core.FaultDelay:
			s.sleepStoppable(f.Delay)
		case core.FaultErrorCode:
			code := parseNAKCode(f.ErrorCode)
			s.sendReplySmart(p.HasMark, replyAddr, p.SQN, p.UseCRC, ReplyNAK, []byte{code})
			return
		case core.FaultCorruptChecksum, core.FaultTruncate:
			faultAction = f.Action
		}
	}

	// Dispatch command
	replyID, replyData, scbType, scbData, plainOnly, postFn := s.dispatchCommand(p, plainPayload, cfg)
	if replyID == ReplyBUSY {
		s.sendReplyWithOptions(p.HasMark, replyAddr, 0, p.UseCRC, 0, nil, ReplyBUSY, nil, true, faultAction)
		return
	}
	if scbType != 0 {
		s.sendReplyWithOptions(p.HasMark, replyAddr, p.SQN, p.UseCRC, scbType, scbData, replyID, replyData, true, faultAction)
	} else {
		s.sendReplyWithOptions(p.HasMark, replyAddr, p.SQN, p.UseCRC, 0, nil, replyID, replyData, plainOnly, faultAction)
	}
	if postFn != nil {
		postFn()
	}
	s.emitData(false)
}

func (s *Server) dispatchCommand(p Packet, data []byte, cfg ServerConfig) (replyID byte, replyData []byte, scbType byte, scbData []byte, plainOnly bool, postFn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch p.MsgID {
	case CmdPoll:
		if len(s.eventQueue) > 0 {
			ev := s.eventQueue[0]
			s.eventQueue = s.eventQueue[1:]
			if ev.Kind == "raw" {
				raw, _ := core.ParseHexString(ev.DataHex)
				return ReplyRAW, EncodeRAWPayload(ev.ReaderNo, ev.Format, ev.BitLength, raw), 0, nil, false, nil
			}
			if ev.Kind == "keypad" {
				return ReplyKEYPAD, EncodeKEYPADPayload(ev.ReaderNo, ParseKeypadString(ev.Keys)), 0, nil, false, nil
			}
		}
		return ReplyACK, nil, 0, nil, false, nil

	case CmdID:
		return ReplyPDID, EncodePDIDPayload(cfg.PDID), 0, nil, false, nil

	case CmdCAP:
		caps := DefaultPDCaps(len(s.inputs), len(s.outputs), len(s.leds), len(s.readerTamper), cfg.SCSupported)
		return ReplyPDCAP, EncodePDCAPPayload(caps), 0, nil, false, nil

	case CmdLSTAT:
		t, pw := byte(0), byte(0)
		if s.tamper {
			t = 1
		}
		if s.powerFail {
			pw = 1
		}
		return ReplyLSTATR, []byte{t, pw}, 0, nil, false, nil

	case CmdISTAT:
		out := make([]byte, len(s.inputs))
		for i, v := range s.inputs {
			out[i] = byte(v)
		}
		return ReplyISTATR, out, 0, nil, false, nil

	case CmdOSTAT:
		out := make([]byte, len(s.outputs))
		for i, v := range s.outputs {
			out[i] = byte(v)
		}
		return ReplyOSTATR, out, 0, nil, false, nil

	case CmdRSTAT:
		out := make([]byte, len(s.readerTamper))
		for i, v := range s.readerTamper {
			out[i] = byte(v)
		}
		return ReplyRSTATR, out, 0, nil, false, nil

	case CmdOUT:
		if len(data) != 4 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		outNo := int(data[0])
		ctrl := data[1]
		if outNo >= len(s.outputs) || ctrl > 6 {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		switch ctrl {
		case 1, 3, 6:
			s.outputs[outNo] = 0
		case 2, 4, 5:
			s.outputs[outNo] = 1
		}
		return ReplyACK, nil, 0, nil, false, nil

	case CmdLED:
		l, err := DecodeLEDPayload(data)
		if err != nil {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		if int(l.LEDNumber) >= len(s.leds) || l.TempCtrl > 2 || l.PermCtrl > 1 {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		l.UpdatedAt = time.Now().Format("15:04:05")
		s.leds[l.LEDNumber] = l
		return ReplyACK, nil, 0, nil, false, nil

	case CmdBUZ:
		if len(data) != 5 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		if data[1] > 2 {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		s.buzzer = BuzzerState{
			Reader:    data[0],
			ToneCode:  data[1],
			OnCount:   data[2],
			OffCount:  data[3],
			RepCount:  data[4],
			UpdatedAt: time.Now().Format("15:04:05"),
		}
		return ReplyACK, nil, 0, nil, false, nil

	case CmdTEXT:
		if len(data) < 6 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		txtLen := int(data[5])
		if data[1] < 1 || data[1] > 4 || 6+txtLen > len(data) {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		s.display = TextState{
			Reader:      data[0],
			ControlCode: data[1],
			TempTime:    data[2],
			Row:         data[3],
			Col:         data[4],
			Text:        string(data[6 : 6+txtLen]),
			UpdatedAt:   time.Now().Format("15:04:05"),
		}
		return ReplyACK, nil, 0, nil, false, nil

	case CmdCOMSET:
		if len(data) != 5 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		newAddr := data[0]
		newBaud := int(binary.LittleEndian.Uint32(data[1:5]))
		if newAddr >= 0x7F {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		if !IsValidBaudRate(newBaud) {
			newBaud = int(s.activeBaud.Load())
		}
		resp := EncodeCOMSETPayload(newAddr, uint32(newBaud))
		return ReplyCOM, resp, 0, nil, false, func() {
			s.activeAddr.Store(int32(newAddr))
			s.activeBaud.Store(int32(newBaud))
			s.mu.Lock()
			s.cfg.PDAddress = newAddr
			s.mu.Unlock()
			s.logSys("COMSET", fmt.Sprintf(core.Tr("PD 地址已变更为 %d，记录波特率 %d", "PD address changed to %d, recorded baud %d"), newAddr, newBaud), false)
		}

	case CmdBIOREAD:
		if len(data) != 4 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		return ReplyNAK, []byte{NAKBioType}, 0, nil, false, nil

	case CmdCHLNG:
		if len(data) != 8 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, true, nil
		}
		if !cfg.SCSupported {
			return ReplyNAK, []byte{NAKSCUnsup}, 0, nil, true, nil
		}
		if !p.HasSCB || p.SCBType != SCS11 || len(p.SCBData) < 1 {
			return ReplyNAK, []byte{NAKSCCond}, 0, nil, true, nil
		}
		asksSCBKD := p.SCBData[0] == 0
		useSCBKD := false
		if asksSCBKD {
			if !cfg.InstallMode {
				return ReplyNAK, []byte{NAKSCUnsup}, 0, nil, true, nil
			}
			useSCBKD = true
		} else if !IsUsableSCBK(s.sc.SCBK) {
			return ReplyNAK, []byte{NAKSCUnsup}, 0, nil, true, nil
		}
		cuid := ComputeCUID(cfg.PDID)
		ccrypt, err := s.sc.PDHandleCHLNG(data, cuid, useSCBKD, s.sc.SCBK, nil)
		if err != nil {
			return ReplyNAK, []byte{NAKSCCond}, 0, nil, true, nil
		}
		flag := byte(1)
		if useSCBKD {
			flag = 0
		}
		return ReplyCCRYPT, ccrypt, SCS12, []byte{flag}, true, nil

	case CmdSCRYPT:
		if len(data) != 16 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, true, nil
		}
		if !p.HasSCB || p.SCBType != SCS13 {
			return ReplyNAK, []byte{NAKSCCond}, 0, nil, true, nil
		}
		rmaci, err := s.sc.PDHandleSCRYPT(data)
		if err != nil {
			return ReplyNAK, []byte{NAKSCUnsup}, 0, nil, true, nil
		}
		s.scHandshakes.Add(1)
		return ReplyRMAC_I, rmaci, SCS14, []byte{0x01}, true, func() {
			s.logSys("SC_ACTIVE", core.Tr("PD 安全信道已建立 (AES-128)", "PD Secure Channel active (AES-128)"), false)
		}

	case CmdKEYSET:
		if len(data) != 18 {
			return ReplyNAK, []byte{NAKCmdLen}, 0, nil, false, nil
		}
		if !s.sc.Active {
			return ReplyNAK, []byte{NAKSCCond}, 0, nil, true, nil
		}
		if data[0] != 0x01 || data[1] != 16 {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		var newKey [16]byte
		copy(newKey[:], data[2:18])
		if !IsUsableSCBK(newKey) {
			return ReplyNAK, []byte{NAKRecord}, 0, nil, false, nil
		}
		newHex := FormatKey16Hex(newKey)
		return ReplyACK, nil, 0, nil, false, func() {
			s.mu.Lock()
			s.sc.SCBK = newKey
			s.cfg.SCBKHex = newHex
			s.cfg.InstallMode = false
			s.mu.Unlock()
			s.logSys("KEYSET", core.Tr("PD 已更新 SCBK 密钥并退出安装模式（新密钥已脱敏）", "PD updated SCBK key and exited install mode (key redacted)"), false)
		}

	default:
		return ReplyNAK, []byte{NAKCmdUnknown}, 0, nil, false, nil
	}
}

func (s *Server) sendPlainReply(hasMark bool, addr, sqn byte, useCRC bool, replyID byte, data []byte) {
	s.sendReplyWithOptions(hasMark, addr, sqn, useCRC, 0, nil, replyID, data, true, "")
}

func (s *Server) sendReplySmart(hasMark bool, addr, sqn byte, useCRC bool, replyID byte, data []byte) {
	s.sendReplyWithOptions(hasMark, addr, sqn, useCRC, 0, nil, replyID, data, false, "")
}

func (s *Server) sendReplyWithOptions(hasMark bool, addr, sqn byte, useCRC bool, scbType byte, scbData []byte, replyID byte, data []byte, plainOnly bool, faultAction string) {
	if replyID == ReplyNAK {
		s.nakCnt.Add(1)
	}
	s.mu.Lock()
	var wire []byte
	var err error
	encryptedLog := false
	if scbType != 0 || plainOnly || !s.sc.Active {
		wire, err = EncodePacket(hasMark, true, addr, sqn, useCRC, scbType, scbData, replyID, data)
	} else {
		wire, err = s.sc.WrapPacket(hasMark, true, addr, sqn, useCRC, replyID, data)
		encryptedLog = true
	}
	if err != nil {
		s.mu.Unlock()
		s.logSys("ERROR", err.Error(), true)
		return
	}
	if faultAction == "" && sqn != 0 {
		s.lastReplyWire = append([]byte(nil), wire...)
	}
	redact := s.cfg.RedactCardData
	s.mu.Unlock()

	if faultAction != "" {
		if faultAction == core.FaultCorruptChecksum {
			if useCRC {
				wire = core.ApplyFrameFault(faultAction, wire, len(wire)-2, len(wire)-1)
			} else {
				wire = core.ApplyFrameFault(faultAction, wire, len(wire)-1)
			}
		} else {
			wire = core.ApplyFrameFault(faultAction, wire)
		}
		s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入: %s (REPLY=0x%02X)", "Fault injected: %s (REPLY=0x%02X)"), faultAction, replyID), true)
	}
	s.writeAndLogRaw(wire, data, encryptedLog, redact)
}

func (s *Server) writeAndLogRaw(wire, plainData []byte, scDecrypted, redactCard bool) {
	s.mu.RLock()
	p := s.port
	s.mu.RUnlock()
	if p == nil {
		return
	}
	s.writeMu.Lock()
	_, err := p.Write(wire)
	s.writeMu.Unlock()
	if err != nil {
		s.logSys("ERROR", core.Tr("串口发送失败: ", "Serial write failed: ")+err.Error(), true)
		return
	}
	s.gov.IncTx(len(wire))
	desc := DescribePacketFields(wire, plainData, scDecrypted, redactCard)
	s.logFrame(core.DirTX, desc)
}

func (s *Server) sleepStoppable(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
	case <-t.C:
	}
}

func parseNAKCode(s string) byte {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if v, err := strconv.ParseUint(s, 16, 8); err == nil && v > 0 {
		return byte(v)
	}
	return NAKRecord
}

func (s *Server) SnapshotMap() map[string]any {
	gStats, _ := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	scActive := s.sc.Active
	scUseDefault := s.sc.UseSCBKD
	scHasKey := IsUsableSCBK(s.sc.SCBK)
	tamper := s.tamper
	powerFail := s.powerFail
	rt := append([]int(nil), s.readerTamper...)
	ins := append([]int(nil), s.inputs...)
	outs := append([]int(nil), s.outputs...)
	leds := append([]LEDState(nil), s.leds...)
	buz := s.buzzer
	disp := s.display
	evq := append([]QueuedEvent(nil), s.eventQueue...)
	running := s.running
	s.mu.RUnlock()

	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"stats": map[string]any{
			"startedAt":       gStats.StartedAt,
			"uptimeSec":       gStats.UptimeSec,
			"totalRx":         gStats.TotalRx,
			"totalTx":         gStats.TotalTx,
			"rxBytes":         gStats.RxBytes,
			"txBytes":         gStats.TxBytes,
			"totalErrors":     gStats.TotalErrors,
			"droppedFrames":   gStats.DroppedFrames,
			"faultHits":       gStats.FaultHits,
			"lastSummary":     gStats.LastSummary,
			"crcErrCount":     s.crcErrCnt.Load(),
			"cksumErrCount":   s.cksumErrCnt.Load(),
			"addrMismatchCnt": s.addrMismatchCnt.Load(),
			"seqErrCount":     s.seqErrCnt.Load(),
			"nakCount":        s.nakCnt.Load(),
			"broadcastCount":  s.broadcastCnt.Load(),
			"scHandshakes":    s.scHandshakes.Load(),
			"activeAddr":      s.activeAddr.Load(),
			"activeBaud":      s.activeBaud.Load(),
			"scActive":        scActive,
			"scUseDefault":    scUseDefault,
			"scHasKey":        scHasKey,
		},
		"pdState": map[string]any{
			"tamper":       tamper,
			"powerFail":    powerFail,
			"readerTamper": rt,
			"inputs":       ins,
			"outputs":      outs,
			"leds":         leds,
			"buzzer":       buz,
			"display":      disp,
			"eventQueue":   evq,
		},
	}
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
	s.host.Emit("osdp:data", s.SnapshotMap())
}

func (s *Server) logFrame(dir core.Direction, d DescribeResult) {
	s.gov.SetLastSummary(d.Summary)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      s.cfg.PortName,
		FC:        d.FC,
		Summary:   d.Summary,
		RawHex:    d.RawHex,
		Fields:    d.Fields,
		IsError:   d.IsError,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      s.cfg.PortName,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
