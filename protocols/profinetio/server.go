package profinetio

import (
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

type arEntry struct {
	ARUUID      string `json:"arUuid"`
	SessionKey  uint16 `json:"sessionKey"`
	StationName string `json:"stationName"`
	RemoteAddr  string `json:"remoteAddr"`
	State       string `json:"state"`
	ConnectedAt string `json:"connectedAt"`
}

type ServerStats struct {
	ActiveARs int    `json:"activeARs"`
	Requests  uint64 `json:"requests"`
	Reads     uint64 `json:"reads"`
	Writes    uint64 `json:"writes"`
	RTFrames  uint64 `json:"rtFrames"`
	Errors    uint64 `json:"errors"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	conn       *net.UDPConn
	rtConn     *net.UDPConn
	listenAddr string
	rtAddr     string

	ars     map[[16]byte]*arEntry
	slots   map[string]*SlotConfig
	records map[string]*RecordConfig
	alarms  []AlarmEntry

	alarmSeq atomic.Uint32
	cycle    atomic.Uint32
	requests atomic.Uint64
	reads    atomic.Uint64
	writes   atomic.Uint64
	rtFrames atomic.Uint64
	errCount atomic.Uint64
	wg       sync.WaitGroup
}

func slotKey(api uint32, slot, sub uint16) string {
	return fmt.Sprintf("%d:%d:%d", api, slot, sub)
}

func recKey(api uint32, slot, sub, idx uint16) string {
	return fmt.Sprintf("%d:%d:%d:%04X", api, slot, sub, idx)
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:    host,
		cfg:     DefaultServerConfig(),
		ars:     make(map[[16]byte]*arEntry),
		slots:   make(map[string]*SlotConfig),
		records: make(map[string]*RecordConfig),
	}
	s.loadStateLocked(s.cfg)
	return s
}

func (s *Server) loadStateLocked(cfg ServerConfig) {
	s.slots = make(map[string]*SlotConfig, len(cfg.Slots))
	for _, sl := range cfg.Slots {
		cp := sl
		s.slots[slotKey(cp.API, cp.Slot, cp.Subslot)] = &cp
	}
	s.records = make(map[string]*RecordConfig, len(cfg.Records))
	for _, r := range cfg.Records {
		cp := r
		s.records[recKey(cp.API, cp.Slot, cp.Subslot, cp.Index)] = &cp
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Slots = append([]SlotConfig(nil), s.cfg.Slots...)
	cp.Records = append([]RecordConfig(nil), s.cfg.Records...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string   { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) RTListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.rtAddr }

func (s *Server) ListARs() []arEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]arEntry, 0, len(s.ars))
	for _, a := range s.ars {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ARUUID < out[j].ARUUID })
	return out
}

func (s *Server) ListSlots() []SlotConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SlotConfig, 0, len(s.slots))
	for _, sl := range s.slots {
		out = append(out, *sl)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Slot != out[j].Slot {
			return out[i].Slot < out[j].Slot
		}
		return out[i].Subslot < out[j].Subslot
	})
	return out
}

func (s *Server) ListRecords() []RecordConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]RecordConfig, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Slot != out[j].Slot {
			return out[i].Slot < out[j].Slot
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	n := len(s.ars)
	s.mu.RUnlock()
	return ServerStats{
		ActiveARs: n,
		Requests:  s.requests.Load(),
		Reads:     s.reads.Load(),
		Writes:    s.writes.Load(),
		RTFrames:  s.rtFrames.Load(),
		Errors:    s.errCount.Load(),
	}
}

func (s *Server) UpdateSlotInput(api uint32, slot, sub uint16, inputHex string, iops uint8) error {
	if _, err := parseHexBytes(inputHex); err != nil {
		return err
	}
	s.mu.Lock()
	sl, ok := s.slots[slotKey(api, slot, sub)]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("Slot %d/%d 不存在", slot, sub)
	}
	sl.InputHex = strings.ToUpper(strings.TrimSpace(inputHex))
	if iops != 0 {
		sl.IOPS = iops
	}
	s.mu.Unlock()
	s.host.Emit("pnio:slots", s.ListSlots())
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("PROFINET-IO 服务端已在运行中")
	}
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.ars = make(map[[16]byte]*arEntry)
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	rtAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.RTPort)))
	if err != nil {
		_ = conn.Close()
		s.mu.Unlock()
		return err
	}
	rtConn, err := net.ListenUDP("udp", rtAddr)
	if err != nil {
		_ = conn.Close()
		s.mu.Unlock()
		return err
	}
	s.conn = conn
	s.rtConn = rtConn
	s.listenAddr = conn.LocalAddr().String()
	s.rtAddr = rtConn.LocalAddr().String()
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf("PROFINET-IO 服务端已启动: DCE/RPC UDP %s, RT仿真 UDP %s", s.listenAddr, s.rtAddr),
	})
	s.wg.Add(2)
	go s.serveDCERPC(conn)
	go s.serveRT(rtConn)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	conn, rtConn := s.conn, s.rtConn
	s.conn, s.rtConn = nil, nil
	s.ars = make(map[[16]byte]*arEntry)
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if rtConn != nil {
		_ = rtConn.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "PROFINET-IO 服务端已停止"})
	return nil
}

func (s *Server) serveDCERPC(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 8192)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		req, err := decodeDCERPC(raw)
		if err != nil {
			s.errCount.Add(1)
			continue
		}
		s.requests.Add(1)
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      remote.String(),
			FC:        opName(req.OpNum),
			Summary:   fmt.Sprintf("DCE/RPC %s seq=%d stub=%dB", opName(req.OpNum), req.SeqNum, len(req.Stub)),
			RawHex:    formatHex(raw),
			Fields:    DescribeDCERPCFields(raw, 0, false),
		})
		resStub, status := s.dispatch(remote, req)
		resp := DCERPCPacket{
			PType:      PTypeResponse,
			LittleEnd:  req.LittleEnd,
			ObjectUUID: req.ObjectUUID,
			IfaceUUID:  req.IfaceUUID,
			ActivityID: req.ActivityID,
			ServerBoot: 1,
			IfVers:     req.IfVers,
			SeqNum:     req.SeqNum,
			OpNum:      req.OpNum,
			Stub:       resStub,
		}
		out, err := encodeDCERPC(resp)
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(out, remote)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      remote.String(),
			FC:        opName(req.OpNum),
			Summary:   fmt.Sprintf("DCE/RPC %s 应答 %s", opName(req.OpNum), statusText(status)),
			RawHex:    formatHex(out),
			Fields:    DescribeDCERPCFields(out, status, true),
			IsError:   status != StatusOK,
		})
	}
}

func (s *Server) ListAlarms() []AlarmEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]AlarmEntry(nil), s.alarms...)
}

func (s *Server) RaiseAlarm(slot, sub, alarmType uint16, msg string) AlarmEntry {
	seq := uint16(s.alarmSeq.Add(1))
	entry := AlarmEntry{Seq: seq, Slot: slot, Subslot: sub, AlarmType: alarmType, Message: msg, Time: time.Now().Format("15:04:05.000")}
	s.mu.Lock()
	s.alarms = append([]AlarmEntry{entry}, s.alarms...)
	if len(s.alarms) > 100 {
		s.alarms = s.alarms[:100]
	}
	s.mu.Unlock()
	s.host.Emit("pnio:alarms", s.ListAlarms())
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ALARM", Summary: fmt.Sprintf("RTA Alarm seq=%d Slot=%d/%d type=0x%04X %s", seq, slot, sub, alarmType, msg), IsError: true})
	return entry
}

func (s *Server) AckAlarm(seq uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.alarms {
		if s.alarms[i].Seq == seq {
			s.alarms[i].Acked = true
			s.host.Emit("pnio:alarms", append([]AlarmEntry(nil), s.alarms...))
			return true
		}
	}
	return false
}

func (s *Server) dispatch(remote *net.UDPAddr, req DCERPCPacket) ([]byte, uint32) {
	pnioIn, err := decodeReqStub(req.Stub)
	if err != nil {
		s.errCount.Add(1)
		return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
	}
	blkType, body, _, err := parseBlock(pnioIn)
	if err != nil {
		s.errCount.Add(1)
		return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
	}

	switch req.OpNum {
	case OpConnect:
		arUUID, sessKey, station, hasIOCR, iocrType, iocrRef, hasAlarm, alarmRef, expected, err := parseConnectBlocks(pnioIn)
		if err != nil {
			return encodeResStub(StatusInvalidARUUID, 0, nil), StatusInvalidARUUID
		}
		s.mu.Lock()
		remoteStr := ""
		if remote != nil {
			remoteStr = remote.String()
		}
		s.ars[arUUID] = &arEntry{
			ARUUID:      formatUUID(arUUID),
			SessionKey:  sessKey,
			StationName: station,
			RemoteAddr:  remoteStr,
			State:       "Connected",
			ConnectedAt: time.Now().Format("15:04:05"),
		}
		rtPort := uint16(s.cfg.RTPort)
		if s.rtConn != nil {
			if ua, ok := s.rtConn.LocalAddr().(*net.UDPAddr); ok {
				rtPort = uint16(ua.Port)
			}
		}
		resBlk := encodeARBlockRes(arUUID, sessKey, rtPort)
		if hasIOCR {
			resBlk = append(resBlk, encodeIOCRBlockRes(iocrType, iocrRef, RTFrameID)...)
		}
		if hasAlarm {
			resBlk = append(resBlk, encodeAlarmCRBlockRes(1, alarmRef)...)
		}
		if len(expected) > 0 {
			resBlk = append(resBlk, encodeModuleDiffBlock(expected, s.slots)...)
		}
		s.mu.Unlock()
		s.host.Emit("pnio:ars", s.ListARs())
		return encodeResStub(StatusOK, uint32(len(resBlk)), resBlk), StatusOK

	case OpControl:
		arUUID, sessKey, cmd, err := decodeControlBlock(body)
		if err != nil {
			return encodeResStub(StatusInvalidARUUID, 0, nil), StatusInvalidARUUID
		}
		s.mu.Lock()
		ar, ok := s.ars[arUUID]
		if !ok {
			s.mu.Unlock()
			return encodeResStub(StatusInvalidARUUID, 0, nil), StatusInvalidARUUID
		}
		resType := BlkControlPrmEndRes
		if blkType == BlkControlAppRdyReq {
			resType = BlkControlAppRdyRes
			ar.State = "AppReady"
		} else {
			ar.State = "ParamEnded"
		}
		s.mu.Unlock()
		s.host.Emit("pnio:ars", s.ListARs())
		resBlk := encodeControlBlock(resType, arUUID, sessKey, cmd|0x0008) // Done
		return encodeResStub(StatusOK, uint32(len(resBlk)), resBlk), StatusOK

	case OpRelease:
		arUUID, sessKey, cmd, err := decodeControlBlock(body)
		if err != nil {
			return encodeResStub(StatusInvalidARUUID, 0, nil), StatusInvalidARUUID
		}
		s.mu.Lock()
		delete(s.ars, arUUID)
		s.mu.Unlock()
		s.host.Emit("pnio:ars", s.ListARs())
		resBlk := encodeControlBlock(BlkReleaseRes, arUUID, sessKey, cmd|0x0008)
		return encodeResStub(StatusOK, uint32(len(resBlk)), resBlk), StatusOK

	case OpRead, OpReadImplicit:
		s.reads.Add(1)
		if blkType != BlkIODReadReqHeader {
			return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
		}
		h, err := decodeRWHeader(body)
		if err != nil {
			return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
		}
		if req.OpNum == OpRead {
			s.mu.RLock()
			_, ok := s.ars[h.ARUUID]
			s.mu.RUnlock()
			if !ok {
				return encodeResStub(StatusInvalidARUUID, 0, nil), StatusInvalidARUUID
			}
		}
		data, st := s.readRecordLocked(h.API, h.Slot, h.Subslot, h.Index)
		if st != StatusOK {
			s.errCount.Add(1)
			return encodeResStub(st, 0, nil), st
		}
		rh := h
		rh.DataLen = uint32(len(data))
		hdr := encodeRWHeader(BlkIODReadResHeader, rh)
		payload := append(hdr, data...)
		return encodeResStub(StatusOK, uint32(len(payload)), payload), StatusOK

	case OpWrite:
		s.writes.Add(1)
		if blkType != BlkIODWriteReqHeader {
			return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
		}
		h, err := decodeRWHeader(body)
		if err != nil {
			return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
		}
		s.mu.RLock()
		_, ok := s.ars[h.ARUUID]
		s.mu.RUnlock()
		if !ok {
			return encodeResStub(StatusInvalidARUUID, 0, nil), StatusInvalidARUUID
		}
		if len(pnioIn) < 64 {
			return encodeResStub(StatusWriteLengthErr, 0, nil), StatusWriteLengthErr
		}
		val := pnioIn[64:]
		if int(h.DataLen) <= len(val) {
			val = val[:h.DataLen]
		}
		st := s.writeRecord(h.API, h.Slot, h.Subslot, h.Index, val)
		if st != StatusOK {
			s.errCount.Add(1)
		}
		rh := h
		rh.DataLen = uint32(len(val))
		resBlk := encodeRWHeader(BlkIODWriteResHeader, rh)
		return encodeResStub(st, uint32(len(resBlk)), resBlk), st

	default:
		s.errCount.Add(1)
		return encodeResStub(StatusInvalidIndex, 0, nil), StatusInvalidIndex
	}
}

func (s *Server) readRecordLocked(api uint32, slot, sub, idx uint16) ([]byte, uint32) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.slots[slotKey(api, slot, sub)]; !ok {
		return nil, StatusInvalidSlot
	}
	switch idx {
	case IdxIM0:
		return encodeIM0(s.cfg), StatusOK
	case IdxIM1:
		return encodeIM1(s.cfg.TagFunction, s.cfg.TagLocation), StatusOK
	case IdxIM2:
		return encodeIM2(s.cfg.IMDate), StatusOK
	case IdxIM3:
		return encodeIM3(s.cfg.IMDescriptor), StatusOK
	case IdxIM4:
		return encodeIM4(s.cfg.IMSignature), StatusOK
	case IdxIM0FilterData:
		return []byte(fmt.Sprintf("Slots=%d;Station=%s", len(s.slots), s.cfg.StationName)), StatusOK
	}
	if ext, ok := s.buildExtendedRecordLocked(idx); ok {
		return ext, StatusOK
	}
	r, ok := s.records[recKey(api, slot, sub, idx)]
	if !ok {
		return nil, StatusInvalidIndex
	}
	b, err := parseHexBytes(r.DataHex)
	if err != nil {
		return nil, StatusInvalidIndex
	}
	return b, StatusOK
}

func (s *Server) writeRecord(api uint32, slot, sub, idx uint16, data []byte) uint32 {
	s.mu.Lock()
	if _, ok := s.slots[slotKey(api, slot, sub)]; !ok {
		s.mu.Unlock()
		return StatusInvalidSlot
	}
	switch idx {
	case IdxIM0:
		s.mu.Unlock()
		return StatusAccessDenied
	case IdxIM1:
		txt := strings.TrimSpace(string(data))
		if len(txt) > 32 {
			s.cfg.TagFunction = strings.TrimSpace(txt[:32])
			s.cfg.TagLocation = strings.TrimSpace(txt[32:])
		} else {
			s.cfg.TagFunction = txt
		}
		s.mu.Unlock()
		return StatusOK
	case IdxIM2:
		s.cfg.IMDate = strings.TrimSpace(string(data))
		s.mu.Unlock()
		return StatusOK
	case IdxIM3:
		s.cfg.IMDescriptor = strings.TrimSpace(string(data))
		s.mu.Unlock()
		return StatusOK
	case IdxIM4:
		s.cfg.IMSignature = strings.TrimSpace(string(data))
		s.mu.Unlock()
		return StatusOK
	}
	rk := recKey(api, slot, sub, idx)
	if r, ok := s.records[rk]; ok {
		if !r.Writable {
			s.mu.Unlock()
			return StatusAccessDenied
		}
		r.DataHex = formatHex(data)
		s.mu.Unlock()
		s.host.Emit("pnio:records", s.ListRecords())
		return StatusOK
	}
	s.records[rk] = &RecordConfig{
		API:      api,
		Slot:     slot,
		Subslot:  sub,
		Index:    idx,
		Name:     fmt.Sprintf("Record 0x%04X", idx),
		DataHex:  formatHex(data),
		Writable: true,
	}
	s.mu.Unlock()
	s.host.Emit("pnio:records", s.ListRecords())
	return StatusOK
}

func (s *Server) serveRT(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		f, err := decodeRTFrame(buf[:n])
		if err != nil {
			continue
		}
		s.rtFrames.Add(1)
		s.mu.Lock()
		sl, ok := s.slots[slotKey(f.API, f.Slot, f.Subslot)]
		if !ok {
			s.mu.Unlock()
			resp := RTFrame{FrameID: RTFrameID, API: f.API, Slot: f.Slot, Subslot: f.Subslot, CycleCounter: uint16(s.cycle.Add(1)), DataStatus: 0x20, IOPS: 0x00, IOCS: 0x00}
			_, _ = conn.WriteToUDP(encodeRTFrame(resp), remote)
			continue
		}
		if len(f.Data) > 0 {
			sl.OutputHex = formatHex(f.Data)
		}
		if f.IOCS != 0 {
			sl.IOCS = f.IOCS
		}
		inBytes, _ := parseHexBytes(sl.InputHex)
		iops, iocs := sl.IOPS, sl.IOCS
		s.mu.Unlock()
		if len(f.Data) > 0 {
			s.host.Emit("pnio:slots", s.ListSlots())
		}
		resp := RTFrame{
			FrameID:      RTFrameID,
			API:          f.API,
			Slot:         f.Slot,
			Subslot:      f.Subslot,
			CycleCounter: uint16(s.cycle.Add(1)),
			DataStatus:   0x35, // Valid | ProviderRun | StationOK
			IOPS:         iops,
			IOCS:         iocs,
			Data:         inBytes,
		}
		out := encodeRTFrame(resp)
		_, _ = conn.WriteToUDP(out, remote)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      remote.String(),
			FC:        "RT-IO",
			Summary:   fmt.Sprintf("Slot %d/%d Cycle=%d IOPS=0x%02X IOCS=0x%02X In=%s", f.Slot, f.Subslot, resp.CycleCounter, iops, iocs, formatHex(inBytes)),
			RawHex:    formatHex(out),
			Fields:    DescribeRTFields(resp),
		})
	}
}
