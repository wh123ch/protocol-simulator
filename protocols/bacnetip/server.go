package bacnetip

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type covSub struct {
	Peer      *net.UDPAddr
	ProcessID uint32
	ObjID     ObjectID
	Confirmed bool
	ExpiresAt time.Time // zero = indefinite
}

type fdtEntry struct {
	Addr      *net.UDPAddr
	TTL       uint16
	ExpiresAt time.Time
}

type bdtEntry struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
	Mask string `json:"mask"`
}

type ServerStats struct {
	Requests       uint64 `json:"requests"`
	WhoIsCount     uint64 `json:"whoIsCount"`
	ReadCount      uint64 `json:"readCount"`
	WriteCount     uint64 `json:"writeCount"`
	COVSent        uint64 `json:"covSent"`
	ErrorCount     uint64 `json:"errorCount"`
	ActiveCOVSubs  int    `json:"activeCovSubs"`
	ForeignDevices int    `json:"foreignDevices"`
	CommState      string `json:"commState"`
}

type Server struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ServerConfig
	objects   map[ObjectID]*BACnetObject
	objOrder  []ObjectID
	subs      []covSub
	fdt       map[string]fdtEntry
	bdt       []bdtEntry
	commState uint32 // 0=enable, 1=disable, 2=disable-initiation
	dbRev     uint32
	stats     ServerStats

	conn       *net.UDPConn
	listenAddr string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:    host,
		objects: make(map[ObjectID]*BACnetObject),
		fdt:     make(map[string]fdtEntry),
		dbRev:   1,
	}
	s.ApplyConfig(DefaultServerConfig())
	return s
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Host == "" {
		cfg.Host = "0.0.0.0"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.MaxAPDU < 50 {
		cfg.MaxAPDU = 1476
	}
	if cfg.SimIntervalMs < 200 {
		cfg.SimIntervalMs = 2000
	}
	s.cfg = cfg
	s.objects = make(map[ObjectID]*BACnetObject)
	s.objOrder = nil
	for _, o := range cfg.Objects {
		cp := o
		cp.EnsurePriorityArray()
		oid := cp.OID()
		s.objects[oid] = &cp
		s.objOrder = append(s.objOrder, oid)
	}
	s.dbRev++
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Objects = make([]BACnetObject, 0, len(s.objOrder))
	for _, oid := range s.objOrder {
		if o, ok := s.objects[oid]; ok {
			cp.Objects = append(cp.Objects, *o)
		}
	}
	return cp
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListObjects() []BACnetObject {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BACnetObject, 0, len(s.objOrder))
	for _, oid := range s.objOrder {
		if o, ok := s.objects[oid]; ok {
			out = append(out, *o)
		}
	}
	return out
}

func (s *Server) ListForeignDevices() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	var out []map[string]any
	for k, e := range s.fdt {
		rem := int(time.Until(e.ExpiresAt).Seconds())
		if rem < 0 {
			continue
		}
		out = append(out, map[string]any{"addr": k, "ttl": e.TTL, "remainingSec": rem})
	}
	_ = now
	return out
}

func (s *Server) ListCOVSubs() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []map[string]any
	for _, sub := range s.subs {
		rem := -1
		if !sub.ExpiresAt.IsZero() {
			rem = int(time.Until(sub.ExpiresAt).Seconds())
			if rem < 0 {
				continue
			}
		}
		out = append(out, map[string]any{
			"peer":         sub.Peer.String(),
			"processId":    sub.ProcessID,
			"object":       sub.ObjID.String(),
			"confirmed":    sub.Confirmed,
			"remainingSec": rem,
		})
	}
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.stats
	st.ActiveCOVSubs = len(s.subs)
	st.ForeignDevices = len(s.fdt)
	switch s.commState {
	case 0:
		st.CommState = "ENABLE"
	case 1:
		st.CommState = "DISABLE"
	default:
		st.CommState = "DISABLE_INITIATION"
	}
	return st
}

func (s *Server) UpdateObjectValue(objType uint16, instance uint32, val Value, priority int) error {
	s.mu.Lock()
	o, ok := s.objects[ObjectID{Type: objType, Instance: instance}]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("对象不存在: %s:%d", "Object does not exist: %s:%d"), ObjectTypeName(objType), instance)
	}
	old := o.PresentValue
	if o.Commandable && priority >= 1 && priority <= 16 {
		o.EnsurePriorityArray()
		if val.Kind == "null" {
			o.PriorityArray[priority-1] = PrioritySlot{}
		} else {
			o.PriorityArray[priority-1] = PrioritySlot{Active: true, Value: val}
		}
		o.RecomputePresentValue()
	} else {
		o.PresentValue = val
	}
	cur := *o
	s.mu.Unlock()

	if old.Display() != cur.PresentValue.Display() {
		s.notifyCOV(cur)
	}
	s.emitObjects()
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.conn != nil {
		s.mu.Unlock()
		return nil
	}
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.conn = conn
	s.listenAddr = conn.LocalAddr().String()
	s.stopCh = make(chan struct{})
	s.commState = 0
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("BACnet/IP 服务端已监听 UDP %s (Device:%d %s)", "BACnet/IP server listening on UDP %s (Device:%d %s)"), s.listenAddr, s.cfg.DeviceID, s.cfg.DeviceName))
	s.wg.Add(2)
	go s.readLoop(conn, s.stopCh)
	go s.simLoop(s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	conn := s.conn
	ch := s.stopCh
	s.conn = nil
	s.listenAddr = ""
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", core.Tr("BACnet/IP 服务端已停止", "BACnet/IP server stopped"))
	return nil
}

func (s *Server) readLoop(conn *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.handlePacket(remote, pkt)
	}
}

func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	tick := 0
	for {
		s.mu.RLock()
		iv := time.Duration(s.cfg.SimIntervalMs) * time.Millisecond
		enabled := s.cfg.AutoSimEnabled
		s.mu.RUnlock()
		if iv < 200*time.Millisecond {
			iv = 2 * time.Second
		}
		select {
		case <-stopCh:
			return
		case <-time.After(iv):
			if !enabled {
				continue
			}
			tick++
			var changed []BACnetObject
			s.mu.Lock()
			for _, oid := range s.objOrder {
				o := s.objects[oid]
				if !o.AutoSim || o.OutOfService {
					continue
				}
				switch o.Type {
				case ObjAnalogInput, ObjAnalogOutput, ObjAnalogValue:
					base := 22.0
					val := math.Round((base+3.5*math.Sin(float64(tick)*0.3))*100) / 100
					o.PresentValue = Value{Kind: "real", Float: val}
					changed = append(changed, *o)
				case ObjBinaryInput, ObjBinaryOutput, ObjBinaryValue:
					next := uint64(0)
					if tick%2 == 1 {
						next = 1
					}
					o.PresentValue = Value{Kind: "enum", Uint: next}
					changed = append(changed, *o)
				}
			}
			s.mu.Unlock()
			for _, o := range changed {
				s.notifyCOV(o)
			}
			if len(changed) > 0 {
				s.emitObjects()
			}
		}
	}
}

func (s *Server) handlePacket(remote *net.UDPAddr, raw []byte) {
	fc, sum := DescribeAPDU(raw)
	s.logFrame(core.DirRX, remote.String(), fc, sum, raw, false)

	bf, err := DecodeBVLC(raw)
	if err != nil {
		s.mu.Lock()
		s.stats.ErrorCount++
		s.mu.Unlock()
		return
	}

	switch bf.Function {
	case BVLCRegisterForeignDevice:
		if len(bf.Payload) < 2 {
			s.sendBVLCResult(remote, BVLCResultRegisterForeignDevNAK)
			return
		}
		ttl := binary.BigEndian.Uint16(bf.Payload[:2])
		s.mu.Lock()
		s.fdt[remote.String()] = fdtEntry{Addr: remote, TTL: ttl, ExpiresAt: time.Now().Add(time.Duration(ttl+30) * time.Second)}
		s.mu.Unlock()
		s.sendBVLCResult(remote, BVLCResultSuccess)
		return
	case BVLCReadForeignDeviceTable:
		s.mu.RLock()
		var p []byte
		for _, e := range s.fdt {
			rem := int(time.Until(e.ExpiresAt).Seconds())
			if rem < 0 {
				continue
			}
			ip4 := e.Addr.IP.To4()
			if ip4 == nil {
				ip4 = net.IPv4zero.To4()
			}
			var ent [10]byte
			copy(ent[0:4], ip4)
			binary.BigEndian.PutUint16(ent[4:6], uint16(e.Addr.Port))
			binary.BigEndian.PutUint16(ent[6:8], e.TTL)
			binary.BigEndian.PutUint16(ent[8:10], uint16(rem))
			p = append(p, ent[:]...)
		}
		s.mu.RUnlock()
		s.sendRaw(remote, EncodeBVLC(BVLCReadForeignDeviceTableAck, p))
		return
	case BVLCDeleteForeignDeviceTableEnt:
		if len(bf.Payload) == 6 {
			ip := net.IPv4(bf.Payload[0], bf.Payload[1], bf.Payload[2], bf.Payload[3])
			port := binary.BigEndian.Uint16(bf.Payload[4:6])
			key := fmt.Sprintf("%s:%d", ip.String(), port)
			s.mu.Lock()
			_, ok := s.fdt[key]
			delete(s.fdt, key)
			s.mu.Unlock()
			if ok {
				s.sendBVLCResult(remote, BVLCResultSuccess)
			} else {
				s.sendBVLCResult(remote, BVLCResultDeleteFDTNAK)
			}
			return
		}
		s.sendBVLCResult(remote, BVLCResultDeleteFDTNAK)
		return
	case BVLCWriteBroadcastDistTable:
		if len(bf.Payload)%10 != 0 {
			s.sendBVLCResult(remote, BVLCResultWriteBDTNAK)
			return
		}
		var list []bdtEntry
		for i := 0; i < len(bf.Payload); i += 10 {
			ip := net.IPv4(bf.Payload[i], bf.Payload[i+1], bf.Payload[i+2], bf.Payload[i+3]).String()
			port := binary.BigEndian.Uint16(bf.Payload[i+4 : i+6])
			mask := net.IPv4(bf.Payload[i+6], bf.Payload[i+7], bf.Payload[i+8], bf.Payload[i+9]).String()
			list = append(list, bdtEntry{IP: ip, Port: port, Mask: mask})
		}
		s.mu.Lock()
		s.bdt = list
		s.mu.Unlock()
		s.sendBVLCResult(remote, BVLCResultSuccess)
		return
	case BVLCReadBroadcastDistTable:
		s.mu.RLock()
		var p []byte
		for _, e := range s.bdt {
			ip4 := net.ParseIP(e.IP).To4()
			mk := net.ParseIP(e.Mask).To4()
			if ip4 == nil || mk == nil {
				continue
			}
			var ent [10]byte
			copy(ent[0:4], ip4)
			binary.BigEndian.PutUint16(ent[4:6], e.Port)
			copy(ent[6:10], mk)
			p = append(p, ent[:]...)
		}
		s.mu.RUnlock()
		s.sendRaw(remote, EncodeBVLC(BVLCReadBroadcastDistTableAck, p))
		return
	case BVLCDistributeBroadcastToNet:
		s.forwardToFDT(remote, bf.Payload)
		// Also process locally
	case BVLCOriginalUnicastNPDU, BVLCOriginalBroadcastNPDU, BVLCForwardedNPDU:
		// continue to NPDU/APDU
	default:
		return
	}

	npdu, err := DecodeNPDU(bf.Payload)
	if err != nil || npdu.IsNetworkMsg || len(npdu.APDU) == 0 {
		return
	}
	s.mu.Lock()
	s.stats.Requests++
	s.mu.Unlock()

	apdu := npdu.APDU
	ptype := apdu[0] & 0xF0
	switch ptype {
	case PDUUnconfirmedRequest:
		if len(apdu) >= 2 {
			s.handleUnconfirmed(remote, bf.Function == BVLCOriginalBroadcastNPDU, apdu[1], apdu[2:])
		}
	case PDUConfirmedRequest:
		off := 2
		if apdu[0]&0x08 != 0 {
			off += 2 // skip sequence & proposed window
		}
		if len(apdu) > off+1 {
			s.handleConfirmed(remote, apdu[off], apdu[off+1], apdu[off+2:])
		}
	}
}

func (s *Server) forwardToFDT(origin *net.UDPAddr, npdu []byte) {
	pkt := EncodeForwardedNPDU(origin.IP, uint16(origin.Port), npdu)
	s.mu.RLock()
	now := time.Now()
	var targets []*net.UDPAddr
	for _, e := range s.fdt {
		if now.Before(e.ExpiresAt) && e.Addr.String() != origin.String() {
			targets = append(targets, e.Addr)
		}
	}
	s.mu.RUnlock()
	for _, t := range targets {
		s.sendRaw(t, pkt)
	}
}

func (s *Server) handleUnconfirmed(remote *net.UDPAddr, isBroadcast bool, svc byte, body []byte) {
	s.mu.RLock()
	comm := s.commState
	devID := s.cfg.DeviceID
	devName := s.cfg.DeviceName
	vendorID := s.cfg.VendorID
	maxAPDU := s.cfg.MaxAPDU
	s.mu.RUnlock()

	switch svc {
	case USvcWhoIs:
		if comm == 1 {
			return
		}
		s.mu.Lock()
		s.stats.WhoIsCount++
		s.mu.Unlock()
		var low, high uint32
		hasRange := false
		if len(body) > 0 {
			t0, err := DecodeTag(body)
			if err == nil && t0.Context && t0.Number == 0 && t0.HeaderLen+int(t0.Length) <= len(body) {
				low = uint32(decodeUnsigned(body[t0.HeaderLen : t0.HeaderLen+int(t0.Length)]))
				rest := body[t0.HeaderLen+int(t0.Length):]
				t1, err2 := DecodeTag(rest)
				if err2 == nil && t1.Context && t1.Number == 1 && t1.HeaderLen+int(t1.Length) <= len(rest) {
					high = uint32(decodeUnsigned(rest[t1.HeaderLen : t1.HeaderLen+int(t1.Length)]))
					hasRange = true
				}
			}
		}
		if hasRange && (devID < low || devID > high) {
			return
		}
		var p []byte
		p = AppendAppObjectID(p, ObjectID{Type: ObjDevice, Instance: devID})
		p = AppendAppUnsigned(p, uint64(maxAPDU))
		p = AppendAppEnumerated(p, 3) // no-segmentation
		p = AppendAppUnsigned(p, uint64(vendorID))
		fn := BVLCOriginalUnicastNPDU
		if isBroadcast {
			fn = BVLCOriginalBroadcastNPDU
		}
		s.sendRaw(remote, EncodeBVLC(fn, EncodeNPDU(false, EncodeUnconfirmedRequest(USvcIAm, p))))

	case USvcWhoHas:
		if comm == 1 {
			return
		}
		pos := 0
		var wantOID *ObjectID
		var wantName string
		for pos < len(body) {
			t, err := DecodeTag(body[pos:])
			if err != nil {
				break
			}
			end := pos + t.HeaderLen + int(t.Length)
			if end > len(body) {
				break
			}
			data := body[pos+t.HeaderLen : end]
			if t.Context && t.Number == 2 && len(data) == 4 {
				oid := DecodeObjectID(binary.BigEndian.Uint32(data))
				wantOID = &oid
			} else if t.Context && t.Number == 3 && len(data) >= 1 {
				wantName = string(data[1:])
			}
			pos = end
		}
		s.mu.RLock()
		var matched *BACnetObject
		if wantOID != nil && wantOID.Type == ObjDevice && wantOID.Instance == devID {
			s.mu.RUnlock()
			s.sendIHave(remote, *wantOID, devName, devID)
			return
		}
		if wantName != "" && strings.EqualFold(wantName, devName) {
			s.mu.RUnlock()
			s.sendIHave(remote, ObjectID{Type: ObjDevice, Instance: devID}, devName, devID)
			return
		}
		for _, oid := range s.objOrder {
			o := s.objects[oid]
			if (wantOID != nil && oid == *wantOID) || (wantName != "" && strings.EqualFold(o.Name, wantName)) {
				cp := *o
				matched = &cp
				break
			}
		}
		s.mu.RUnlock()
		if matched != nil {
			s.sendIHave(remote, matched.OID(), matched.Name, devID)
		}

	case USvcTimeSynchronization, USvcUTCTimeSynchronization:
		s.logSys("TIMESYNC", fmt.Sprintf(core.Tr("收到 %s 来自 %s", "Received %s from %s"), ServiceName(false, svc), remote.String()))
	}
}

func (s *Server) sendIHave(remote *net.UDPAddr, objID ObjectID, name string, devID uint32) {
	var p []byte
	p = AppendAppObjectID(p, ObjectID{Type: ObjDevice, Instance: devID})
	p = AppendAppObjectID(p, objID)
	p = AppendAppString(p, name)
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeUnconfirmedRequest(USvcIHave, p))))
}

func (s *Server) handleConfirmed(remote *net.UDPAddr, invokeID, svc byte, body []byte) {
	s.mu.RLock()
	comm := s.commState
	s.mu.RUnlock()
	if comm == 1 && svc != SvcDeviceCommControl && svc != SvcReinitializeDevice {
		s.sendError(remote, invokeID, svc, ErrClassServices, ErrCodeCommDisabled)
		return
	}

	switch svc {
	case SvcReadProperty:
		s.handleReadProperty(remote, invokeID, body)
	case SvcReadPropertyMultiple:
		s.handleReadPropertyMultiple(remote, invokeID, body)
	case SvcWriteProperty:
		s.handleWriteProperty(remote, invokeID, body)
	case SvcWritePropertyMultiple:
		s.handleWritePropertyMultiple(remote, invokeID, body)
	case SvcSubscribeCOV:
		s.handleSubscribeCOV(remote, invokeID, body)
	case SvcAtomicReadFile:
		s.handleAtomicReadFile(remote, invokeID, body)
	case SvcAtomicWriteFile:
		s.handleAtomicWriteFile(remote, invokeID, body)
	case SvcCreateObject:
		s.handleCreateObject(remote, invokeID, body)
	case SvcDeleteObject:
		s.handleDeleteObject(remote, invokeID, body)
	case SvcDeviceCommControl:
		s.handleDCC(remote, invokeID, body)
	case SvcReinitializeDevice:
		s.handleReinit(remote, invokeID, body)
	default:
		s.sendError(remote, invokeID, svc, ErrClassServices, ErrCodeOptionalFuncNotSup)
	}
}

func (s *Server) readPropertyEncoded(oid ObjectID, propID uint32, hasIdx bool, arrIdx uint32) ([]byte, uint32, uint32) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if oid.Type == ObjDevice && oid.Instance == s.cfg.DeviceID {
		var out []byte
		switch propID {
		case PropObjectIdentifier:
			out = AppendAppObjectID(out, oid)
		case PropObjectName:
			out = AppendAppString(out, s.cfg.DeviceName)
		case PropObjectType:
			out = AppendAppEnumerated(out, uint32(ObjDevice))
		case PropSystemStatus:
			out = AppendAppEnumerated(out, 0) // operational
		case PropVendorName:
			out = AppendAppString(out, s.cfg.VendorName)
		case PropVendorIdentifier:
			out = AppendAppUnsigned(out, uint64(s.cfg.VendorID))
		case PropModelName:
			out = AppendAppString(out, s.cfg.ModelName)
		case PropFirmwareRevision:
			out = AppendAppString(out, s.cfg.FirmwareRevision)
		case PropAppSoftwareVersion:
			out = AppendAppString(out, s.cfg.AppVersion)
		case PropProtocolVersion:
			out = AppendAppUnsigned(out, 1)
		case PropProtocolRevision:
			out = AppendAppUnsigned(out, 19)
		case PropMaxAPDULength:
			out = AppendAppUnsigned(out, uint64(s.cfg.MaxAPDU))
		case PropSegmentation:
			out = AppendAppEnumerated(out, 3) // no-segmentation
		case PropDatabaseRevision:
			out = AppendAppUnsigned(out, uint64(s.dbRev))
		case PropObjectList:
			list := append([]ObjectID{{Type: ObjDevice, Instance: s.cfg.DeviceID}}, s.objOrder...)
			if hasIdx {
				if arrIdx == 0 {
					out = AppendAppUnsigned(out, uint64(len(list)))
				} else if int(arrIdx) <= len(list) {
					out = AppendAppObjectID(out, list[arrIdx-1])
				} else {
					return nil, ErrClassProperty, ErrCodeInvalidArrayIndex
				}
			} else {
				for _, item := range list {
					out = AppendAppObjectID(out, item)
				}
			}
		default:
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		return out, 0, 0
	}

	o, ok := s.objects[oid]
	if !ok {
		return nil, ErrClassObject, ErrCodeUnknownObject
	}
	var out []byte
	switch propID {
	case PropObjectIdentifier:
		out = AppendAppObjectID(out, oid)
	case PropObjectName:
		out = AppendAppString(out, o.Name)
	case PropObjectType:
		out = AppendAppEnumerated(out, uint32(o.Type))
	case PropDescription:
		out = AppendAppString(out, o.Description)
	case PropPresentValue:
		if o.Type == ObjFile {
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		out = EncodeValue(out, o.PresentValue)
	case PropStatusFlags:
		b := byte(0)
		if o.OutOfService {
			b |= 0x10 // bit 3 out-of-service
		}
		out = AppendAppBitString(out, 4, []byte{b})
	case PropOutOfService:
		out = AppendAppBool(out, o.OutOfService)
	case PropUnits:
		out = AppendAppEnumerated(out, o.Units)
	case PropCOVIncrement:
		out = AppendAppReal(out, float32(o.COVIncrement))
	case PropNumberOfStates:
		out = AppendAppUnsigned(out, uint64(o.NumberOfStates))
	case PropRelinquishDefault:
		if !o.Commandable || o.RelinquishDefault == nil {
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		out = EncodeValue(out, *o.RelinquishDefault)
	case PropPriorityArray:
		if !o.Commandable {
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		slots := o.PriorityArray
		if len(slots) != 16 {
			slots = make([]PrioritySlot, 16)
		}
		if hasIdx {
			if arrIdx == 0 {
				out = AppendAppUnsigned(out, 16)
			} else if arrIdx <= 16 {
				if slots[arrIdx-1].Active {
					out = EncodeValue(out, slots[arrIdx-1].Value)
				} else {
					out = AppendNull(out)
				}
			} else {
				return nil, ErrClassProperty, ErrCodeInvalidArrayIndex
			}
		} else {
			for i := 0; i < 16; i++ {
				if slots[i].Active {
					out = EncodeValue(out, slots[i].Value)
				} else {
					out = AppendNull(out)
				}
			}
		}
	case PropFileSize:
		if o.Type != ObjFile {
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		out = AppendAppUnsigned(out, uint64(len(o.FileContent)))
	case PropFileType:
		if o.Type != ObjFile {
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		out = AppendAppString(out, o.FileType)
	case PropFileAccessMethod:
		if o.Type != ObjFile {
			return nil, ErrClassProperty, ErrCodeUnknownProperty
		}
		out = AppendAppEnumerated(out, 1) // stream-access
	default:
		return nil, ErrClassProperty, ErrCodeUnknownProperty
	}
	return out, 0, 0
}

func (s *Server) handleReadProperty(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var oid ObjectID
	var propID uint32
	var hasOID, hasProp, hasIdx bool
	var arrIdx uint32
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			s.sendError(remote, invokeID, SvcReadProperty, ErrClassServices, ErrCodeMissingReqParam)
			return
		}
		end := pos + t.HeaderLen + int(t.Length)
		if end > len(body) {
			s.sendError(remote, invokeID, SvcReadProperty, ErrClassServices, ErrCodeMissingReqParam)
			return
		}
		d := body[pos+t.HeaderLen : end]
		if t.Context {
			switch t.Number {
			case 0:
				if len(d) == 4 {
					oid = DecodeObjectID(binary.BigEndian.Uint32(d))
					hasOID = true
				}
			case 1:
				propID = uint32(decodeUnsigned(d))
				hasProp = true
			case 2:
				arrIdx = uint32(decodeUnsigned(d))
				hasIdx = true
			}
		}
		pos = end
	}
	if !hasOID || !hasProp {
		s.sendError(remote, invokeID, SvcReadProperty, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	valBytes, ec, er := s.readPropertyEncoded(oid, propID, hasIdx, arrIdx)
	if len(valBytes) == 0 && (ec != 0 || er != 0) {
		s.sendError(remote, invokeID, SvcReadProperty, ec, er)
		return
	}
	s.mu.Lock()
	s.stats.ReadCount++
	s.mu.Unlock()

	var p []byte
	p = AppendCtxObjectID(p, 0, oid)
	p = AppendCtxEnumerated(p, 1, propID)
	if hasIdx {
		p = AppendCtxUnsigned(p, 2, uint64(arrIdx))
	}
	p = AppendOpeningTag(p, 3)
	p = append(p, valBytes...)
	p = AppendClosingTag(p, 3)
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeComplexACK(invokeID, SvcReadProperty, p))))
}

func (s *Server) handleReadPropertyMultiple(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var resp []byte
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil || !t.Context || t.Number != 0 {
			break
		}
		oidBytes := body[pos+t.HeaderLen : pos+t.HeaderLen+int(t.Length)]
		if len(oidBytes) != 4 {
			break
		}
		oid := DecodeObjectID(binary.BigEndian.Uint32(oidBytes))
		pos += t.HeaderLen + int(t.Length)
		to, err := DecodeTag(body[pos:])
		if err != nil || !to.Context || !to.Opening || to.Number != 1 {
			break
		}
		pos += to.HeaderLen

		resp = AppendCtxObjectID(resp, 0, oid)
		resp = AppendOpeningTag(resp, 1)
		for pos < len(body) {
			tp, err := DecodeTag(body[pos:])
			if err != nil {
				break
			}
			if tp.Context && tp.Closing && tp.Number == 1 {
				pos += tp.HeaderLen
				break
			}
			if tp.Context && tp.Number == 0 {
				propID := uint32(decodeUnsigned(body[pos+tp.HeaderLen : pos+tp.HeaderLen+int(tp.Length)]))
				pos += tp.HeaderLen + int(tp.Length)
				var hasIdx bool
				var arrIdx uint32
				if pos < len(body) {
					ti, err2 := DecodeTag(body[pos:])
					if err2 == nil && ti.Context && ti.Number == 1 {
						arrIdx = uint32(decodeUnsigned(body[pos+ti.HeaderLen : pos+ti.HeaderLen+int(ti.Length)]))
						hasIdx = true
						pos += ti.HeaderLen + int(ti.Length)
					}
				}
				resp = AppendCtxEnumerated(resp, 2, propID)
				if hasIdx {
					resp = AppendCtxUnsigned(resp, 3, uint64(arrIdx))
				}
				valBytes, ec, er := s.readPropertyEncoded(oid, propID, hasIdx, arrIdx)
				if ec != 0 || er != 0 {
					resp = AppendOpeningTag(resp, 5) // property-access-error
					resp = AppendAppEnumerated(resp, ec)
					resp = AppendAppEnumerated(resp, er)
					resp = AppendClosingTag(resp, 5)
				} else {
					resp = AppendOpeningTag(resp, 4) // property-value
					resp = append(resp, valBytes...)
					resp = AppendClosingTag(resp, 4)
				}
			} else {
				break
			}
		}
		resp = AppendClosingTag(resp, 1)
	}
	s.mu.Lock()
	s.stats.ReadCount++
	s.mu.Unlock()
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeComplexACK(invokeID, SvcReadPropertyMultiple, resp))))
}

func (s *Server) writePropertyInternal(oid ObjectID, propID uint32, val Value, hasPrio bool, prio uint32) (uint32, uint32) {
	s.mu.Lock()
	if oid.Type == ObjDevice && oid.Instance == s.cfg.DeviceID {
		s.mu.Unlock()
		return ErrClassProperty, ErrCodeWriteAccessDenied
	}
	o, ok := s.objects[oid]
	if !ok {
		s.mu.Unlock()
		return ErrClassObject, ErrCodeUnknownObject
	}
	if propID == PropOutOfService {
		if val.Kind != "bool" {
			s.mu.Unlock()
			return ErrClassProperty, ErrCodeInvalidDataType
		}
		o.OutOfService = val.Bool
		o.RecomputePresentValue()
		cp := *o
		s.mu.Unlock()
		s.notifyCOV(cp)
		s.emitObjects()
		return 0, 0
	}
	if propID == PropDescription {
		o.Description = val.Str
		s.mu.Unlock()
		s.emitObjects()
		return 0, 0
	}
	if propID != PropPresentValue {
		s.mu.Unlock()
		return ErrClassProperty, ErrCodeWriteAccessDenied
	}
	if !o.Writable {
		s.mu.Unlock()
		return ErrClassProperty, ErrCodeWriteAccessDenied
	}
	old := o.PresentValue.Display()
	if o.Commandable {
		p := uint32(16)
		if hasPrio && prio >= 1 && prio <= 16 {
			p = prio
		}
		o.EnsurePriorityArray()
		if val.Kind == "null" {
			o.PriorityArray[p-1] = PrioritySlot{}
		} else {
			o.PriorityArray[p-1] = PrioritySlot{Active: true, Value: val}
		}
		o.RecomputePresentValue()
	} else {
		if val.Kind == "null" {
			s.mu.Unlock()
			return ErrClassProperty, ErrCodeInvalidDataType
		}
		o.PresentValue = val
	}
	s.stats.WriteCount++
	cp := *o
	s.mu.Unlock()

	if cp.PresentValue.Display() != old {
		s.notifyCOV(cp)
	}
	s.emitObjects()
	return 0, 0
}

func (s *Server) handleWriteProperty(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var oid ObjectID
	var propID uint32
	var val Value
	var hasOID, hasProp, hasVal, hasPrio bool
	var prio uint32
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			s.sendError(remote, invokeID, SvcWriteProperty, ErrClassServices, ErrCodeMissingReqParam)
			return
		}
		if t.Context && t.Opening && t.Number == 3 {
			pos += t.HeaderLen
			vs, n, err := DecodeValueList(body[pos:], 3)
			if err != nil || len(vs) == 0 {
				s.sendError(remote, invokeID, SvcWriteProperty, ErrClassProperty, ErrCodeInvalidDataType)
				return
			}
			val = vs[0]
			hasVal = true
			pos += n
			continue
		}
		end := pos + t.HeaderLen + int(t.Length)
		if end > len(body) {
			break
		}
		d := body[pos+t.HeaderLen : end]
		if t.Context {
			switch t.Number {
			case 0:
				if len(d) == 4 {
					oid = DecodeObjectID(binary.BigEndian.Uint32(d))
					hasOID = true
				}
			case 1:
				propID = uint32(decodeUnsigned(d))
				hasProp = true
			case 4:
				prio = uint32(decodeUnsigned(d))
				hasPrio = true
			}
		}
		pos = end
	}
	if !hasOID || !hasProp || !hasVal {
		s.sendError(remote, invokeID, SvcWriteProperty, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	if ec, er := s.writePropertyInternal(oid, propID, val, hasPrio, prio); ec != 0 || er != 0 {
		s.sendError(remote, invokeID, SvcWriteProperty, ec, er)
		return
	}
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(invokeID, SvcWriteProperty))))
}

func (s *Server) handleWritePropertyMultiple(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil || !t.Context || t.Number != 0 {
			break
		}
		oid := DecodeObjectID(binary.BigEndian.Uint32(body[pos+t.HeaderLen : pos+t.HeaderLen+4]))
		pos += t.HeaderLen + int(t.Length)
		to, err := DecodeTag(body[pos:])
		if err != nil || !to.Context || !to.Opening || to.Number != 1 {
			break
		}
		pos += to.HeaderLen
		for pos < len(body) {
			tp, err := DecodeTag(body[pos:])
			if err != nil {
				break
			}
			if tp.Context && tp.Closing && tp.Number == 1 {
				pos += tp.HeaderLen
				break
			}
			var propID uint32
			var val Value
			var hasPrio bool
			var prio uint32
			if tp.Context && tp.Number == 0 {
				propID = uint32(decodeUnsigned(body[pos+tp.HeaderLen : pos+tp.HeaderLen+int(tp.Length)]))
				pos += tp.HeaderLen + int(tp.Length)
			}
			for pos < len(body) {
				tn, err2 := DecodeTag(body[pos:])
				if err2 != nil {
					break
				}
				if tn.Context && tn.Number == 0 {
					break
				}
				if tn.Context && tn.Closing && tn.Number == 1 {
					break
				}
				if tn.Context && tn.Opening && tn.Number == 2 {
					pos += tn.HeaderLen
					vs, n, err3 := DecodeValueList(body[pos:], 2)
					if err3 == nil && len(vs) > 0 {
						val = vs[0]
					}
					pos += n
					continue
				}
				if tn.Context && tn.Number == 3 {
					prio = uint32(decodeUnsigned(body[pos+tn.HeaderLen : pos+tn.HeaderLen+int(tn.Length)]))
					hasPrio = true
				}
				pos += tn.HeaderLen + int(tn.Length)
			}
			if ec, er := s.writePropertyInternal(oid, propID, val, hasPrio, prio); ec != 0 || er != 0 {
				s.sendError(remote, invokeID, SvcWritePropertyMultiple, ec, er)
				return
			}
		}
	}
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(invokeID, SvcWritePropertyMultiple))))
}

func (s *Server) handleSubscribeCOV(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var pid uint32
	var oid ObjectID
	var hasOID, hasConfirmed, confirmed, hasLife bool
	var life uint32
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			break
		}
		end := pos + t.HeaderLen + int(t.Length)
		d := body[pos+t.HeaderLen : end]
		if t.Context {
			switch t.Number {
			case 0:
				pid = uint32(decodeUnsigned(d))
			case 1:
				if len(d) == 4 {
					oid = DecodeObjectID(binary.BigEndian.Uint32(d))
					hasOID = true
				}
			case 2:
				hasConfirmed = true
				confirmed = len(d) > 0 && d[0] != 0
			case 3:
				hasLife = true
				life = uint32(decodeUnsigned(d))
			}
		}
		pos = end
	}
	if !hasOID {
		s.sendError(remote, invokeID, SvcSubscribeCOV, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	s.mu.Lock()
	o, ok := s.objects[oid]
	if !ok {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcSubscribeCOV, ErrClassObject, ErrCodeUnknownObject)
		return
	}
	// Remove existing match
	next := s.subs[:0]
	for _, sub := range s.subs {
		if !(sub.Peer.String() == remote.String() && sub.ProcessID == pid && sub.ObjID == oid) {
			next = append(next, sub)
		}
	}
	s.subs = next
	cancel := !hasConfirmed && !hasLife
	var cur BACnetObject
	if !cancel {
		sub := covSub{Peer: remote, ProcessID: pid, ObjID: oid, Confirmed: confirmed}
		if life > 0 {
			sub.ExpiresAt = time.Now().Add(time.Duration(life) * time.Second)
		}
		s.subs = append(s.subs, sub)
		cur = *o
	}
	s.mu.Unlock()

	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(invokeID, SvcSubscribeCOV))))
	if !cancel {
		s.sendCOVToSub(s.subs[len(s.subs)-1], cur)
	}
}

func (s *Server) notifyCOV(o BACnetObject) {
	s.mu.RLock()
	now := time.Now()
	var targets []covSub
	for _, sub := range s.subs {
		if sub.ObjID == o.OID() && (sub.ExpiresAt.IsZero() || now.Before(sub.ExpiresAt)) {
			targets = append(targets, sub)
		}
	}
	s.mu.RUnlock()
	for _, sub := range targets {
		s.sendCOVToSub(sub, o)
	}
}

func (s *Server) sendCOVToSub(sub covSub, o BACnetObject) {
	s.mu.RLock()
	devID := s.cfg.DeviceID
	s.mu.RUnlock()
	rem := uint64(0)
	if !sub.ExpiresAt.IsZero() {
		r := int64(time.Until(sub.ExpiresAt).Seconds())
		if r > 0 {
			rem = uint64(r)
		}
	}
	var p []byte
	p = AppendCtxUnsigned(p, 0, uint64(sub.ProcessID))
	p = AppendCtxObjectID(p, 1, ObjectID{Type: ObjDevice, Instance: devID})
	p = AppendCtxObjectID(p, 2, o.OID())
	p = AppendCtxUnsigned(p, 3, rem)
	p = AppendOpeningTag(p, 4)
	p = AppendCtxEnumerated(p, 0, PropPresentValue)
	p = AppendOpeningTag(p, 2)
	p = EncodeValue(p, o.PresentValue)
	p = AppendClosingTag(p, 2)
	p = AppendCtxEnumerated(p, 0, PropStatusFlags)
	p = AppendOpeningTag(p, 2)
	p = AppendAppBitString(p, 4, []byte{0})
	p = AppendClosingTag(p, 2)
	p = AppendClosingTag(p, 4)

	var apdu []byte
	if sub.Confirmed {
		apdu = EncodeConfirmedRequest(byte(time.Now().UnixNano()&0xFF), SvcConfirmedCOVNotification, p)
	} else {
		apdu = EncodeUnconfirmedRequest(USvcUnconfirmedCOVNotification, p)
	}
	s.mu.Lock()
	s.stats.COVSent++
	s.mu.Unlock()
	s.sendRaw(sub.Peer, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(sub.Confirmed, apdu)))
}

func (s *Server) handleAtomicReadFile(remote *net.UDPAddr, invokeID byte, body []byte) {
	t0, err := DecodeTag(body)
	if err != nil || t0.Number != TagObjectID || t0.Length != 4 {
		s.sendError(remote, invokeID, SvcAtomicReadFile, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	oid := DecodeObjectID(binary.BigEndian.Uint32(body[t0.HeaderLen : t0.HeaderLen+4]))
	pos := t0.HeaderLen + 4
	to, err := DecodeTag(body[pos:])
	if err != nil || !to.Context || !to.Opening || (to.Number != 0 && to.Number != 1) {
		s.sendError(remote, invokeID, SvcAtomicReadFile, ErrClassServices, ErrCodeInvalidFileAccess)
		return
	}
	isRecord := to.Number == 1
	pos += to.HeaderLen
	tStart, err := DecodeTag(body[pos:])
	if err != nil {
		s.sendError(remote, invokeID, SvcAtomicReadFile, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	start := decodeSigned(body[pos+tStart.HeaderLen : pos+tStart.HeaderLen+int(tStart.Length)])
	pos += tStart.HeaderLen + int(tStart.Length)
	tCount, err := DecodeTag(body[pos:])
	if err != nil {
		s.sendError(remote, invokeID, SvcAtomicReadFile, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	count := int(decodeUnsigned(body[pos+tCount.HeaderLen : pos+tCount.HeaderLen+int(tCount.Length)]))

	s.mu.RLock()
	o, ok := s.objects[oid]
	var data []byte
	if ok && o.Type == ObjFile {
		data = []byte(o.FileContent)
	}
	s.mu.RUnlock()
	if !ok || o.Type != ObjFile {
		s.sendError(remote, invokeID, SvcAtomicReadFile, ErrClassObject, ErrCodeUnknownObject)
		return
	}
	if isRecord {
		eof, recs := HandleAtomicReadFileRecord(string(data), start, uint32(count))
		var p []byte
		p = AppendAppBool(p, eof)
		p = AppendOpeningTag(p, 1)
		p = AppendAppSigned(p, start)
		p = AppendAppUnsigned(p, uint64(len(recs)))
		for _, rec := range recs {
			p = AppendAppOctetString(p, []byte(rec))
		}
		p = AppendClosingTag(p, 1)
		s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeComplexACK(invokeID, SvcAtomicReadFile, p))))
		return
	}
	if start < 0 || int(start) > len(data) {
		s.sendError(remote, invokeID, SvcAtomicReadFile, ErrClassServices, ErrCodeInvalidFileStart)
		return
	}
	end := int(start) + count
	eof := false
	if end >= len(data) {
		end = len(data)
		eof = true
	}
	var p []byte
	p = AppendAppBool(p, eof)
	p = AppendOpeningTag(p, 0)
	p = AppendAppSigned(p, start)
	p = AppendAppOctetString(p, data[start:end])
	p = AppendClosingTag(p, 0)
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeComplexACK(invokeID, SvcAtomicReadFile, p))))
}

func (s *Server) handleAtomicWriteFile(remote *net.UDPAddr, invokeID byte, body []byte) {
	t0, err := DecodeTag(body)
	if err != nil || t0.Number != TagObjectID || t0.Length != 4 {
		s.sendError(remote, invokeID, SvcAtomicWriteFile, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	oid := DecodeObjectID(binary.BigEndian.Uint32(body[t0.HeaderLen : t0.HeaderLen+4]))
	pos := t0.HeaderLen + 4
	to, err := DecodeTag(body[pos:])
	if err != nil || !to.Context || !to.Opening || to.Number != 0 {
		s.sendError(remote, invokeID, SvcAtomicWriteFile, ErrClassServices, ErrCodeInvalidFileAccess)
		return
	}
	pos += to.HeaderLen
	tStart, err := DecodeTag(body[pos:])
	if err != nil {
		s.sendError(remote, invokeID, SvcAtomicWriteFile, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	start := int(decodeSigned(body[pos+tStart.HeaderLen : pos+tStart.HeaderLen+int(tStart.Length)]))
	pos += tStart.HeaderLen + int(tStart.Length)
	tData, err := DecodeTag(body[pos:])
	if err != nil || tData.Number != TagOctetString {
		s.sendError(remote, invokeID, SvcAtomicWriteFile, ErrClassProperty, ErrCodeInvalidDataType)
		return
	}
	chunk := body[pos+tData.HeaderLen : pos+tData.HeaderLen+int(tData.Length)]

	s.mu.Lock()
	o, ok := s.objects[oid]
	if !ok || o.Type != ObjFile {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcAtomicWriteFile, ErrClassObject, ErrCodeUnknownObject)
		return
	}
	if !o.Writable {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcAtomicWriteFile, ErrClassProperty, ErrCodeWriteAccessDenied)
		return
	}
	buf := []byte(o.FileContent)
	if start < 0 || start > len(buf) {
		start = len(buf)
	}
	if start+len(chunk) > len(buf) {
		next := make([]byte, start+len(chunk))
		copy(next, buf)
		copy(next[start:], chunk)
		buf = next
	} else {
		copy(buf[start:], chunk)
	}
	o.FileContent = string(buf)
	s.mu.Unlock()
	s.emitObjects()

	var p []byte
	p = AppendCtxUnsigned(p, 0, uint64(start))
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeComplexACK(invokeID, SvcAtomicWriteFile, p))))
}

func (s *Server) handleCreateObject(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var oid ObjectID
	var name string
	var hasOID bool
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			break
		}
		if t.Context && t.Opening && t.Number == 0 {
			pos += t.HeaderLen
			ts, err2 := DecodeTag(body[pos:])
			if err2 == nil && ts.Context && ts.Number == 1 && ts.Length == 4 {
				oid = DecodeObjectID(binary.BigEndian.Uint32(body[pos+ts.HeaderLen : pos+ts.HeaderLen+4]))
				hasOID = true
				pos += ts.HeaderLen + 4
			} else if err2 == nil && ts.Context && ts.Number == 0 {
				ot := uint16(decodeUnsigned(body[pos+ts.HeaderLen : pos+ts.HeaderLen+int(ts.Length)]))
				oid = ObjectID{Type: ot, Instance: s.nextInstance(ot)}
				hasOID = true
				pos += ts.HeaderLen + int(ts.Length)
			}
			continue
		}
		if t.Context && t.Closing {
			pos += t.HeaderLen
			continue
		}
		if t.Context && t.Opening && t.Number == 1 {
			pos += t.HeaderLen
			continue
		}
		if t.Context && t.Number == 0 {
			propID := uint32(decodeUnsigned(body[pos+t.HeaderLen : pos+t.HeaderLen+int(t.Length)]))
			pos += t.HeaderLen + int(t.Length)
			if pos < len(body) {
				tv, err3 := DecodeTag(body[pos:])
				if err3 == nil && tv.Context && tv.Opening && tv.Number == 2 {
					pos += tv.HeaderLen
					vs, n, err4 := DecodeValueList(body[pos:], 2)
					if err4 == nil && len(vs) > 0 && propID == PropObjectName {
						name = vs[0].Str
					}
					pos += n
					continue
				}
			}
			continue
		}
		pos += t.HeaderLen + int(t.Length)
	}
	if !hasOID {
		s.sendError(remote, invokeID, SvcCreateObject, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	s.mu.Lock()
	if _, exists := s.objects[oid]; exists {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcCreateObject, ErrClassObject, ErrCodeObjectExists)
		return
	}
	if name == "" {
		name = fmt.Sprintf("%s_%d", ObjectTypeName(oid.Type), oid.Instance)
	}
	obj := &BACnetObject{Type: oid.Type, Instance: oid.Instance, Name: name, Writable: true, PresentValue: Value{Kind: "real", Float: 0}}
	s.objects[oid] = obj
	s.objOrder = append(s.objOrder, oid)
	s.dbRev++
	s.mu.Unlock()
	s.emitObjects()
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeComplexACK(invokeID, SvcCreateObject, AppendAppObjectID(nil, oid)))))
}

func (s *Server) nextInstance(ot uint16) uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var mx uint32
	for _, oid := range s.objOrder {
		if oid.Type == ot && oid.Instance >= mx {
			mx = oid.Instance + 1
		}
	}
	return mx
}

func (s *Server) handleDeleteObject(remote *net.UDPAddr, invokeID byte, body []byte) {
	t, err := DecodeTag(body)
	if err != nil || t.Number != TagObjectID || t.Length != 4 {
		s.sendError(remote, invokeID, SvcDeleteObject, ErrClassServices, ErrCodeMissingReqParam)
		return
	}
	oid := DecodeObjectID(binary.BigEndian.Uint32(body[t.HeaderLen : t.HeaderLen+4]))
	s.mu.Lock()
	if _, ok := s.objects[oid]; !ok {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcDeleteObject, ErrClassObject, ErrCodeUnknownObject)
		return
	}
	delete(s.objects, oid)
	next := s.objOrder[:0]
	for _, x := range s.objOrder {
		if x != oid {
			next = append(next, x)
		}
	}
	s.objOrder = next
	s.dbRev++
	s.mu.Unlock()
	s.emitObjects()
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(invokeID, SvcDeleteObject))))
}

func (s *Server) handleDCC(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var state uint32
	var pwd string
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			break
		}
		end := pos + t.HeaderLen + int(t.Length)
		d := body[pos+t.HeaderLen : end]
		if t.Context {
			switch t.Number {
			case 1:
				state = uint32(decodeUnsigned(d))
			case 2:
				if len(d) >= 1 {
					pwd = string(d[1:])
				}
			}
		}
		pos = end
	}
	s.mu.Lock()
	if s.cfg.Password != "" && pwd != s.cfg.Password {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcDeviceCommControl, ErrClassSecurity, ErrCodePasswordFailure)
		return
	}
	s.commState = state
	s.mu.Unlock()
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(invokeID, SvcDeviceCommControl))))
}

func (s *Server) handleReinit(remote *net.UDPAddr, invokeID byte, body []byte) {
	pos := 0
	var pwd string
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			break
		}
		end := pos + t.HeaderLen + int(t.Length)
		d := body[pos+t.HeaderLen : end]
		if t.Context && t.Number == 1 && len(d) >= 1 {
			pwd = string(d[1:])
		}
		pos = end
	}
	s.mu.Lock()
	if s.cfg.Password != "" && pwd != s.cfg.Password {
		s.mu.Unlock()
		s.sendError(remote, invokeID, SvcReinitializeDevice, ErrClassSecurity, ErrCodePasswordFailure)
		return
	}
	s.commState = 0
	s.mu.Unlock()
	s.logSys("REINIT", fmt.Sprintf(core.Tr("执行 ReinitializeDevice 来自 %s", "Executed ReinitializeDevice from %s"), remote.String()))
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(invokeID, SvcReinitializeDevice))))
}

func (s *Server) sendBVLCResult(remote *net.UDPAddr, code uint16) {
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], code)
	s.sendRaw(remote, EncodeBVLC(BVLCResult, p[:]))
}

func (s *Server) sendError(remote *net.UDPAddr, invokeID, svc byte, ec, er uint32) {
	s.mu.Lock()
	s.stats.ErrorCount++
	s.mu.Unlock()
	s.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeErrorAPDU(invokeID, svc, ec, er))))
}

func (s *Server) sendRaw(remote *net.UDPAddr, pkt []byte) {
	s.mu.RLock()
	conn := s.conn
	s.mu.RUnlock()
	if conn == nil {
		return
	}
	_, _ = conn.WriteToUDP(pkt, remote)
	fc, sum := DescribeAPDU(pkt)
	s.logFrame(core.DirTX, remote.String(), fc, sum, pkt, false)
}

func (s *Server) emitObjects() {
	if s.host != nil {
		s.host.Emit("bacnet:objects", s.ListObjects())
	}
}

func (s *Server) logSys(fc, msg string) {
	s.logFrame(core.DirSYS, "", fc, msg, nil, false)
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if s.host == nil {
		return
	}
	var hx string
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    hx,
		Fields:    DescribeFields(raw),
		IsError:   isErr,
	})
}
