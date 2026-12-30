package bacnetip

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type DiscoveredDevice struct {
	Addr     string `json:"addr"`
	DeviceID uint32 `json:"deviceId"`
	MaxAPDU  uint32 `json:"maxApdu"`
	VendorID uint32 `json:"vendorId"`
	Name     string `json:"name,omitempty"`
}

type COVNotification struct {
	Time       string `json:"time"`
	Peer       string `json:"peer"`
	ProcessID  uint32 `json:"processId"`
	DeviceID   uint32 `json:"deviceId"`
	Object     string `json:"object"`
	Remaining  uint64 `json:"remaining"`
	Values     string `json:"values"`
	Confirmed  bool   `json:"confirmed"`
}

type pendingReply struct {
	ch chan []byte
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	conn      *net.UDPConn
	target    *net.UDPAddr
	running   bool
	invokeSeq atomic.Uint32
	pending   map[byte]*pendingReply
	devices   map[uint32]DiscoveredDevice
	covs      []COVNotification
	polls     []PollTask
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		pending: make(map[byte]*pendingReply),
		devices: make(map[uint32]DiscoveredDevice),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	local := ""
	if c.conn != nil {
		local = c.conn.LocalAddr().String()
	}
	return map[string]any{
		"running":   c.running,
		"localAddr": local,
		"target":    fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port),
	}
}

func (c *Client) ListDevices() []DiscoveredDevice {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]DiscoveredDevice, 0, len(c.devices))
	for _, d := range c.devices {
		out = append(out, d)
	}
	return out
}

func (c *Client) ListCOV() []COVNotification {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]COVNotification, len(c.covs))
	copy(out, c.covs)
	return out
}

func (c *Client) ListPolls() []PollTask {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.mu.Lock()
	for i := range tasks {
		if tasks[i].IntervalMs < 200 {
			tasks[i].IntervalMs = 2000
		}
	}
	c.polls = tasks
	c.mu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.TimeoutMs < 200 {
		cfg.TimeoutMs = 2500
	}
	target, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", cfg.Host, cfg.Port))
	if err != nil {
		c.logFrame(core.DirSYS, "", "ERROR", fmt.Sprintf(core.Tr("解析 BACnet/IP 地址失败: %v", "Failed to resolve BACnet/IP address: %v"), err), nil, true)
		return err
	}
	laddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", cfg.LocalPort))
	if err != nil {
		c.logFrame(core.DirSYS, "", "ERROR", fmt.Sprintf(core.Tr("解析本地 UDP 端口失败: %v", "Failed to resolve local UDP port: %v"), err), nil, true)
		return err
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		c.logFrame(core.DirSYS, "", "ERROR", fmt.Sprintf(core.Tr("绑定 BACnet/IP UDP 端口失败: %v", "Failed to bind BACnet/IP UDP port: %v"), err), nil, true)
		return err
	}

	c.mu.Lock()
	c.cfg = cfg
	c.target = target
	c.conn = conn
	c.running = true
	c.stopCh = make(chan struct{})
	c.mu.Unlock()

	c.logSys("START", fmt.Sprintf(core.Tr("BACnet/IP 客户端已启动 (本地 %s → 目标 %s)", "BACnet/IP client started (local %s → target %s)"), conn.LocalAddr(), target))
	c.wg.Add(2)
	go c.readLoop(conn, c.stopCh)
	go c.pollLoop(c.stopCh)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	conn := c.conn
	ch := c.stopCh
	c.conn = nil
	c.running = false
	for id, pr := range c.pending {
		close(pr.ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("BACnet/IP 客户端已停止", "BACnet/IP client stopped"))
	return nil
}

func (c *Client) readLoop(conn *net.UDPConn, stopCh chan struct{}) {
	defer c.wg.Done()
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
		c.handlePacket(remote, pkt)
	}
}

func (c *Client) handlePacket(remote *net.UDPAddr, raw []byte) {
	fc, sum := DescribeAPDU(raw)
	c.logFrame(core.DirRX, remote.String(), fc, sum, raw, strings.Contains(fc, "ERROR") || strings.Contains(fc, "REJECT"))

	bf, err := DecodeBVLC(raw)
	if err != nil {
		return
	}
	if bf.Function != BVLCOriginalUnicastNPDU && bf.Function != BVLCOriginalBroadcastNPDU && bf.Function != BVLCForwardedNPDU {
		return
	}
	npdu, err := DecodeNPDU(bf.Payload)
	if err != nil || npdu.IsNetworkMsg || len(npdu.APDU) == 0 {
		return
	}
	apdu := npdu.APDU
	ptype := apdu[0] & 0xF0
	switch ptype {
	case PDUUnconfirmedRequest:
		if len(apdu) >= 2 {
			c.handleUnconfirmed(remote, apdu[1], apdu[2:])
		}
	case PDUConfirmedRequest:
		off := 2
		if apdu[0]&0x08 != 0 {
			off += 2
		}
		if len(apdu) > off+1 && apdu[off+1] == SvcConfirmedCOVNotification {
			c.recordCOV(remote, true, apdu[off+2:])
			c.sendRaw(remote, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeSimpleACK(apdu[off], SvcConfirmedCOVNotification))))
		}
	case PDUSimpleACK, PDUComplexACK, PDUError, PDUReject, PDUAbort:
		if len(apdu) >= 2 {
			inv := apdu[1]
			c.mu.Lock()
			pr, ok := c.pending[inv]
			if ok {
				delete(c.pending, inv)
			}
			c.mu.Unlock()
			if ok {
				select {
				case pr.ch <- apdu:
				default:
				}
			}
		}
	}
}

func (c *Client) handleUnconfirmed(remote *net.UDPAddr, svc byte, body []byte) {
	switch svc {
	case USvcIAm:
		var oid ObjectID
		var maxAPDU, vendorID uint32
		pos := 0
		if v, n, err := DecodeValue(body[pos:]); err == nil && v.Kind == "objectId" {
			oid = v.ObjID
			pos += n
		}
		if v, n, err := DecodeValue(body[pos:]); err == nil && v.Kind == "unsigned" {
			maxAPDU = uint32(v.Uint)
			pos += n
		}
		if _, n, err := DecodeValue(body[pos:]); err == nil {
			pos += n // segmentation
		}
		if v, _, err := DecodeValue(body[pos:]); err == nil && v.Kind == "unsigned" {
			vendorID = uint32(v.Uint)
		}
		c.mu.Lock()
		d := c.devices[oid.Instance]
		d.Addr = remote.String()
		d.DeviceID = oid.Instance
		d.MaxAPDU = maxAPDU
		d.VendorID = vendorID
		c.devices[oid.Instance] = d
		c.mu.Unlock()
		if c.host != nil {
			c.host.Emit("bacnet:devices", c.ListDevices())
		}
	case USvcIHave:
		pos := 0
		var devOID, objOID ObjectID
		var name string
		if v, n, err := DecodeValue(body[pos:]); err == nil {
			devOID = v.ObjID
			pos += n
		}
		if v, n, err := DecodeValue(body[pos:]); err == nil {
			objOID = v.ObjID
			pos += n
		}
		if v, _, err := DecodeValue(body[pos:]); err == nil {
			name = v.Str
		}
		c.logSys("I-HAVE", fmt.Sprintf(core.Tr("Device:%d 拥有 %s (%s)", "Device:%d has %s (%s)"), devOID.Instance, objOID.String(), name))
	case USvcUnconfirmedCOVNotification:
		c.recordCOV(remote, false, body)
	}
}

func (c *Client) recordCOV(remote *net.UDPAddr, confirmed bool, body []byte) {
	pos := 0
	n := COVNotification{Time: time.Now().Format("15:04:05.000"), Peer: remote.String(), Confirmed: confirmed}
	var vals []string
	for pos < len(body) {
		t, err := DecodeTag(body[pos:])
		if err != nil {
			break
		}
		if t.Context && t.Opening && t.Number == 4 {
			pos += t.HeaderLen
			for pos < len(body) {
				tc, err2 := DecodeTag(body[pos:])
				if err2 != nil {
					break
				}
				if tc.Context && tc.Closing && tc.Number == 4 {
					pos += tc.HeaderLen
					break
				}
				if tc.Context && tc.Number == 0 {
					pid := uint32(decodeUnsigned(body[pos+tc.HeaderLen : pos+tc.HeaderLen+int(tc.Length)]))
					pos += tc.HeaderLen + int(tc.Length)
					if tv, err3 := DecodeTag(body[pos:]); err3 == nil && tv.Context && tv.Opening && tv.Number == 2 {
						pos += tv.HeaderLen
						vs, m, err4 := DecodeValueList(body[pos:], 2)
						if err4 == nil && len(vs) > 0 {
							vals = append(vals, fmt.Sprintf("%s=%s", PropertyName(pid), vs[0].Display()))
						}
						pos += m
						continue
					}
				}
				pos += tc.HeaderLen + int(tc.Length)
			}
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
				n.ProcessID = uint32(decodeUnsigned(d))
			case 1:
				if len(d) == 4 {
					n.DeviceID = DecodeObjectID(binary.BigEndian.Uint32(d)).Instance
				}
			case 2:
				if len(d) == 4 {
					n.Object = DecodeObjectID(binary.BigEndian.Uint32(d)).String()
				}
			case 3:
				n.Remaining = decodeUnsigned(d)
			}
		}
		pos = end
	}
	n.Values = strings.Join(vals, ", ")
	c.mu.Lock()
	c.covs = append([]COVNotification{n}, c.covs...)
	if len(c.covs) > 100 {
		c.covs = c.covs[:100]
	}
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("bacnet:covs", c.ListCOV())
	}
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			c.mu.RLock()
			if !c.running {
				c.mu.RUnlock()
				continue
			}
			tasks := make([]PollTask, len(c.polls))
			copy(tasks, c.polls)
			c.mu.RUnlock()
			for _, task := range tasks {
				if !task.Enabled || task.ID == "" {
					continue
				}
				if now.Sub(lastRun[task.ID]) < time.Duration(task.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[task.ID] = now
				st := time.Now()
				res, err := c.ReadProperty(task.ObjType, task.Instance, task.PropertyID, task.ArrayIndex)
				rtt := time.Since(st).Milliseconds()
				c.mu.Lock()
				for i := range c.polls {
					if c.polls[i].ID == task.ID {
						c.polls[i].LastRttMs = rtt
						if err != nil {
							c.polls[i].ErrCount++
							c.polls[i].LastError = err.Error()
						} else {
							c.polls[i].OKCount++
							c.polls[i].LastError = ""
							c.polls[i].LastValue = res["value"].(string)
						}
					}
				}
				c.mu.Unlock()
				if c.host != nil {
					c.host.Emit("bacnet:polls", c.ListPolls())
				}
			}
		}
	}
}

func (c *Client) sendConfirmed(svc byte, payload []byte) ([]byte, error) {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	retries := c.cfg.MaxRetries
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return nil, errors.New(core.Tr("BACnet/IP 客户端未启动", "BACnet/IP client is not started"))
	}
	for attempt := 0; attempt <= retries; attempt++ {
		inv := byte(c.invokeSeq.Add(1) & 0xFF)
		ch := make(chan []byte, 1)
		c.mu.Lock()
		c.pending[inv] = &pendingReply{ch: ch}
		c.mu.Unlock()
		pkt := EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(true, EncodeConfirmedRequest(inv, svc, payload)))
		c.sendRaw(target, pkt)
		select {
		case apdu, ok := <-ch:
			if !ok {
				return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
			}
			if apdu[0]&0xF0 == PDUError {
				ec, er := uint32(0), uint32(0)
				if v, n, err := DecodeValue(apdu[3:]); err == nil {
					ec = uint32(v.Uint)
					if v2, _, err2 := DecodeValue(apdu[3+n:]); err2 == nil {
						er = uint32(v2.Uint)
					}
				}
				return nil, fmt.Errorf(core.Tr("BACnet 错误: class=%d code=%d", "BACnet error: class=%d code=%d"), ec, er)
			}
			return apdu, nil
		case <-time.After(timeout):
			c.mu.Lock()
			delete(c.pending, inv)
			c.mu.Unlock()
		}
	}
	return nil, errors.New(core.Tr("请求超时（服务端未应答）", "Request timed out (no response from server)"))
}

func (c *Client) WhoIs(low, high *uint32, broadcast bool) ([]DiscoveredDevice, error) {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return nil, errors.New(core.Tr("BACnet/IP 客户端未启动", "BACnet/IP client is not started"))
	}
	var p []byte
	if low != nil && high != nil {
		p = AppendCtxUnsigned(p, 0, uint64(*low))
		p = AppendCtxUnsigned(p, 1, uint64(*high))
	}
	fn := BVLCOriginalUnicastNPDU
	if broadcast {
		fn = BVLCOriginalBroadcastNPDU
	}
	c.sendRaw(target, EncodeBVLC(fn, EncodeNPDU(false, EncodeUnconfirmedRequest(USvcWhoIs, p))))
	time.Sleep(250 * time.Millisecond)
	return c.ListDevices(), nil
}

func (c *Client) WhoHas(name string, objType *uint16, instance *uint32) error {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return errors.New(core.Tr("BACnet/IP 客户端未启动", "BACnet/IP client is not started"))
	}
	var p []byte
	if objType != nil && instance != nil {
		p = AppendCtxObjectID(p, 2, ObjectID{Type: *objType, Instance: *instance})
	} else {
		p = AppendCtxString(p, 3, name)
	}
	c.sendRaw(target, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeUnconfirmedRequest(USvcWhoHas, p))))
	return nil
}

func (c *Client) ReadProperty(objType uint16, instance, propID uint32, arrayIndex *int32) (map[string]any, error) {
	oid := ObjectID{Type: objType, Instance: instance}
	var p []byte
	p = AppendCtxObjectID(p, 0, oid)
	p = AppendCtxEnumerated(p, 1, propID)
	if arrayIndex != nil && *arrayIndex >= 0 {
		p = AppendCtxUnsigned(p, 2, uint64(*arrayIndex))
	}
	apdu, err := c.sendConfirmed(SvcReadProperty, p)
	if err != nil {
		return nil, err
	}
	pos := 3
	var vals []Value
	for pos < len(apdu) {
		t, err := DecodeTag(apdu[pos:])
		if err != nil {
			break
		}
		if t.Context && t.Opening && t.Number == 3 {
			pos += t.HeaderLen
			vals, _, err = DecodeValueList(apdu[pos:], 3)
			if err != nil {
				return nil, err
			}
			break
		}
		pos += t.HeaderLen + int(t.Length)
	}
	var strs []string
	for _, v := range vals {
		strs = append(strs, v.Display())
	}
	return map[string]any{
		"object":   oid.String(),
		"property": PropertyName(propID),
		"values":   vals,
		"value":    strings.Join(strs, ", "),
	}, nil
}

func (c *Client) WriteProperty(objType uint16, instance, propID uint32, val Value, priority int) error {
	oid := ObjectID{Type: objType, Instance: instance}
	var p []byte
	p = AppendCtxObjectID(p, 0, oid)
	p = AppendCtxEnumerated(p, 1, propID)
	p = AppendOpeningTag(p, 3)
	p = EncodeValue(p, val)
	p = AppendClosingTag(p, 3)
	if priority >= 1 && priority <= 16 {
		p = AppendCtxUnsigned(p, 4, uint64(priority))
	}
	_, err := c.sendConfirmed(SvcWriteProperty, p)
	return err
}

func (c *Client) SubscribeCOV(processID uint32, objType uint16, instance uint32, confirmed bool, lifetime uint32, cancel bool) error {
	var p []byte
	p = AppendCtxUnsigned(p, 0, uint64(processID))
	p = AppendCtxObjectID(p, 1, ObjectID{Type: objType, Instance: instance})
	if !cancel {
		p = AppendCtxBool(p, 2, confirmed)
		p = AppendCtxUnsigned(p, 3, uint64(lifetime))
	}
	_, err := c.sendConfirmed(SvcSubscribeCOV, p)
	return err
}

func (c *Client) AtomicReadFile(instance uint32, start int32, count uint32) (map[string]any, error) {
	var p []byte
	p = AppendAppObjectID(p, ObjectID{Type: ObjFile, Instance: instance})
	p = AppendOpeningTag(p, 0)
	p = AppendAppSigned(p, start)
	p = AppendAppUnsigned(p, uint64(count))
	p = AppendClosingTag(p, 0)
	apdu, err := c.sendConfirmed(SvcAtomicReadFile, p)
	if err != nil {
		return nil, err
	}
	pos := 3
	eofV, n, err := DecodeValue(apdu[pos:])
	if err != nil {
		return nil, err
	}
	pos += n
	to, err := DecodeTag(apdu[pos:])
	if err != nil || !to.Opening {
		return nil, errors.New(core.Tr("AtomicReadFile 应答格式无效", "Invalid AtomicReadFile response format"))
	}
	pos += to.HeaderLen
	stV, n, err := DecodeValue(apdu[pos:])
	if err != nil {
		return nil, err
	}
	pos += n
	dV, _, err := DecodeValue(apdu[pos:])
	if err != nil {
		return nil, err
	}
	raw := parseHexSilent(dV.Hex)
	return map[string]any{"eof": eofV.Bool, "start": stV.Int, "data": string(raw), "hex": dV.Hex}, nil
}

func (c *Client) AtomicWriteFile(instance uint32, start int32, content string) (uint64, error) {
	var p []byte
	p = AppendAppObjectID(p, ObjectID{Type: ObjFile, Instance: instance})
	p = AppendOpeningTag(p, 0)
	p = AppendAppSigned(p, start)
	p = AppendAppOctetString(p, []byte(content))
	p = AppendClosingTag(p, 0)
	apdu, err := c.sendConfirmed(SvcAtomicWriteFile, p)
	if err != nil {
		return 0, err
	}
	t, err := DecodeTag(apdu[3:])
	if err != nil {
		return 0, err
	}
	return decodeUnsigned(apdu[3+t.HeaderLen : 3+t.HeaderLen+int(t.Length)]), nil
}

func (c *Client) CreateObject(objType uint16, instance uint32, name string) (ObjectID, error) {
	var p []byte
	p = AppendOpeningTag(p, 0)
	p = AppendCtxObjectID(p, 1, ObjectID{Type: objType, Instance: instance})
	p = AppendClosingTag(p, 0)
	if name != "" {
		p = AppendOpeningTag(p, 1)
		p = AppendCtxEnumerated(p, 0, PropObjectName)
		p = AppendOpeningTag(p, 2)
		p = AppendAppString(p, name)
		p = AppendClosingTag(p, 2)
		p = AppendClosingTag(p, 1)
	}
	apdu, err := c.sendConfirmed(SvcCreateObject, p)
	if err != nil {
		return ObjectID{}, err
	}
	v, _, err := DecodeValue(apdu[3:])
	if err != nil {
		return ObjectID{}, err
	}
	return v.ObjID, nil
}

func (c *Client) DeleteObject(objType uint16, instance uint32) error {
	_, err := c.sendConfirmed(SvcDeleteObject, AppendAppObjectID(nil, ObjectID{Type: objType, Instance: instance}))
	return err
}

func (c *Client) DeviceCommControl(state uint32, password string) error {
	var p []byte
	p = AppendCtxEnumerated(p, 1, state)
	if password != "" {
		p = AppendCtxString(p, 2, password)
	}
	_, err := c.sendConfirmed(SvcDeviceCommControl, p)
	return err
}

func (c *Client) ReinitializeDevice(state uint32, password string) error {
	var p []byte
	p = AppendCtxEnumerated(p, 0, state)
	if password != "" {
		p = AppendCtxString(p, 1, password)
	}
	_, err := c.sendConfirmed(SvcReinitializeDevice, p)
	return err
}

func (c *Client) RegisterForeignDevice(ttl uint16) error {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return errors.New(core.Tr("BACnet/IP 客户端未启动", "BACnet/IP client is not started"))
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], ttl)
	c.sendRaw(target, EncodeBVLC(BVLCRegisterForeignDevice, p[:]))
	return nil
}

func (c *Client) TimeSync(utc bool) error {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return errors.New(core.Tr("BACnet/IP 客户端未启动", "BACnet/IP client is not started"))
	}
	now := time.Now()
	svc := USvcTimeSynchronization
	if utc {
		now = now.UTC()
		svc = USvcUTCTimeSynchronization
	}
	var p []byte
	p = AppendAppDate(p, now)
	p = AppendAppTime(p, now)
	c.sendRaw(target, EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeUnconfirmedRequest(svc, p))))
	return nil
}

func (c *Client) SendRawHex(hx string) error {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return errors.New(core.Tr("BACnet/IP 客户端未启动", "BACnet/IP client is not started"))
	}
	raw := parseHexSilent(hx)
	if len(raw) == 0 {
		return errors.New(core.Tr("空十六进制报文", "Empty hex payload"))
	}
	c.sendRaw(target, raw)
	return nil
}

func (c *Client) sendRaw(target *net.UDPAddr, pkt []byte) {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return
	}
	_, _ = conn.WriteToUDP(pkt, target)
	fc, sum := DescribeAPDU(pkt)
	c.logFrame(core.DirTX, target.String(), fc, sum, pkt, false)
}

func (c *Client) logSys(fc, msg string) {
	c.logFrame(core.DirSYS, "", fc, msg, nil, false)
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	var hx string
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	c.host.Log(core.FrameLog{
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
