package nmea

import (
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

const maxSentenceHistory = 120

type Client struct {
	host       core.Host
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	state       string // core.ConnState*
	lastError   string
	peer        string
	lastUDPPeer *net.UDPAddr
	tcpConn     net.Conn
	udpConn     *net.UDPConn
	serialPort  io.ReadWriteCloser
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup
	writeMu     sync.Mutex

	fix        GPSFixView
	satsByPRN  map[int]SatInfo
	vessels    map[uint32]*AISVesselView
	history    []SentenceItem
	reasm      *AISReassembler
	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	badCS      atomic.Uint64
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		openSerial: core.OpenSerial,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
		satsByPRN:  make(map[int]SatInfo),
		vessels:    make(map[uint32]*AISVesselView),
		reasm:      NewAISReassembler(),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) ClearData() {
	c.mu.Lock()
	c.fix = GPSFixView{}
	c.satsByPRN = make(map[int]SatInfo)
	c.vessels = make(map[uint32]*AISVesselView)
	c.history = nil
	c.reasm.Reset()
	c.mu.Unlock()
	c.emitData(true)
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("NMEA/AIS 客户端已在运行", "NMEA/AIS client is already running"))
	}
	openFn := c.openSerial
	c.cfg = cfg
	c.mu.Unlock()

	c.reasm.Reset()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	switch cfg.Transport {
	case TransportSerial:
		port, err := openFn(cfg.SerialConfig)
		if err != nil {
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		peer := "serial://" + cfg.PortName
		c.mu.Lock()
		c.running = true
		c.serialPort = port
		c.peer = peer
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.wg.Add(1)
		go c.serialReadLoop(port, peer, stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("NMEA/AIS 串口接收已打开: %s (%s)", "NMEA/AIS serial receiver opened: %s (%s)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
		c.emitData(true)
		return nil

	case TransportUDP:
		addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		uaddr, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("解析 UDP 地址 %s 失败: %v", "Failed to resolve UDP address %s: %v"), addrStr, err)
			c.setState(core.ConnStateDisconnected, msg)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("监听 UDP %s 失败: %v", "Failed to listen UDP on %s: %v"), addrStr, err)
			c.setState(core.ConnStateDisconnected, msg)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		peer := "udp://" + uc.LocalAddr().String()
		c.mu.Lock()
		c.running = true
		c.udpConn = uc
		c.peer = peer
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.wg.Add(1)
		go c.udpReadLoop(uc, stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("NMEA/AIS UDP 接收端已绑定: %s", "NMEA/AIS UDP receiver bound: %s"), uc.LocalAddr().String()), false)
		c.emitData(true)
		return nil

	default:
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("连接 %s 失败: %v", "Failed to connect to %s: %v"), addr, err)
			c.setState(core.ConnStateDisconnected, msg)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		peer := conn.RemoteAddr().String()
		c.mu.Lock()
		c.running = true
		c.tcpConn = conn
		c.peer = peer
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.wg.Add(2)
		go c.tcpReadLoop(conn, peer, stopCh)
		go c.reconnectLoop(stopCh, rch)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("NMEA/AIS 海图接收端已连接 TCP: %s", "NMEA/AIS chartplotter connected TCP: %s"), peer), false)
		c.emitData(true)
		return nil
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	conn := c.tcpConn
	uc := c.udpConn
	port := c.serialPort
	c.stopCh = nil
	c.tcpConn = nil
	c.udpConn = nil
	c.serialPort = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	c.wg.Wait()
	c.setState(core.ConnStateStopped, "")
	c.logSys("STOP", core.Tr("NMEA/AIS 客户端已停止", "NMEA/AIS client stopped"), false)
	if c.host != nil {
		c.host.NotifyStopped(core.Tr("NMEA/AIS 客户端已停止", "NMEA/AIS client stopped"))
	}
	c.emitData(true)
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if c.cfg.Transport != TransportTCP {
		c.mu.Unlock()
		return errors.New(core.Tr("仅 TCP 模式支持手动重连", "Manual reconnect is only supported in TCP mode"))
	}
	conn := c.tcpConn
	c.tcpConn = nil
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.setState(core.ConnStateReconnecting, "")
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"state":           c.state,
		"connected":       c.tcpConn != nil || c.udpConn != nil || c.serialPort != nil,
		"lastError":       c.lastError,
		"peer":            c.peer,
		"transport":       c.cfg.Transport,
		"totalTx":         c.totalTx.Load(),
		"totalRx":         c.totalRx.Load(),
		"totalErr":        c.totalErr.Load(),
		"badChecksum":     c.badCS.Load(),
		"aisReasmPending": c.reasm.PendingCount(),
		"vesselCount":     len(c.vessels),
	}
}

func (c *Client) tcpReadLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	var acc []byte
	tmp := make([]byte, 1024)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			acc = append(acc, tmp[:n]...)
			for len(acc) > 0 {
				sent, drop := ExtractSentence(acc)
				if drop > 0 {
					if drop >= len(acc) {
						acc = nil
					} else {
						acc = append([]byte(nil), acc[drop:]...)
					}
				}
				if len(sent) > 0 {
					c.processSentence(peer, sent)
					continue
				}
				if drop == 0 {
					break
				}
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markTCPDisconnected(conn, err)
			return
		}
	}
}

func (c *Client) markTCPDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	old := c.tcpConn
	peer := c.peer
	c.tcpConn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	nextState := c.state
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.emitStatus(nextState, err.Error())
	if autoRec {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接断开 (%s): %v，准备自动重连", "TCP disconnected (%s): %v; scheduling auto-reconnect"), peer, err), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接断开 (%s): %v", "TCP disconnected (%s): %v"), peer, err), true)
	}
}

func (c *Client) reconnectLoop(stopCh chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var manual bool
		select {
		case <-stopCh:
			return
		case manual = <-rch:
		}
		first := true
		for {
			c.mu.RLock()
			running := c.running
			connected := c.tcpConn != nil
			autoRec := c.cfg.AutoReconnect
			interval := time.Duration(core.NormalizeReconnectIntervalMs(c.cfg.ReconnectIntervalMs)) * time.Millisecond
			cfg := c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				timer := time.NewTimer(interval)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case manual = <-rch:
					timer.Stop()
				case <-timer.C:
				}
			}
			first = false

			c.mu.RLock()
			running = c.running
			connected = c.tcpConn != nil
			autoRec = c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.setState(core.ConnStateDisconnected, c.lastError)
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				ns := c.state
				c.mu.Unlock()
				c.emitStatus(ns, err.Error())
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 %s 失败: %v", "Reconnect to %s failed: %v"), addr, err), true)
				if !autoRec {
					break
				}
				continue
			}

			peer := conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.tcpConn = conn
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.tcpReadLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.emitStatus(core.ConnStateConnected, "")
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已成功重连至 %s", "Reconnected to %s"), peer), false)
			break
		}
	}
}

func (c *Client) udpReadLoop(uc *net.UDPConn, stopCh chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, raddr, err := uc.ReadFromUDP(buf)
		if n > 0 && raddr != nil {
			c.mu.Lock()
			c.lastUDPPeer = raddr
			c.mu.Unlock()
			acc := append([]byte(nil), buf[:n]...)
			for len(acc) > 0 {
				sent, drop := ExtractSentence(acc)
				if drop > 0 {
					if drop >= len(acc) {
						acc = nil
					} else {
						acc = append([]byte(nil), acc[drop:]...)
					}
				}
				if len(sent) > 0 {
					c.processSentence(raddr.String(), sent)
					continue
				}
				if drop == 0 {
					break
				}
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
	}
}

func (c *Client) serialReadLoop(port io.ReadWriteCloser, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	var acc []byte
	tmp := make([]byte, 512)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := port.Read(tmp)
		if n > 0 {
			acc = append(acc, tmp[:n]...)
			for len(acc) > 0 {
				sent, drop := ExtractSentence(acc)
				if drop > 0 {
					if drop >= len(acc) {
						acc = nil
					} else {
						acc = append([]byte(nil), acc[drop:]...)
					}
				}
				if len(sent) > 0 {
					c.processSentence(peer, sent)
					continue
				}
				if drop == 0 {
					break
				}
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("串口读取结束 (%s): %v", "Serial read ended (%s): %v"), peer, err), true)
			return
		}
	}
}

func (c *Client) processSentence(peer string, raw []byte) {
	parsed, perr := ParseSentence(raw)
	c.totalRx.Add(1)

	c.mu.RLock()
	strict := c.cfg.StrictChecksum
	c.mu.RUnlock()

	var aisMsg *AISMessage
	reasmNote := ""
	canApply := parsed != nil && (!strict || parsed.ChecksumOK) && perr == nil

	if parsed != nil && (parsed.Type == "VDM" || parsed.Type == "VDO") && canApply {
		msg, complete, note, aerr := c.reasm.Push(parsed)
		reasmNote = note
		if aerr != nil {
			perr = aerr
		} else if complete && msg != nil {
			aisMsg = msg
			c.updateAISVessel(msg, parsed.Raw)
		}
	} else if parsed != nil && canApply {
		c.updateGPSFix(parsed)
	}

	summary, fc, fields, isErr := DescribeSentenceFields(raw, parsed, aisMsg, reasmNote, perr)
	if isErr {
		c.totalErr.Add(1)
		if parsed != nil && !parsed.ChecksumOK {
			c.badCS.Add(1)
		}
	}

	item := SentenceItem{
		Time:       nowStr(),
		Direction:  "RX",
		Header:     fc,
		Summary:    summary,
		Raw:        strings.TrimRight(string(raw), "\r\n"),
		ChecksumOK: parsed != nil && parsed.ChecksumOK,
		IsError:    isErr,
	}
	c.appendHistory(item)
	c.logFrame(core.DirRX, peer, fc, summary, raw, fields, isErr)
	c.emitData(false)
}

func (c *Client) updateGPSFix(s *Sentence) {
	now := nowStr()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fix.Talker = s.Talker

	switch s.Type {
	case "GGA":
		g, err := DecodeGGA(s)
		if err != nil {
			return
		}
		c.fix.UTCTime = FormatPrettyUTCTime(g.UTCTime)
		c.fix.FixQuality = g.FixQuality
		c.fix.FixQualName = FixQualityName(g.FixQuality)
		c.fix.SatsUsed = g.SatsUsed
		c.fix.HDOP = g.HDOP
		if g.HasLat && g.HasLon {
			c.fix.Lat = g.Lat
			c.fix.Lon = g.Lon
			c.fix.HasFix = true
		}
		c.fix.Valid = g.FixQuality > 0
		if g.HasAlt {
			c.fix.Altitude = g.Altitude
		}
		if g.HasGeoid {
			c.fix.GeoidSep = g.GeoidSep
		}
		c.fix.UpdatedAt = now

	case "RMC":
		r, err := DecodeRMC(s)
		if err != nil {
			return
		}
		c.fix.UTCTime = FormatPrettyUTCTime(r.UTCTime)
		if r.UTCDate != "" {
			c.fix.UTCDate = FormatPrettyUTCDate(r.UTCDate)
		}
		c.fix.Valid = r.Status == "A"
		if r.HasLat && r.HasLon {
			c.fix.Lat = r.Lat
			c.fix.Lon = r.Lon
			c.fix.HasFix = true
		}
		if r.HasSOG {
			c.fix.SOG = r.SOG
			c.fix.SpeedKmh = r.SOG * 1.852
		}
		if r.HasCOG {
			c.fix.COG = r.COG
		}
		if r.HasMagVar {
			c.fix.MagVar = r.MagVar
		}
		if r.FAAMode != "" {
			c.fix.FAAMode = r.FAAMode
		}
		c.fix.UpdatedAt = now

	case "GSA":
		g, err := DecodeGSA(s)
		if err != nil {
			return
		}
		c.fix.FixType = g.FixType
		c.fix.FixTypeName = FixTypeName(g.FixType)
		c.fix.PDOP = g.PDOP
		c.fix.HDOP = g.HDOP
		c.fix.VDOP = g.VDOP
		c.fix.ActivePRNs = append([]int(nil), g.PRNs...)
		c.fix.UpdatedAt = now

	case "GSV":
		g, err := DecodeGSV(s)
		if err != nil {
			return
		}
		c.fix.SatsInView = g.SatsInView
		for _, sat := range g.Sats {
			c.satsByPRN[sat.PRN] = sat
		}
		sats := make([]SatInfo, 0, len(c.satsByPRN))
		for _, sat := range c.satsByPRN {
			sats = append(sats, sat)
		}
		sort.Slice(sats, func(i, j int) bool { return sats[i].PRN < sats[j].PRN })
		c.fix.Satellites = sats
		c.fix.UpdatedAt = now

	case "VTG":
		v, err := DecodeVTG(s)
		if err != nil {
			return
		}
		if v.HasTrue {
			c.fix.COG = v.TrueTrack
		}
		if v.HasMag {
			c.fix.MagCourse = v.MagTrack
		}
		if v.HasKnots {
			c.fix.SOG = v.SpeedKnots
		}
		if v.HasKmh {
			c.fix.SpeedKmh = v.SpeedKmh
		}
		if v.FAAMode != "" {
			c.fix.FAAMode = v.FAAMode
		}
		c.fix.UpdatedAt = now

	case "GLL":
		g, err := DecodeGLL(s)
		if err != nil {
			return
		}
		c.fix.Valid = g.Status == "A"
		if g.HasLat && g.HasLon {
			c.fix.Lat = g.Lat
			c.fix.Lon = g.Lon
			c.fix.HasFix = true
		}
		if g.UTCTime != "" {
			c.fix.UTCTime = FormatPrettyUTCTime(g.UTCTime)
		}
		c.fix.UpdatedAt = now

	case "ZDA":
		z, err := DecodeZDA(s)
		if err != nil {
			return
		}
		if z.UTCTime != "" {
			c.fix.UTCTime = FormatPrettyUTCTime(z.UTCTime)
		}
		if z.Year > 0 && z.Month > 0 && z.Day > 0 {
			c.fix.UTCDate = fmt.Sprintf("%04d-%02d-%02d", z.Year, z.Month, z.Day)
		}
		c.fix.UpdatedAt = now

	case "HDT":
		h, err := DecodeHDT(s)
		if err != nil {
			return
		}
		if h.Valid {
			c.fix.HDT = h.Heading
		}
		c.fix.UpdatedAt = now
	}
}

func (c *Client) updateAISVessel(m *AISMessage, raw string) {
	now := nowStr()
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.vessels[m.MMSI]
	if !ok {
		v = &AISVesselView{MMSI: m.MMSI, Heading: 511}
		c.vessels[m.MMSI] = v
	}
	v.OwnShip = v.OwnShip || m.OwnShip
	if m.Channel != "" {
		v.Channel = m.Channel
	}
	v.MsgCount++
	v.UpdatedAt = now
	v.LastRaw = raw
	if !containsInt(v.MsgTypes, m.Type) {
		v.MsgTypes = append(v.MsgTypes, m.Type)
		sort.Ints(v.MsgTypes)
	}

	switch m.Type {
	case 1, 2, 3:
		v.Class = "A"
		v.NavStatus = m.NavStatus
		v.NavStatusName = NavStatusName(m.NavStatus)
		if m.HasLat && m.HasLon {
			v.HasPosition = true
			v.Lat = m.Lat
			v.Lon = m.Lon
		}
		if m.HasSOG {
			v.SOG = m.SOG
		}
		if m.HasCOG {
			v.COG = m.COG
		}
		if m.HasHeading {
			v.Heading = m.Heading
		}
		if m.HasROT {
			v.ROT = m.ROT
		}

	case 5:
		v.Class = "A"
		if m.IMO > 0 {
			v.IMO = m.IMO
		}
		if m.Callsign != "" {
			v.Callsign = m.Callsign
		}
		if m.VesselName != "" {
			v.Name = m.VesselName
		}
		if m.ShipType > 0 {
			v.ShipType = m.ShipType
			v.ShipTypeName = ShipTypeName(m.ShipType)
		}
		v.ToBow = m.ToBow
		v.ToStern = m.ToStern
		v.ToPort = m.ToPort
		v.ToStarboard = m.ToStarboard
		if m.Draught > 0 {
			v.Draught = m.Draught
		}
		if m.Destination != "" {
			v.Dest = m.Destination
		}
		if m.ETAMonth > 0 && m.ETADay > 0 {
			v.ETA = fmt.Sprintf("%02d-%02d %02d:%02d", m.ETAMonth, m.ETADay, m.ETAHour, m.ETAMinute)
		}

	case 18:
		v.Class = "B"
		if m.HasLat && m.HasLon {
			v.HasPosition = true
			v.Lat = m.Lat
			v.Lon = m.Lon
		}
		if m.HasSOG {
			v.SOG = m.SOG
		}
		if m.HasCOG {
			v.COG = m.COG
		}
		if m.HasHeading {
			v.Heading = m.Heading
		}

	case 24:
		v.Class = "B"
		if m.PartNo == 0 {
			if m.VesselName != "" {
				v.Name = m.VesselName
			}
		} else if m.PartNo == 1 {
			if m.ShipType > 0 {
				v.ShipType = m.ShipType
				v.ShipTypeName = ShipTypeName(m.ShipType)
			}
			if m.Callsign != "" {
				v.Callsign = m.Callsign
			}
			if m.VendorID != "" {
				v.VendorID = m.VendorID
			}
			if m.MothershipMMSI > 0 {
				v.MothershipMMSI = m.MothershipMMSI
			} else {
				v.ToBow = m.ToBow
				v.ToStern = m.ToStern
				v.ToPort = m.ToPort
				v.ToStarboard = m.ToStarboard
			}
		}
	}
}

// SendRawSentence sends a raw NMEA/AIS sentence to the connected server/peer.
func (c *Client) SendRawSentence(raw string, autoChecksum bool, targetAddr string) error {
	line := EnsureChecksum(raw, autoChecksum)
	if line == "" {
		return errors.New(core.Tr("发送语句不能为空", "Sentence cannot be empty"))
	}
	wire := []byte(line)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.RLock()
	tr := c.cfg.Transport
	tcpConn := c.tcpConn
	uc := c.udpConn
	port := c.serialPort
	peer := c.peer
	lastUDP := c.lastUDPPeer
	c.mu.RUnlock()

	var err error
	switch tr {
	case TransportSerial:
		if port == nil {
			return errors.New(core.Tr("串口未打开", "Serial port not open"))
		}
		_, err = port.Write(wire)
	case TransportUDP:
		if uc == nil {
			return errors.New(core.Tr("UDP 未绑定", "UDP socket not bound"))
		}
		var dst *net.UDPAddr
		if strings.TrimSpace(targetAddr) != "" {
			dst, err = net.ResolveUDPAddr("udp", strings.TrimSpace(targetAddr))
			if err != nil {
				return err
			}
		} else if lastUDP != nil {
			dst = lastUDP
		} else {
			return errors.New(core.Tr("请填写目标 UDP 地址 (host:port)", "Please specify target UDP address (host:port)"))
		}
		peer = dst.String()
		_, err = uc.WriteToUDP(wire, dst)
	default:
		if tcpConn == nil {
			return errors.New(core.Tr("TCP 未连接", "TCP not connected"))
		}
		_ = tcpConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err = tcpConn.Write(wire)
		_ = tcpConn.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	parsed, perr := ParseSentence(wire)
	summary, fc, fields, isErr := DescribeSentenceFields(wire, parsed, nil, "", perr)
	c.appendHistory(SentenceItem{
		Time:       nowStr(),
		Direction:  "TX",
		Header:     fc,
		Summary:    summary,
		Raw:        strings.TrimRight(line, "\r\n"),
		ChecksumOK: parsed != nil && parsed.ChecksumOK,
		IsError:    isErr,
	})
	c.logFrame(core.DirTX, peer, fc, summary, wire, fields, isErr)
	c.emitData(true)
	return nil
}

func (c *Client) appendHistory(item SentenceItem) {
	c.mu.Lock()
	c.history = append(c.history, item)
	if len(c.history) > maxSentenceHistory {
		c.history = append([]SentenceItem(nil), c.history[len(c.history)-maxSentenceHistory:]...)
	}
	c.mu.Unlock()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	fix := c.fix
	fix.ActivePRNs = append([]int(nil), c.fix.ActivePRNs...)
	fix.Satellites = append([]SatInfo(nil), c.fix.Satellites...)
	vessels := make([]AISVesselView, 0, len(c.vessels))
	for _, v := range c.vessels {
		cp := *v
		cp.MsgTypes = append([]int(nil), v.MsgTypes...)
		vessels = append(vessels, cp)
	}
	sort.Slice(vessels, func(i, j int) bool { return vessels[i].MMSI < vessels[j].MMSI })
	hist := make([]SentenceItem, len(c.history))
	for i := range c.history {
		hist[i] = c.history[len(c.history)-1-i]
	}
	c.mu.RUnlock()

	return map[string]any{
		"status":  c.Status(),
		"config":  cfg,
		"fix":     fix,
		"vessels": vessels,
		"history": hist,
	}
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	c.emitStatus(state, lastErr)
}

func (c *Client) emitStatus(state, lastErr string) {
	if c.host == nil {
		return
	}
	st := c.Status()
	st["state"] = state
	st["lastError"] = lastErr
	c.host.Emit("nmea:client_status", st)
}

func (c *Client) emitData(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		if now-c.lastEmitAt.Load() < 150 {
			return
		}
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("nmea:client_data", c.SnapshotMap())
}

func (c *Client) logSys(fc, msg string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      "client",
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func containsInt(list []int, target int) bool {
	for _, x := range list {
		if x == target {
			return true
		}
	}
	return false
}
