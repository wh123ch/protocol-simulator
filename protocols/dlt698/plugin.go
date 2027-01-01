package dlt698

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "dlt698"
	DefaultPort          = 6980
	ServerConfigFileName = "dlt698-server.json"
)

const (
	TagLinkReq     byte = 0x01
	TagConnectReq  byte = 0x02
	TagReleaseReq  byte = 0x03
	TagGetReq      byte = 0x05
	TagSetReq      byte = 0x06
	TagActionReq   byte = 0x07
	TagLinkResp    byte = 0x81
	TagConnectResp byte = 0x82
	TagReleaseResp byte = 0x83
	TagGetResp     byte = 0x85
	TagSetResp     byte = 0x86
	TagActionResp  byte = 0x87
	TagReportNotif byte = 0x88
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "DL/T 698.45",
		Description: "面向对象用电信息采集协议（串口 RS-485 / TCP 双模、0x68 帧、CRC16/X.25 HCS+FCS、LINK/CONNECT/GET/SET/ACTION、OAD）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "DL/T 698.45-2017",
		DefaultPort: DefaultPort,
	}
}
func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}
func (f *factory) DefaultConfigJSON(core.Role) ([]byte, error) {
	return json.MarshalIndent(DefaultServerConfig(), "", "  ")
}
func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.defPath, si.cfgPath = p, p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
					s.logSys("ERROR", fmt.Sprintf("生成默认配置文件失败 (%s): %v", p, werr), true)
				}
			} else if err == nil {
				var cfg ServerConfig
				if lerr := core.ReadJSONFile(p, &cfg); lerr != nil {
					s.logSys("ERROR", fmt.Sprintf("加载配置文件失败，保留默认配置 (%s): %v", p, lerr), true)
				} else {
					s.ApplyConfig(cfg)
				}
			} else {
				s.logSys("ERROR", fmt.Sprintf("访问配置文件失败 (%s): %v", p, err), true)
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

type Frame struct {
	Ctrl     byte
	SAFlag   byte
	AddrType byte
	SA       string
	CA       byte
	APDU     []byte
	Raw      []byte
	HCSValid bool
	FCSValid bool
}

func encodeDateTime10(t time.Time) []byte {
	b := make([]byte, 10)
	binary.BigEndian.PutUint16(b[0:2], uint16(t.Year()))
	b[2] = byte(t.Month())
	b[3] = byte(t.Day())
	b[4] = byte(t.Weekday()) // 0=Sun, 1..6=Mon..Sat
	b[5] = byte(t.Hour())
	b[6] = byte(t.Minute())
	b[7] = byte(t.Second())
	binary.BigEndian.PutUint16(b[8:10], uint16(t.Nanosecond()/1e6))
	return b
}

func encodeDateTimeS7(t time.Time) []byte {
	b := make([]byte, 7)
	binary.BigEndian.PutUint16(b[0:2], uint16(t.Year()))
	b[2] = byte(t.Month())
	b[3] = byte(t.Day())
	b[4] = byte(t.Hour())
	b[5] = byte(t.Minute())
	b[6] = byte(t.Second())
	return b
}

func saMatchesWildcard(reqSA, serverSA string) bool {
	if len(reqSA) != len(serverSA) {
		return false
	}
	for i := 0; i < len(reqSA); i++ {
		if reqSA[i] == 'A' {
			continue
		}
		if reqSA[i] != serverSA[i] {
			return false
		}
	}
	return true
}

func EncodeFrameChecked(ctrl byte, saHex string, ca byte, apdu []byte) ([]byte, error) {
	sa := core.EncodeBCDDigits(saHex, 6, true)
	saFlag := byte(len(sa) - 1) // single address, length-1
	if strings.Contains(strings.ToUpper(saHex), "A") {
		saFlag |= 0x40 // wildcard address type
	}
	hdr := make([]byte, 0, 2+1+1+len(sa)+1)
	hdr = append(hdr, 0x00, 0x00, ctrl, saFlag)
	hdr = append(hdr, sa...)
	hdr = append(hdr, ca)
	totalLen := len(hdr) + 2 + len(apdu) + 2 // L..FCS
	if totalLen > 4096 {
		return nil, fmt.Errorf("DL/T 698.45 帧长超限: %d > 4096", totalLen)
	}
	binary.LittleEndian.PutUint16(hdr[0:2], uint16(totalLen&0x3FFF))
	hcs := core.CRC16X25(hdr)
	mid := make([]byte, 0, totalLen)
	mid = append(mid, hdr...)
	mid = append(mid, byte(hcs&0xFF), byte(hcs>>8))
	mid = append(mid, apdu...)
	fcs := core.CRC16X25(mid)
	mid = append(mid, byte(fcs&0xFF), byte(fcs>>8))
	out := make([]byte, 0, len(mid)+2)
	out = append(out, 0x68)
	out = append(out, mid...)
	out = append(out, 0x16)
	return out, nil
}

func EncodeFrame(ctrl byte, saHex string, ca byte, apdu []byte) []byte {
	out, err := EncodeFrameChecked(ctrl, saHex, ca, apdu)
	if err != nil {
		return nil
	}
	return out
}

func ExtractFrame(buf []byte) ([]byte, int) {
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0x68 {
			continue
		}
		if i+5 > len(buf) {
			return nil, i
		}
		L := int(binary.LittleEndian.Uint16(buf[i+1:i+3]) & 0x3FFF)
		saLen := int(buf[i+4]&0x0F) + 1
		if L < 8 || L > 4096 || 2+1+1+saLen+1+2+2 > L {
			continue
		}
		total := L + 2
		if i+total > len(buf) {
			return nil, i
		}
		if buf[i+total-1] == 0x16 {
			return append([]byte(nil), buf[i:i+total]...), i + total
		}
	}
	return nil, len(buf)
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 10 || raw[0] != 0x68 || raw[len(raw)-1] != 0x16 {
		return f, errors.New("DL/T 698.45 帧定界错误")
	}
	L := int(binary.LittleEndian.Uint16(raw[1:3]) & 0x3FFF)
	if L < 8 || L > 4096 || len(raw) != L+2 {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", L, len(raw)-2)
	}
	mid := raw[1 : len(raw)-1]
	f.Ctrl = mid[2]
	f.SAFlag = mid[3]
	f.AddrType = (f.SAFlag >> 6) & 0x03
	saLen := int(f.SAFlag&0x0F) + 1
	hdrEnd := 4 + saLen + 1 // L(2)+C(1)+SAFlag(1)+SA(saLen)+CA(1)
	if hdrEnd+2+2 > len(mid) {
		return f, errors.New("DL/T 698.45 帧头越界")
	}
	f.SA = core.DecodeBCDDigits(mid[4:4+saLen], true)
	f.CA = mid[4+saLen]
	gotHCS := binary.LittleEndian.Uint16(mid[hdrEnd : hdrEnd+2])
	wantHCS := core.CRC16X25(mid[:hdrEnd])
	f.HCSValid = (gotHCS == wantHCS)
	f.APDU = append([]byte(nil), mid[hdrEnd+2:len(mid)-2]...)
	gotFCS := binary.LittleEndian.Uint16(mid[len(mid)-2:])
	wantFCS := core.CRC16X25(mid[:len(mid)-2])
	f.FCSValid = (gotFCS == wantFCS)
	if !f.HCSValid || !f.FCSValid {
		return f, fmt.Errorf("CRC16-X25 校验失败 HCS=%v FCS=%v", f.HCSValid, f.FCSValid)
	}
	return f, nil
}

// ReadFrameTCP reads one complete 0x68..0x16 DL/T 698.45 frame from a TCP stream
// without over-reading past the current frame boundary, so coalesced frames remain
// intact in r for subsequent calls. It also resyncs past spurious 0x68 bytes and
// verifies tail byte 0x16.
func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var buf []byte
	var one [1]byte
	for {
		if len(buf) == 0 {
			if _, err := io.ReadFull(r, one[:]); err != nil {
				return nil, err
			}
			if one[0] != 0x68 {
				continue
			}
			buf = append(buf, 0x68)
		}
		if len(buf) < 5 {
			need := 5 - len(buf)
			off := len(buf)
			buf = append(buf, make([]byte, need)...)
			if _, err := io.ReadFull(r, buf[off:]); err != nil {
				return nil, err
			}
		}
		L := int(binary.LittleEndian.Uint16(buf[1:3]) & 0x3FFF)
		saLen := int(buf[4]&0x0F) + 1
		if L < 8 || L > 4096 || 2+1+1+saLen+1+2+2 > L {
			buf = dropToNextStart(buf[1:])
			continue
		}
		total := L + 2
		if len(buf) < total {
			need := total - len(buf)
			off := len(buf)
			buf = append(buf, make([]byte, need)...)
			if _, err := io.ReadFull(r, buf[off:]); err != nil {
				return nil, err
			}
		}
		if buf[total-1] == 0x16 {
			return append([]byte(nil), buf[:total]...), nil
		}
		buf = dropToNextStart(buf[1:])
	}
}

func dropToNextStart(b []byte) []byte {
	idx := bytes.IndexByte(b, 0x68)
	if idx < 0 {
		return nil
	}
	return append([]byte(nil), b[idx:]...)
}

type OADItem struct {
	OAD   string `json:"oad"` // e.g. "00100200"
	Name  string `json:"name"`
	Value uint32 `json:"value"`
	Unit  string `json:"unit"`
}

type ServerConfig struct {
	core.SerialConfig
	Mode      string    `json:"mode"` // "tcp" | "serial"
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Transport string    `json:"transport"` // "tcp"
	SA        string    `json:"sa"`
	Objects   []OADItem `json:"objects"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(9600, 8, "E", "1", 1500),
		Mode:         "tcp",
		Host:         "0.0.0.0",
		Port:         DefaultPort,
		Transport:    "tcp",
		SA:           "000000000001",
		Objects: []OADItem{
			{OAD: "00100200", Name: "正向有功总电能", Value: 123456, Unit: "kWh (×0.01)"},
			{OAD: "00200200", Name: "反向有功总电能", Value: 1200, Unit: "kWh (×0.01)"},
			{OAD: "20000200", Name: "A相电压", Value: 2205, Unit: "V (×0.1)"},
			{OAD: "20010200", Name: "A相电流", Value: 1520, Unit: "A (×0.001)"},
			{OAD: "20040200", Name: "有功功率", Value: 3350, Unit: "W (×0.1)"},
			{OAD: "40000200", Name: "日期时间", Value: 0, Unit: "date_time_s (实时)"},
			{OAD: "40010200", Name: "通信地址", Value: 1, Unit: "octet-string(6)"},
		},
	}
}
func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1500)
	if c.Mode != "serial" {
		c.Mode = "tcp"
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.SA) == "" {
		c.SA = "000000000001"
	}
	if len(c.Objects) == 0 {
		c.Objects = DefaultServerConfig().Objects
	}
}

type Server struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	starting   bool
	ln         net.Listener
	port       io.ReadWriteCloser
	sr         *core.SerialFrameReader
	stopCh     chan struct{}
	conns      map[net.Conn]struct{}
	rxCnt      atomic.Uint64
	txCnt      atomic.Uint64
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, openStream: core.OpenSerial, cfg: DefaultServerConfig(), conns: make(map[net.Conn]struct{})}
}
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Objects = append([]OADItem(nil), s.cfg.Objects...)
	return cp
}
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData()
}
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running || s.starting {
		s.mu.Unlock()
		return errors.New("DL/T 698.45 服务端已在运行")
	}
	s.starting = true
	opener := s.openStream
	s.mu.Unlock()

	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			s.mu.Lock()
			s.starting = false
			s.mu.Unlock()
			return err
		}
		port, err := opener(cfg.SerialConfig)
		if err != nil {
			s.mu.Lock()
			s.starting = false
			s.mu.Unlock()
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		stopCh := make(chan struct{})
		sr := core.NewSerialFrameReader(port)
		s.mu.Lock()
		if s.running {
			s.starting = false
			s.mu.Unlock()
			sr.Close()
			_ = port.Close()
			return errors.New("DL/T 698.45 服务端已在运行")
		}
		s.cfg, s.port, s.sr, s.stopCh, s.running, s.starting = cfg, port, sr, stopCh, true, false
		s.wg.Add(1)
		go s.serveSerial(port, sr, stopCh, cfg.PortName)
		s.mu.Unlock()
		s.logSys("START", fmt.Sprintf("DL/T 698.45 服务端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
		return nil
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Lock()
		s.starting = false
		s.mu.Unlock()
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	stopCh := make(chan struct{})
	s.mu.Lock()
	if s.running {
		s.starting = false
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("DL/T 698.45 服务端已在运行")
	}
	s.cfg, s.ln, s.stopCh, s.running, s.starting = cfg, ln, stopCh, true, false
	s.wg.Add(1)
	go s.acceptLoop(ln)
	s.mu.Unlock()
	s.logSys("START", "DL/T 698.45 服务端启动，监听 TCP "+ln.Addr().String(), false)
	return nil
}
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln, port, sr, stopCh := s.ln, s.port, s.sr, s.stopCh
	s.ln, s.port, s.sr, s.stopCh = nil, nil, nil, nil
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if sr != nil {
		sr.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "DL/T 698.45 服务端已停止", false)
	return nil
}
func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		peer := conn.RemoteAddr().String()
		s.logSys("CONNECT", "客户端已连接: "+peer, false)
		go s.serveTCP(conn, peer)
	}
}
func (s *Server) serveTCP(conn net.Conn, peer string) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.logSys("DISCONNECT", "客户端已断开: "+peer, false)
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrameTCP(conn)
		if err != nil {
			return
		}
		if !s.processRaw(raw, peer, conn.Write) {
			return
		}
	}
}
func (s *Server) serveSerial(port io.ReadWriteCloser, sr *core.SerialFrameReader, stopCh <-chan struct{}, peer string) {
	defer s.wg.Done()
	defer sr.Close()
	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf("串口 %s 读取异常: %v", peer, err), true)
			return
		}
		if !s.processRaw(raw, peer, port.Write) {
			return
		}
	}
}
func (s *Server) processRaw(raw []byte, peer string, writeFn func([]byte) (int, error)) bool {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	fc := "BAD_FRAME"
	if derr != nil {
		fc = DecodeErrFC(raw)
	} else if len(f.APDU) > 0 {
		fc = fmt.Sprintf("0x%02X", f.APDU[0])
	}
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
	if derr != nil || len(f.APDU) == 0 {
		return true
	}
	saNorm := core.DecodeBCDDigits(core.EncodeBCDDigits(s.GetConfig().SA, 6, false), false)
	switch f.AddrType {
	case 0: // single address
		if f.SA != saNorm {
			return true
		}
	case 1: // wildcard address
		if !saMatchesWildcard(f.SA, saNorm) {
			return true
		}
	case 2: // group address: accept
	case 3: // broadcast address: process side effects if any, NEVER reply
		_ = s.handleAPDU(f.APDU)
		return true
	default:
		return true
	}

	rspAPDU := s.handleAPDU(f.APDU)
	rspCtrl := byte(0xC3) // DIR=1, PRM=1, FC=3 (user data)
	if len(rspAPDU) > 0 && rspAPDU[0] == TagLinkResp {
		rspCtrl = 0x01 // FC=1 link management response
	}
	rsp, eerr := EncodeFrameChecked(rspCtrl, saNorm, f.CA, rspAPDU)
	if eerr != nil {
		s.logSys("ERROR", eerr.Error(), true)
		return true
	}
	if _, err := writeFn(rsp); err != nil {
		s.logSys("ERROR", fmt.Sprintf("向 %s 写入应答失败: %v", peer, err), true)
		return false
	}
	s.txCnt.Add(1)
	rsum, rfields, rerr := DescribeFrame(rsp)
	s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rspAPDU[0]), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
	return true
}

func objectAXDRType(oadHex string) byte {
	switch strings.ToUpper(oadHex) {
	case "20000200":
		return 0x12 // long-unsigned (uint16, 0.1V)
	case "20010200", "20040200":
		return 0x05 // double-long (int32)
	case "40000200":
		return 0x1C // date_time_s (7B)
	case "40010200":
		return 0x09 // octet-string (6B SA)
	default:
		return 0x06 // double-long-unsigned (uint32)
	}
}

func (s *Server) handleAPDU(apdu []byte) []byte {
	s.mu.Lock()
	dirty := false
	defer func() {
		s.mu.Unlock()
		if dirty {
			s.emitData()
		}
	}()
	if len(apdu) == 0 {
		return []byte{TagGetResp, 0x01, 0x00, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00}
	}
	switch apdu[0] {
	case TagLinkReq:
		piid := byte(0)
		if len(apdu) >= 2 {
			piid = apdu[1]
		}
		now := time.Now()
		reqTime := encodeDateTime10(now)
		if len(apdu) >= 15 {
			reqTime = append([]byte(nil), apdu[5:15]...)
		}
		rxTime := encodeDateTime10(now)
		rspTime := encodeDateTime10(now)
		// LINK-Response: 0x81, PIID, Result(0x80=clock valid+ok), reqTime(10B), rxTime(10B), rspTime(10B)
		out := make([]byte, 0, 33)
		out = append(out, TagLinkResp, piid, 0x80)
		out = append(out, reqTime...)
		out = append(out, rxTime...)
		out = append(out, rspTime...)
		return out
	case TagConnectReq:
		piid := byte(0)
		if len(apdu) >= 2 {
			piid = apdu[1]
		}
		// Per DL/T 698.45-2017 Table 60 & Appendix D.2:
		// 0x82, PIID-ACD, FactoryVersion(32B), ver(2B), ProtoConf(8B), FuncConf(16B),
		// txMax(2B), rxMax(2B), win(1B), maxAPDU(2B), timeout(4B), result(1B=0), authOpt(1B=0), FollowReport(0), TimeTag(0)
		out := make([]byte, 0, 74)
		out = append(out, TagConnectResp, piid)
		fv := make([]byte, 32)
		copy(fv, []byte("PSIM01002612230100261223"))
		out = append(out, fv...)
		out = append(out, 0x00, 0x10) // protocol version
		out = append(out, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
		for i := 0; i < 16; i++ {
			out = append(out, 0xFF)
		}
		out = append(out, 0x04, 0x00, 0x04, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x64)
		out = append(out, 0x00, 0x00, 0x00, 0x00) // allow, no auth info, FollowReport=0, TimeTag=0
		return out
	case TagReleaseReq:
		piid := byte(0)
		if len(apdu) >= 2 {
			piid = apdu[1]
		}
		return []byte{TagReleaseResp, piid, 0x00, 0x00, 0x00} // Result=0, FollowReport=0, TimeTag=0
	case TagGetReq:
		piid := byte(0)
		if len(apdu) >= 3 {
			piid = apdu[2]
		}
		if len(apdu) >= 7 {
			oad := apdu[3:7]
			oadHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(oad), " ", ""))
			if oadHex == "40000200" {
				out := []byte{TagGetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x01, 0x1C}
				out = append(out, encodeDateTimeS7(time.Now())...)
				return append(out, 0x00, 0x00)
			}
			if oadHex == "40010200" {
				sa := core.EncodeBCDDigits(s.cfg.SA, 6, false)
				out := []byte{TagGetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x01, 0x09, 0x06}
				out = append(out, sa...)
				return append(out, 0x00, 0x00)
			}
			for _, obj := range s.cfg.Objects {
				if strings.ToUpper(obj.OAD) == oadHex {
					dtype := objectAXDRType(oadHex)
					out := []byte{TagGetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x01, dtype}
					switch dtype {
					case 0x12:
						b := make([]byte, 2)
						binary.BigEndian.PutUint16(b, uint16(obj.Value))
						out = append(out, b...)
					case 0x05:
						b := make([]byte, 4)
						binary.BigEndian.PutUint32(b, uint32(int32(obj.Value)))
						out = append(out, b...)
					default:
						b := make([]byte, 4)
						binary.BigEndian.PutUint32(b, obj.Value)
						out = append(out, b...)
					}
					return append(out, 0x00, 0x00) // FollowReport=0, TimeTag=0
				}
			}
			return []byte{TagGetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x00, 0x04, 0x00, 0x00}
		}
		return []byte{TagGetResp, 0x01, piid, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00}
	case TagSetReq:
		piid := byte(0)
		if len(apdu) >= 3 {
			piid = apdu[2]
		}
		if len(apdu) < 7 {
			return []byte{TagSetResp, 0x01, piid, 0, 0, 0, 0, 0x04, 0x00, 0x00}
		}
		oad := apdu[3:7]
		oadHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(oad), " ", ""))
		if oadHex == "40000200" || oadHex == "40010200" {
			return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x03, 0x00, 0x00} // 拒绝读写
		}
		for i := range s.cfg.Objects {
			if strings.ToUpper(s.cfg.Objects[i].OAD) != oadHex {
				continue
			}
			wantType := objectAXDRType(oadHex)
			if len(apdu) < 8 || apdu[7] != wantType {
				return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x07, 0x00, 0x00} // 类型不匹配
			}
			var val uint32
			switch wantType {
			case 0x12:
				if len(apdu) < 10 {
					return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x07, 0x00, 0x00}
				}
				val = uint32(binary.BigEndian.Uint16(apdu[8:10]))
			case 0x05, 0x06:
				if len(apdu) < 12 {
					return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x07, 0x00, 0x00}
				}
				val = binary.BigEndian.Uint32(apdu[8:12])
			default:
				return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x07, 0x00, 0x00}
			}
			s.cfg.Objects[i].Value = val
			dirty = true
			return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x00, 0x00, 0x00}
		}
		return []byte{TagSetResp, 0x01, piid, oad[0], oad[1], oad[2], oad[3], 0x04, 0x00, 0x00} // 对象未定义
	case TagActionReq:
		piid := byte(0)
		if len(apdu) >= 3 {
			piid = apdu[2]
		}
		if len(apdu) < 7 {
			return []byte{TagActionResp, 0x01, piid, 0, 0, 0, 0, 0x04, 0x00, 0x00, 0x00}
		}
		omd := apdu[3:7]
		omdHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(omd), " ", ""))
		dar := byte(0x04) // 对象未定义
		switch omdHex {
		case "00100100": // 正向有功电能复位
			for i := range s.cfg.Objects {
				if strings.ToUpper(s.cfg.Objects[i].OAD) == "00100200" {
					s.cfg.Objects[i].Value = 0
					dirty = true
				}
			}
			dar = 0x00
		case "40000100": // 时钟/设备基础操作方法
			dar = 0x00
		}
		return []byte{TagActionResp, 0x01, piid, omd[0], omd[1], omd[2], omd[3], dar, 0x00, 0x00, 0x00} // DataOpt=0, FollowReport=0, TimeTag=0
	default:
		piid := byte(0)
		if len(apdu) >= 3 {
			piid = apdu[2]
		}
		return []byte{TagGetResp, 0x01, piid, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00}
	}
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac := len(s.conns)
	oc := len(s.cfg.Objects)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "objects": oc, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("dlt698:data", map[string]any{"config": s.GetConfig(), "stats": s.Stats()})
	}
}
func (s *Server) logFrame(l core.FrameLog) {
	if s.host != nil {
		s.host.Log(l)
	}
}
func (s *Server) logSys(fc, msg string, isErr bool) {
	s.logFrame(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: msg, IsError: isErr})
}

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	si.cfgMu.RLock()
	p := si.cfgPath
	si.cfgMu.RUnlock()
	if p != "" {
		if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
			si.server.logSys("ERROR", fmt.Sprintf("保存配置文件失败 (%s): %v", p, err), true)
		}
	}
	return nil
}
func (si *serverInstance) Stop() error { return si.server.Stop() }
func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		si.cfgMu.RLock()
		cp, dp := si.cfgPath, si.defPath
		si.cfgMu.RUnlock()
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgMu.RLock()
		p := si.cfgPath
		si.cfgMu.RUnlock()
		if p != "" {
			if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.server.GetConfig(), nil
	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.cfgMu.RLock()
		t := si.cfgPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			t = p.Path
		}
		if err := core.WriteJSONFileAtomic(t, si.server.GetConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = t
		si.cfgMu.Unlock()
		return map[string]any{"configPath": t}, nil
	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		si.cfgMu.RLock()
		t := si.cfgPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			t = p.Path
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgMu.Lock()
		si.cfgPath = t
		si.cfgMu.Unlock()
		return si.Invoke("get_snapshot", nil)
	case "reset_config_path":
		si.cfgMu.RLock()
		dp := si.defPath
		si.cfgMu.RUnlock()
		if dp == "" {
			return nil, errors.New("当前环境未设置默认配置文件路径")
		}
		def := DefaultServerConfig()
		if err := core.WriteJSONFileAtomic(dp, def); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(def)
		si.cfgMu.Lock()
		si.cfgPath = dp
		si.cfgMu.Unlock()
		return si.Invoke("get_snapshot", nil)
	default:
		return nil, fmt.Errorf("未知 DL/T 698.45 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	core.SerialConfig
	Mode                string `json:"mode"` // "tcp" | "serial"
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	SA                  string `json:"sa"`
	CA                  uint8  `json:"ca"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig: core.DefaultSerialConfig(9600, 8, "E", "1", 1500),
		Mode:         "tcp", Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		SA: "000000000001", CA: 0x01, AutoReconnect: true, ReconnectIntervalMs: 3000,
	}
}
func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1500)
	if c.Mode != "serial" {
		c.Mode = "tcp"
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.SA) == "" {
		c.SA = "000000000001"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	ioMu       sync.Mutex
	cfg        ClientConfig
	piid       atomic.Uint32
	tcp        *core.TCPReqRespClient
	port       io.ReadWriteCloser
	sr         *core.SerialFrameReader
	stopCh     chan struct{}
	serialOn   bool
	starting   bool
	lastError  string
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, openStream: core.OpenSerial, cfg: DefaultClientConfig()}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	cfg, t, son, lastErr := c.cfg, c.tcp, c.serialOn, c.lastError
	c.mu.RUnlock()
	if cfg.Mode == "serial" {
		st := core.ConnStateStopped
		if son {
			st = core.ConnStateConnected
		}
		return map[string]any{"state": st, "connected": son, "mode": "serial", "portName": cfg.PortName, "lastError": lastErr}
	}
	st, tcpErr, conn, peer := core.ConnStateStopped, "", false, ""
	if t != nil {
		st, tcpErr, conn, peer = t.State()
	}
	if tcpErr != "" {
		lastErr = tcpErr
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "mode": "tcp", "peer": peer}
}
func (c *Client) setLastError(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("dlt698:client_status", c.Status())
	}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.serialOn || c.tcp != nil || c.starting {
		c.mu.Unlock()
		return errors.New("DL/T 698.45 客户端已启动")
	}
	c.starting = true
	c.cfg = cfg
	opener := c.openStream
	c.mu.Unlock()
	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			c.mu.Lock()
			c.starting = false
			c.mu.Unlock()
			return err
		}
		port, err := opener(cfg.SerialConfig)
		if err != nil {
			c.mu.Lock()
			c.starting = false
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", err.Error(), true)
			if c.host != nil {
				c.host.Emit("dlt698:client_status", c.Status())
			}
			return err
		}
		sr := core.NewSerialFrameReader(port)
		c.mu.Lock()
		c.port, c.sr, c.stopCh, c.serialOn, c.starting, c.lastError = port, sr, make(chan struct{}), true, false, ""
		c.mu.Unlock()
		c.logSys("START", "DL/T 698.45 客户端已打开串口 "+cfg.PortName, false)
		if c.host != nil {
			c.host.Emit("dlt698:client_status", c.Status())
		}
		return nil
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.TimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadFrameTCP(conn) },
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf("与服务端 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到服务端 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("dlt698:client_status", c.Status())
			}
		},
	})
	c.mu.Lock()
	c.tcp = cli
	c.starting = false
	c.lastError = ""
	c.mu.Unlock()
	peer, err := cli.Start()
	if err != nil {
		c.setLastError(err.Error())
		c.logSys("ERROR", fmt.Sprintf("连接 %s 失败: %v", addr, err), true)
		return err
	}
	c.logSys("CONNECT", "已连接到 DL/T 698.45 服务端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t, port, sr, stopCh, wasSerial := c.tcp, c.port, c.sr, c.stopCh, c.serialOn
	if t == nil && port == nil && stopCh == nil && !wasSerial {
		c.mu.Unlock()
		return nil
	}
	c.tcp, c.port, c.sr, c.stopCh, c.serialOn, c.starting = nil, nil, nil, nil, false, false
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
	}
	if stopCh != nil {
		close(stopCh)
	}
	if sr != nil {
		sr.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	c.logSys("STOP", "DL/T 698.45 客户端已停止", false)
	if c.host != nil {
		c.host.Emit("dlt698:client_status", c.Status())
	}
	return nil
}
func (c *Client) Reconnect() error {
	c.mu.RLock()
	t := c.tcp
	c.mu.RUnlock()
	if t == nil {
		return errors.New("TCP 客户端未启动")
	}
	return t.Reconnect()
}
func (c *Client) SendAPDU(apdu []byte) (map[string]any, error) {
	if len(apdu) == 0 {
		return nil, errors.New("APDU 不能为空")
	}
	c.mu.RLock()
	cfg, t, port, sr, stopCh := c.cfg, c.tcp, c.port, c.sr, c.stopCh
	c.mu.RUnlock()
	reqCtrl := byte(0x43)
	if apdu[0] == TagLinkReq {
		reqCtrl = 0x41 // FC=1 link management
	}
	reqSANorm := core.DecodeBCDDigits(core.EncodeBCDDigits(cfg.SA, 6, false), false)
	tx, eerr := EncodeFrameChecked(reqCtrl, reqSANorm, cfg.CA, apdu)
	if eerr != nil {
		return nil, eerr
	}
	tsum, tfields, _ := DescribeFrame(tx)
	var rx []byte
	var err error
	var peer string
	if cfg.Mode == "serial" {
		c.ioMu.Lock()
		defer c.ioMu.Unlock()
		if port == nil || sr == nil {
			return nil, errors.New("请先打开串口")
		}
		peer = cfg.PortName
		if _, err = port.Write(tx); err != nil {
			c.setLastError(err.Error())
			c.logSys("ERROR", fmt.Sprintf("串口 %s 写入失败: %v", peer, err), true)
			return nil, err
		}
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", apdu[0]), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		rx, err = sr.ReadFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond, ExtractFrame)
	} else {
		if t == nil {
			return nil, errors.New("请先连接服务端")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			peer = p
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("0x%02X", apdu[0]), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		})
		_, _, _, peer = t.State()
	}
	if err != nil {
		c.setLastError(err.Error())
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	fc := "BAD_FRAME"
	if derr != nil {
		fc = DecodeErrFC(rx)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(derr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "isException": false}, derr
	}
	if len(rf.APDU) == 0 {
		mErr := errors.New("空应答 APDU")
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "BAD_FRAME", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return nil, mErr
	}
	tag := rf.APDU[0]
	fc = fmt.Sprintf("0x%02X", tag)

	// Verify response SA, CA, tag, and PIID.
	if !strings.Contains(reqSANorm, "A") && rf.SA != reqSANorm {
		mErr := fmt.Errorf("应答 SA 不匹配: 期望=%s 实际=%s", reqSANorm, rf.SA)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "SAERR", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": mErr.Error()}, mErr
	}
	if rf.CA != cfg.CA {
		mErr := fmt.Errorf("应答 CA 不匹配: 期望=%d 实际=%d", cfg.CA, rf.CA)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "CAERR", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": mErr.Error()}, mErr
	}
	wantTag := apdu[0] | 0x80
	if tag != wantTag {
		mErr := fmt.Errorf("应答 APDU 标签不匹配: 期望=0x%02X 实际=0x%02X", wantTag, tag)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "TAGERR", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": mErr.Error()}, mErr
	}
	piidIdx := 2
	if apdu[0] == TagLinkReq || apdu[0] == TagConnectReq || apdu[0] == TagReleaseReq {
		piidIdx = 1
	}
	if len(apdu) > piidIdx && len(rf.APDU) > piidIdx && (rf.APDU[piidIdx]&0x3F) != (apdu[piidIdx]&0x3F) {
		mErr := fmt.Errorf("应答 PIID 不匹配: 期望=%d 实际=%d", apdu[piidIdx]&0x3F, rf.APDU[piidIdx]&0x3F)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "PIIDERR", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": mErr.Error()}, mErr
	}

	var val any
	isExc := false
	var darCode byte
	switch tag {
	case TagGetResp:
		if len(rf.APDU) >= 9 {
			if rf.APDU[7] == 0x00 {
				darCode = rf.APDU[8]
				isExc = darCode != 0
			} else if rf.APDU[7] == 0x01 {
				switch rf.APDU[8] {
				case 0x06:
					if len(rf.APDU) >= 13 {
						val = binary.BigEndian.Uint32(rf.APDU[9:13])
					}
				case 0x05:
					if len(rf.APDU) >= 13 {
						val = int32(binary.BigEndian.Uint32(rf.APDU[9:13]))
					}
				case 0x12:
					if len(rf.APDU) >= 11 {
						val = binary.BigEndian.Uint16(rf.APDU[9:11])
					}
				case 0x1C:
					if len(rf.APDU) >= 16 {
						yr := binary.BigEndian.Uint16(rf.APDU[9:11])
						val = fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", yr, rf.APDU[11], rf.APDU[12], rf.APDU[13], rf.APDU[14], rf.APDU[15])
					}
				case 0x09:
					if len(rf.APDU) >= 10 {
						n := int(rf.APDU[9])
						if len(rf.APDU) >= 10+n {
							val = strings.ReplaceAll(core.FormatHexBytes(rf.APDU[10:10+n]), " ", "")
						}
					}
				}
			}
		}
	case TagSetResp, TagActionResp:
		if len(rf.APDU) >= 8 {
			darCode = rf.APDU[7]
			isExc = darCode != 0
		}
	case TagLinkResp:
		if len(rf.APDU) >= 3 && (rf.APDU[2]&0x07) != 0 {
			isExc = true
		}
	}

	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || isExc})
	res := map[string]any{
		"reqHex":      core.FormatHexBytes(tx),
		"rspHex":      core.FormatHexBytes(rx),
		"summary":     rsum,
		"value":       val,
		"isException": isExc,
	}
	if isExc {
		if tag == TagGetResp || tag == TagSetResp || tag == TagActionResp {
			desc := DARName(darCode)
			res["darCode"] = fmt.Sprintf("0x%02X", darCode)
			res["darDesc"] = desc
			res["summary"] = fmt.Sprintf("%s 错误 DAR=%s", TagName(tag), desc)
		}
		c.setLastError(res["summary"].(string))
	} else {
		c.setLastError("")
	}
	return res, nil
}
func (c *Client) logFrame(l core.FrameLog) {
	if c.host != nil {
		c.host.Log(l)
	}
}
func (c *Client) logSys(fc, msg string, isErr bool) {
	c.logFrame(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: msg, IsError: isErr})
}

type clientInstance struct{ client *Client }

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.client.Start(cfg)
}
func (ci *clientInstance) Stop() error { return ci.client.Stop() }
func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	piid := byte(ci.client.piid.Add(1) & 0x3F)
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.client.GetConfig(), "status": ci.client.Status()}, nil
	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil
	case "link_heartbeat":
		// Per DL/T 698.45-2017 Table 57 & Appendix D.1.2: [0x01, PIID-ACD, type(1=heartbeat), hbSec(2B BE), date_time(10B)]
		apdu := []byte{TagLinkReq, piid, 0x01, 0x00, 0x3C}
		apdu = append(apdu, encodeDateTime10(time.Now())...)
		return ci.client.SendAPDU(apdu)
	case "connect":
		// Per DL/T 698.45-2017 Table 59 & Appendix D.2: NullSecurity + no TimeTag
		apdu := []byte{TagConnectReq, piid, 0x00, 0x10}
		apdu = append(apdu, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
		for i := 0; i < 16; i++ {
			apdu = append(apdu, 0xFF)
		}
		apdu = append(apdu, 0x04, 0x00, 0x04, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00)
		return ci.client.SendAPDU(apdu)
	case "release":
		return ci.client.SendAPDU([]byte{TagReleaseReq, piid, 0x00})
	case "get_oad":
		var p struct {
			OAD string `json:"oad"`
		}
		p.OAD = "00100200"
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		ob, err := core.ParseHexString(p.OAD)
		if err != nil || len(ob) != 4 {
			return nil, errors.New("OAD 必须为 4 字节 HEX（如 00100200）")
		}
		apdu := append([]byte{TagGetReq, 0x01, piid}, ob...)
		return ci.client.SendAPDU(append(apdu, 0x00)) // TimeTag=0
	case "set_oad":
		var p struct {
			OAD   string `json:"oad"`
			Value uint32 `json:"value"`
		}
		p.OAD = "00100200"
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		ob, err := core.ParseHexString(p.OAD)
		if err != nil || len(ob) != 4 {
			return nil, errors.New("OAD 必须为 4 字节 HEX")
		}
		oadHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(ob), " ", ""))
		dtype := objectAXDRType(oadHex)
		apdu := append([]byte{TagSetReq, 0x01, piid}, ob...)
		switch dtype {
		case 0x12:
			v := make([]byte, 2)
			binary.BigEndian.PutUint16(v, uint16(p.Value))
			apdu = append(apdu, 0x12)
			apdu = append(apdu, v...)
		case 0x05:
			v := make([]byte, 4)
			binary.BigEndian.PutUint32(v, p.Value)
			apdu = append(apdu, 0x05)
			apdu = append(apdu, v...)
		default:
			v := make([]byte, 4)
			binary.BigEndian.PutUint32(v, p.Value)
			apdu = append(apdu, 0x06)
			apdu = append(apdu, v...)
		}
		return ci.client.SendAPDU(append(apdu, 0x00)) // TimeTag=0
	case "action_omd":
		var p struct {
			OMD string `json:"omd"`
		}
		p.OMD = "40000100"
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		ob, err := core.ParseHexString(p.OMD)
		if err != nil || len(ob) != 4 {
			return nil, errors.New("OMD 必须为 4 字节 HEX")
		}
		apdu := append([]byte{TagActionReq, 0x01, piid}, ob...)
		return ci.client.SendAPDU(append(apdu, 0x00, 0x00)) // Data=NULL, TimeTag=0
	default:
		return nil, fmt.Errorf("未知 DL/T 698.45 客户端指令: %s", method)
	}
}
