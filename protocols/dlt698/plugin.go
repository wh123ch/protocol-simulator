package dlt698

import (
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
				_ = core.WriteJSONFileAtomic(p, s.GetConfig())
			} else if err == nil {
				var cfg ServerConfig
				if core.ReadJSONFile(p, &cfg) == nil {
					s.ApplyConfig(cfg)
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

type Frame struct {
	Ctrl     byte
	SA       string
	CA       byte
	APDU     []byte
	Raw      []byte
	HCSValid bool
	FCSValid bool
}

func EncodeFrame(ctrl byte, saHex string, ca byte, apdu []byte) []byte {
	sa := core.EncodeBCDDigits(saHex, 6, true)
	saFlag := byte(len(sa) - 1) // single address, length-1
	hdr := make([]byte, 0, 2+1+1+len(sa)+1)
	hdr = append(hdr, 0x00, 0x00, ctrl, saFlag)
	hdr = append(hdr, sa...)
	hdr = append(hdr, ca)
	totalLen := len(hdr) + 2 + len(apdu) + 2 // L..FCS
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
	return out
}

func ExtractFrame(buf []byte) ([]byte, int) {
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0x68 {
			continue
		}
		if i+4 > len(buf) {
			return nil, i
		}
		L := int(binary.LittleEndian.Uint16(buf[i+1:i+3]) & 0x3FFF)
		if L < 8 || L > 4096 {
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
	if len(raw) != L+2 {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", L, len(raw)-2)
	}
	mid := raw[1 : len(raw)-1]
	f.Ctrl = mid[2]
	saLen := int(mid[3]&0x0F) + 1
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

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [3]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] == 0x68 {
			break
		}
	}
	if _, err := io.ReadFull(r, h[1:3]); err != nil {
		return nil, err
	}
	L := int(binary.LittleEndian.Uint16(h[1:3]) & 0x3FFF)
	if L < 8 || L > 4096 {
		return nil, fmt.Errorf("非法 DL/T 698 帧长: %d", L)
	}
	rest := make([]byte, L-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(h[:], rest...), nil
}

func TagName(t byte) string {
	switch t {
	case TagLinkReq:
		return "LINK-Request"
	case TagLinkResp:
		return "LINK-Response"
	case TagConnectReq:
		return "CONNECT-Request"
	case TagConnectResp:
		return "CONNECT-Response"
	case TagReleaseReq:
		return "RELEASE-Request"
	case TagReleaseResp:
		return "RELEASE-Response"
	case TagGetReq:
		return "GET-Request"
	case TagGetResp:
		return "GET-Response"
	case TagSetReq:
		return "SET-Request"
	case TagSetResp:
		return "SET-Response"
	case TagActionReq:
		return "ACTION-Request"
	case TagActionResp:
		return "ACTION-Response"
	case TagReportNotif:
		return "REPORT-Notification"
	default:
		return fmt.Sprintf("APDU 0x%02X", t)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 10 || len(f.APDU) == 0 {
		m := "DL/T 698.45 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	tag := f.APDU[0]
	sum := fmt.Sprintf("%s (0x%02X) SA=%s CA=%d", TagName(tag), tag, f.SA, f.CA)
	fields := []core.FieldDetail{
		{Name: "起始符", Raw: "68", Value: "DL/T 698.45"},
		{Name: "控制域 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: fmt.Sprintf("C=0x%02X", f.Ctrl)},
		{Name: "服务器地址 SA", Raw: f.SA, Value: f.SA},
		{Name: "客户机地址 CA", Raw: fmt.Sprintf("%02X", f.CA), Value: fmt.Sprintf("%d", f.CA)},
		{Name: "HCS(CRC16/X25)", Raw: fmt.Sprintf("%v", f.HCSValid), Value: map[bool]string{true: "通过", false: "失败"}[f.HCSValid]},
		{Name: "APDU 服务", Raw: fmt.Sprintf("%02X", tag), Value: TagName(tag)},
		{Name: "APDU 内容", Raw: core.FormatHexBytes(f.APDU), Value: fmt.Sprintf("%dB", len(f.APDU))},
		{Name: "FCS(CRC16/X25)", Raw: fmt.Sprintf("%v", f.FCSValid), Value: map[bool]string{true: "通过", false: "失败"}[f.FCSValid]},
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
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
	ln         net.Listener
	port       io.ReadWriteCloser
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
	if s.running {
		s.mu.Unlock()
		return errors.New("DL/T 698.45 服务端已在运行")
	}
	s.mu.Unlock()

	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			return err
		}
		port, err := s.openStream(cfg.SerialConfig)
		if err != nil {
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		stopCh := make(chan struct{})
		s.mu.Lock()
		s.cfg, s.port, s.stopCh, s.running = cfg, port, stopCh, true
		s.wg.Add(1)
		go s.serveSerial(port, stopCh, cfg.PortName)
		s.mu.Unlock()
		s.logSys("START", fmt.Sprintf("DL/T 698.45 服务端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
		return nil
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg, s.ln, s.stopCh, s.running = cfg, ln, stopCh, true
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
	ln, port, stopCh := s.ln, s.port, s.stopCh
	s.ln, s.port, s.stopCh = nil, nil, nil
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
		s.mu.Unlock()
		peer := conn.RemoteAddr().String()
		s.logSys("CONNECT", "客户端已连接: "+peer, false)
		s.wg.Add(1)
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
func (s *Server) serveSerial(port io.ReadWriteCloser, stopCh <-chan struct{}, peer string) {
	defer s.wg.Done()
	sr := core.NewSerialFrameReader(port)
	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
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
	tag := byte(0)
	if len(f.APDU) > 0 {
		tag = f.APDU[0]
	}
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", tag), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
	if derr != nil {
		return true
	}
	rspAPDU := s.handleAPDU(f.APDU)
	rsp := EncodeFrame(0xC3, s.GetConfig().SA, f.CA, rspAPDU)
	if _, err := writeFn(rsp); err != nil {
		return false
	}
	s.txCnt.Add(1)
	rsum, rfields, rerr := DescribeFrame(rsp)
	s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rspAPDU[0]), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
	return true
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
		return []byte{TagGetResp, 0x01, 0x00, 0x00}
	}
	piid := byte(0)
	if len(apdu) >= 3 {
		piid = apdu[2]
	}
	switch apdu[0] {
	case TagLinkReq:
		// LINK-Response: 0x81, PIID, result(0x80=clock valid+ok), reqTime(7), recTime(7), respTime(7)
		return append([]byte{TagLinkResp, piid, 0x80}, make([]byte, 21)...)
	case TagConnectReq:
		// CONNECT-Response: 0x82, PIID, version(2), recvMax(2), sendMax(2), maxWin(1), maxAPDU(2), result(0=allow)
		out := []byte{TagConnectResp, piid, 0x00, 0x17, 0x08, 0x00, 0x08, 0x00, 0x01, 0x04, 0x00, 0x00}
		return out
	case TagReleaseReq:
		return []byte{TagReleaseResp, piid, 0x00, 0x00}
	case TagGetReq:
		if len(apdu) >= 7 {
			oadHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(apdu[3:7]), " ", ""))
			for _, obj := range s.cfg.Objects {
				if strings.ToUpper(obj.OAD) == oadHex {
					out := make([]byte, 13)
					out[0] = TagGetResp
					out[1] = 0x01 // GetResponseNormal
					out[2] = piid
					copy(out[3:7], apdu[3:7])
					out[7] = 0x01 // Data
					out[8] = 0x06 // double-long-unsigned
					binary.BigEndian.PutUint32(out[9:13], obj.Value)
					return out
				}
			}
			// DAR error: object undefined (4)
			return append([]byte{TagGetResp, 0x01, piid}, append(apdu[3:7], 0x00, 0x04)...)
		}
		return []byte{TagGetResp, 0x01, piid, 0, 0, 0, 0, 0x00, 0x04}
	case TagSetReq:
		if len(apdu) >= 12 && apdu[7] == 0x06 {
			oadHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(apdu[3:7]), " ", ""))
			val := binary.BigEndian.Uint32(apdu[8:12])
			for i := range s.cfg.Objects {
				if strings.ToUpper(s.cfg.Objects[i].OAD) == oadHex {
					s.cfg.Objects[i].Value = val
					dirty = true
					return append([]byte{TagSetResp, 0x01, piid}, append(apdu[3:7], 0x00)...)
				}
			}
		}
		return []byte{TagSetResp, 0x01, piid, 0, 0, 0, 0, 0x04}
	case TagActionReq:
		oad := make([]byte, 4)
		if len(apdu) >= 7 {
			copy(oad, apdu[3:7])
		}
		return append([]byte{TagActionResp, 0x01, piid}, append(oad, 0x00, 0x00)...)
	default:
		return []byte{TagGetResp, 0x01, piid, 0, 0, 0, 0, 0x00, 0x04}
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
	if si.cfgPath != "" {
		_ = core.WriteJSONFileAtomic(si.cfgPath, si.server.GetConfig())
	}
	return nil
}
func (si *serverInstance) Stop() error { return si.server.Stop() }
func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": si.server.GetConfig(), "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.server.GetConfig())
		}
		return si.server.GetConfig(), nil
	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		t := si.cfgPath
		if p.Path != "" {
			t = p.Path
		}
		if err := core.WriteJSONFileAtomic(t, si.server.GetConfig()); err != nil {
			return nil, err
		}
		si.cfgPath = t
		return map[string]any{"configPath": t}, nil
	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(params, &p)
		t := si.cfgPath
		if p.Path != "" {
			t = p.Path
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgPath = t
		return si.Invoke("get_snapshot", nil)
	case "reset_config_path":
		def := DefaultServerConfig()
		_ = core.WriteJSONFileAtomic(si.defPath, def)
		si.server.ApplyConfig(def)
		si.cfgPath = si.defPath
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
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, openStream: core.OpenSerial, cfg: DefaultClientConfig()}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	cfg, t, son := c.cfg, c.tcp, c.serialOn
	c.mu.RUnlock()
	if cfg.Mode == "serial" {
		st := core.ConnStateStopped
		if son {
			st = core.ConnStateConnected
		}
		return map[string]any{"state": st, "connected": son, "mode": "serial", "portName": cfg.PortName}
	}
	st, lastErr, conn, peer := core.ConnStateStopped, "", false, ""
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "mode": "tcp", "peer": peer}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			return err
		}
		port, err := c.openStream(cfg.SerialConfig)
		if err != nil {
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		c.mu.Lock()
		c.port, c.sr, c.stopCh, c.serialOn = port, core.NewSerialFrameReader(port), make(chan struct{}), true
		c.mu.Unlock()
		c.logSys("START", "DL/T 698.45 客户端已打开串口 "+cfg.PortName, false)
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
	c.mu.Unlock()
	peer, err := cli.Start()
	if err != nil {
		c.logSys("ERROR", fmt.Sprintf("连接 %s 失败: %v", addr, err), true)
		return err
	}
	c.logSys("CONNECT", "已连接到 DL/T 698.45 服务端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t, port, stopCh := c.tcp, c.port, c.stopCh
	c.tcp, c.port, c.sr, c.stopCh, c.serialOn = nil, nil, nil, nil, false
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
	}
	if stopCh != nil {
		close(stopCh)
	}
	if port != nil {
		_ = port.Close()
	}
	c.logSys("STOP", "DL/T 698.45 客户端已停止", false)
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
	c.mu.RLock()
	cfg, t, port, sr, stopCh := c.cfg, c.tcp, c.port, c.sr, c.stopCh
	c.mu.RUnlock()
	tx := EncodeFrame(0x43, cfg.SA, cfg.CA, apdu)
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
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	tag := byte(0)
	if len(rf.APDU) > 0 {
		tag = rf.APDU[0]
	}
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", tag), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil})
	var val any
	if tag == TagGetResp && len(rf.APDU) >= 13 && rf.APDU[7] == 0x01 && rf.APDU[8] == 0x06 {
		val = binary.BigEndian.Uint32(rf.APDU[9:13])
	}
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "value": val}, derr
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
	piid := byte(ci.client.piid.Add(1))
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.client.GetConfig(), "status": ci.client.Status()}, nil
	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil
	case "link_heartbeat":
		return ci.client.SendAPDU([]byte{TagLinkReq, 0x01, piid, 0x00, 0x3C})
	case "connect":
		return ci.client.SendAPDU([]byte{TagConnectReq, piid, 0x00, 0x17, 0x08, 0x00, 0x08, 0x00, 0x01, 0x04, 0x00})
	case "release":
		return ci.client.SendAPDU([]byte{TagReleaseReq, piid})
	case "get_oad":
		var p struct {
			OAD string `json:"oad"`
		}
		p.OAD = "00100200"
		_ = json.Unmarshal(params, &p)
		ob, err := core.ParseHexString(p.OAD)
		if err != nil || len(ob) != 4 {
			return nil, errors.New("OAD 必须为 4 字节 HEX（如 00100200）")
		}
		return ci.client.SendAPDU(append([]byte{TagGetReq, 0x01, piid}, ob...))
	case "set_oad":
		var p struct {
			OAD   string `json:"oad"`
			Value uint32 `json:"value"`
		}
		p.OAD = "00100200"
		_ = json.Unmarshal(params, &p)
		ob, err := core.ParseHexString(p.OAD)
		if err != nil || len(ob) != 4 {
			return nil, errors.New("OAD 必须为 4 字节 HEX")
		}
		apdu := append([]byte{TagSetReq, 0x01, piid}, ob...)
		apdu = append(apdu, 0x06)
		v := make([]byte, 4)
		binary.BigEndian.PutUint32(v, p.Value)
		return ci.client.SendAPDU(append(apdu, v...))
	case "action_omd":
		var p struct {
			OMD string `json:"omd"`
		}
		p.OMD = "40000100"
		_ = json.Unmarshal(params, &p)
		ob, err := core.ParseHexString(p.OMD)
		if err != nil || len(ob) != 4 {
			return nil, errors.New("OMD 必须为 4 字节 HEX")
		}
		return ci.client.SendAPDU(append([]byte{TagActionReq, 0x01, piid}, ob...))
	default:
		return nil, fmt.Errorf("未知 DL/T 698.45 客户端指令: %s", method)
	}
}
