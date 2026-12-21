package sparkplugb

import (
	"encoding/json"
	"errors"
	"fmt"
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
	ProtocolID           = "sparkplug-b"
	ServerConfigFileName = "sparkplug-b-server.json"
)

func init() { core.Register(&factory{}) }

type ServerConfig struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	GroupID    string   `json:"groupId"`
	EdgeNodeID string   `json:"edgeNodeId"`
	DeviceID   string   `json:"deviceId"`
	Metrics    []Metric `json:"metrics"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:       "0.0.0.0",
		Port:       DefaultPort,
		GroupID:    "FactoryA",
		EdgeNodeID: "EdgeNode1",
		DeviceID:   "PLC_Line1",
		Metrics: []Metric{
			{Name: "Temperature", Alias: 1, DataType: TypeFloat, Value: "42.5"},
			{Name: "Pressure", Alias: 2, DataType: TypeDouble, Value: "101.325"},
			{Name: "Running", Alias: 3, DataType: TypeBoolean, Value: "true"},
			{Name: "Counter", Alias: 4, DataType: TypeUInt32, Value: "100"},
			{Name: "Status", Alias: 5, DataType: TypeString, Value: "OK"},
		},
	}
}

type ClientConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	GroupID      string `json:"groupId"`
	EdgeNodeID   string `json:"edgeNodeId"`
	DeviceID     string `json:"deviceId"`
	HostAppID    string `json:"hostAppId"`
	ClientID     string `json:"clientId"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:       "127.0.0.1",
		Port:       DefaultPort,
		GroupID:    "FactoryA",
		EdgeNodeID: "EdgeNode1",
		DeviceID:   "PLC_Line1",
		HostAppID:  "ProtoSim-HostApp",
		ClientID:   "protosim-spb-host",
	}
}

// --- Embedded MQTT Broker + Sparkplug B Edge Node Server ---

type brokerClient struct {
	conn net.Conn
	mu   sync.Mutex
	subs []string
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	bdSeq      atomic.Uint64
	seq        atomic.Uint64
	ln         net.Listener
	tlsLn      net.Listener
	listenAddr string
	clients    map[*brokerClient]bool
	birthsSent uint64
	dataSent   uint64
	rebirths   uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), clients: make(map[*brokerClient]bool)}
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
	if cfg.GroupID == "" {
		cfg.GroupID = "FactoryA"
	}
	if cfg.EdgeNodeID == "" {
		cfg.EdgeNodeID = "EdgeNode1"
	}
	s.cfg = cfg
}

func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]any{"clients": len(s.clients), "birthsSent": s.birthsSent, "dataSent": s.dataSent, "rebirths": s.rebirths, "bdSeq": s.bdSeq.Load()}
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	ch := s.stopCh
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START", fmt.Sprintf("Sparkplug B 内置 Broker+EdgeNode 已监听 TCP %s (%s/%s)", s.listenAddr, s.cfg.GroupID, s.cfg.EdgeNodeID))
	s.wg.Add(1)
	go s.acceptLoop(ln, ch)
	return nil
}

func (s *Server) Stop() error {
	s.mu.RLock()
	hasClients := len(s.clients) > 0
	s.mu.RUnlock()
	if hasClients && s.bdSeq.Load() > 0 {
		s.PublishNDeath()
	}
	s.mu.Lock()
	ln := s.ln
	tln := s.tlsLn
	ch := s.stopCh
	s.ln = nil
	s.tlsLn = nil
	s.stopCh = nil
	s.listenAddr = ""
	var cs []*brokerClient
	for c := range s.clients {
		cs = append(cs, c)
	}
	s.clients = make(map[*brokerClient]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if tln != nil {
		_ = tln.Close()
	}
	for _, c := range cs {
		_ = c.conn.Close()
	}
	s.wg.Wait()
	s.log(core.DirSYS, "", "STOP", "Sparkplug B 服务端已停止")
	return nil
}

func (s *Server) PublishBirth() {
	s.mu.Lock()
	cfg := s.cfg
	s.birthsSent++
	s.mu.Unlock()
	bd := s.bdSeq.Add(1)
	now := uint64(time.Now().UnixMilli())
	nb := Payload{
		Timestamp: now, Seq: 0,
		Metrics: []Metric{
			{Name: "bdSeq", Timestamp: now, DataType: TypeUInt64, Value: fmt.Sprintf("%d", bd)},
			{Name: "Node Control/Rebirth", Timestamp: now, DataType: TypeBoolean, Value: "false"},
		},
	}
	s.broadcast(fmt.Sprintf("spBv1.0/%s/NBIRTH/%s", cfg.GroupID, cfg.EdgeNodeID), EncodePayload(nb), false)
	if cfg.DeviceID != "" {
		db := Payload{Timestamp: now, Seq: s.nextSeq(), Metrics: cfg.Metrics}
		s.broadcast(fmt.Sprintf("spBv1.0/%s/DBIRTH/%s/%s", cfg.GroupID, cfg.EdgeNodeID, cfg.DeviceID), EncodePayload(db), false)
	}
}

func (s *Server) PublishData(metrics []Metric) {
	s.mu.Lock()
	cfg := s.cfg
	if len(metrics) == 0 {
		metrics = cfg.Metrics
	} else {
		cfg.Metrics = metrics
		s.cfg.Metrics = metrics
	}
	s.dataSent++
	s.mu.Unlock()
	now := uint64(time.Now().UnixMilli())
	p := Payload{Timestamp: now, Seq: s.nextSeq(), Metrics: metrics}
	topic := fmt.Sprintf("spBv1.0/%s/NDATA/%s", cfg.GroupID, cfg.EdgeNodeID)
	if cfg.DeviceID != "" {
		topic = fmt.Sprintf("spBv1.0/%s/DDATA/%s/%s", cfg.GroupID, cfg.EdgeNodeID, cfg.DeviceID)
	}
	s.broadcast(topic, EncodePayload(p), false)
}

func (s *Server) nextSeq() uint64 { return s.seq.Add(1) % 256 }

func (s *Server) broadcast(topic string, payload []byte, retain bool) {
	pkt := buildPublish(topic, payload, retain)
	s.mu.RLock()
	var targets []*brokerClient
	for c := range s.clients {
		c.mu.Lock()
		for _, f := range c.subs {
			if mqttTopicMatch(f, topic) {
				targets = append(targets, c)
				break
			}
		}
		c.mu.Unlock()
	}
	s.mu.RUnlock()
	for _, c := range targets {
		c.mu.Lock()
		_, _ = c.conn.Write(pkt)
		c.mu.Unlock()
	}
	s.log(core.DirTX, topic, "PUBLISH", fmt.Sprintf("%s (%d B)", topic, len(payload)))
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		bc := &brokerClient{conn: conn}
		s.mu.Lock()
		s.clients[bc] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serveClient(bc)
	}
}

func (s *Server) serveClient(bc *brokerClient) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.clients, bc)
		s.mu.Unlock()
		_ = bc.conn.Close()
	}()
	for {
		hdr, body, err := readMQTTPacket(bc.conn)
		if err != nil {
			return
		}
		ptype := hdr & 0xF0
		switch ptype {
		case mqttCONNECT:
			bc.mu.Lock()
			_, _ = bc.conn.Write([]byte{mqttCONNACK, 0x02, 0x00, 0x00})
			bc.mu.Unlock()
		case 0x80: // SUBSCRIBE
			if len(body) >= 4 {
				pid := body[:2]
				pos := 2
				var codes []byte
				for pos+2 <= len(body) {
					tl := int(body[pos])<<8 | int(body[pos+1])
					pos += 2
					if pos+tl+1 > len(body) {
						break
					}
					filter := string(body[pos : pos+tl])
					pos += tl + 1
					bc.mu.Lock()
					bc.subs = append(bc.subs, filter)
					bc.mu.Unlock()
					codes = append(codes, 0x00)
				}
				bc.mu.Lock()
				_, _ = bc.conn.Write(encodeMQTTPacket(mqttSUBACK, append(pid, codes...)))
				bc.mu.Unlock()
				// Auto-publish NBIRTH/DBIRTH when a host subscribes to spBv1.0
				go s.PublishBirth()
			}
		case mqttPUBLISH:
			qos := (hdr >> 1) & 0x03
			if topic, payload, perr := parsePublish(body, qos); perr == nil {
				s.log(core.DirRX, topic, "PUBLISH", fmt.Sprintf("收到 %s (%d B)", topic, len(payload)))
				if strings.Contains(topic, "/NCMD/") {
					if pl, derr := DecodePayload(payload); derr == nil {
						for _, m := range pl.Metrics {
							if m.Name == "Node Control/Rebirth" && m.Value == "true" {
								s.mu.Lock()
								s.rebirths++
								s.mu.Unlock()
								go s.PublishBirth()
							}
						}
					}
				}
				if strings.Contains(topic, "/DCMD/") {
					if pl, derr := DecodePayload(payload); derr == nil {
						s.mu.Lock()
						for _, cmd := range pl.Metrics {
							for i := range s.cfg.Metrics {
								if s.cfg.Metrics[i].Name == cmd.Name {
									s.cfg.Metrics[i].Value = cmd.Value
								}
							}
						}
						s.mu.Unlock()
						go s.PublishData(nil)
					}
				}
			}
		case mqttPINGREQ:
			bc.mu.Lock()
			_, _ = bc.conn.Write([]byte{mqttPINGRESP, 0x00})
			bc.mu.Unlock()
		case mqttDISCONNECT:
			return
		}
	}
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, Fields: DescribeFields(peer, nil)})
	}
}

// --- Sparkplug B Host Application Client ---

type ReceivedMsg struct {
	Time    string   `json:"time"`
	Topic   string   `json:"topic"`
	MsgType string   `json:"msgType"`
	Seq     uint64   `json:"seq"`
	Metrics []Metric `json:"metrics"`
}

type Client struct {
	host      core.Host
	mu        sync.RWMutex
	cfg       ClientConfig
	conn      net.Conn
	connected bool
	messages  []ReceivedMsg
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

func NewClient(host core.Host) *Client { return &Client{host: host, cfg: DefaultClientConfig()} }
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{"connected": c.connected, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
}
func (c *Client) ListMessages() []ReceivedMsg {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ReceivedMsg, len(c.messages))
	copy(out, c.messages)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ClientID == "" {
		cfg.ClientID = "protosim-spb-host"
	}
	if cfg.HostAppID == "" {
		cfg.HostAppID = "ProtoSim-HostApp"
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), 3*time.Second)
	if err != nil {
		return err
	}
	// MQTT 3.1.1 CONNECT with clean session + Will for STATE offline
	var body []byte
	body = putMQTTString(body, "MQTT")
	body = append(body, 0x04, 0x06, 0x00, 60) // clean session + will flag
	body = putMQTTString(body, cfg.ClientID)
	body = putMQTTString(body, "spBv1.0/STATE/"+cfg.HostAppID)
	body = putMQTTBytes(body, []byte(`{"online":false}`))
	_, err = conn.Write(encodeMQTTPacket(mqttCONNECT, body))
	if err != nil {
		_ = conn.Close()
		return err
	}
	if hdr, _, err := readMQTTPacket(conn); err != nil || hdr != mqttCONNACK {
		_ = conn.Close()
		return errors.New("MQTT CONNACK 失败")
	}

	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.connected = true
	c.stopCh = make(chan struct{})
	c.mu.Unlock()

	// Publish Host Application STATE online
	_, _ = conn.Write(buildPublish("spBv1.0/STATE/"+cfg.HostAppID, []byte(`{"online":true}`), true))
	// Subscribe spBv1.0/<group>/#
	subBody := []byte{0x00, 0x01}
	subBody = putMQTTString(subBody, fmt.Sprintf("spBv1.0/%s/#", cfg.GroupID))
	subBody = append(subBody, 0x00)
	_, _ = conn.Write(encodeMQTTPacket(mqttSUBSCRIBE, subBody))

	c.wg.Add(1)
	go c.readLoop(conn, c.stopCh)
	c.log(core.DirSYS, "", "CONNECT", fmt.Sprintf("已订阅 spBv1.0/%s/#", cfg.GroupID))
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	conn := c.conn
	stop := c.stopCh
	c.conn = nil
	c.connected = false
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if conn != nil {
		_, _ = conn.Write([]byte{mqttDISCONNECT, 0x00})
		_ = conn.Close()
	}
	c.wg.Wait()
	c.log(core.DirSYS, "", "STOP", "Sparkplug B 客户端已断开")
	return nil
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		hdr, body, err := readMQTTPacket(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				c.mu.Lock()
				c.connected = false
				c.mu.Unlock()
				c.log(core.DirSYS, "", "DISCONNECT", fmt.Sprintf("连接已断开: %v", err))
				return
			}
		}
		if hdr&0xF0 == mqttPUBLISH {
			qos := (hdr >> 1) & 0x03
			if topic, payload, perr := parsePublish(body, qos); perr == nil {
				parts := strings.Split(topic, "/")
				mt := topic
				if len(parts) >= 3 {
					mt = parts[2]
				}
				rec := ReceivedMsg{Time: time.Now().Format("15:04:05.000"), Topic: topic, MsgType: mt}
				if pl, derr := DecodePayload(payload); derr == nil {
					rec.Seq = pl.Seq
					rec.Metrics = pl.Metrics
				}
				c.mu.Lock()
				c.messages = append([]ReceivedMsg{rec}, c.messages...)
				if len(c.messages) > 100 {
					c.messages = c.messages[:100]
				}
				c.mu.Unlock()
				c.log(core.DirRX, topic, mt, fmt.Sprintf("%s seq=%d metrics=%d", topic, rec.Seq, len(rec.Metrics)))
				if c.host != nil {
					c.host.Emit("spb:messages", c.ListMessages())
				}
			}
		}
	}
}

func (c *Client) RequestRebirth() error {
	p := Payload{Timestamp: uint64(time.Now().UnixMilli()), Metrics: []Metric{{Name: "Node Control/Rebirth", DataType: TypeBoolean, Value: "true"}}}
	return c.publish(fmt.Sprintf("spBv1.0/%s/NCMD/%s", c.cfg.GroupID, c.cfg.EdgeNodeID), EncodePayload(p))
}

func (c *Client) SendDeviceCmd(name string, dataType uint32, value string) error {
	p := Payload{Timestamp: uint64(time.Now().UnixMilli()), Metrics: []Metric{{Name: name, DataType: dataType, Value: value}}}
	return c.publish(fmt.Sprintf("spBv1.0/%s/DCMD/%s/%s", c.cfg.GroupID, c.cfg.EdgeNodeID, c.cfg.DeviceID), EncodePayload(p))
}

func (c *Client) publish(topic string, payload []byte) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New("Sparkplug B 客户端未连接")
	}
	_, err := conn.Write(buildPublish(topic, payload, false))
	c.log(core.DirTX, topic, "CMD", fmt.Sprintf("发送 %s (%d B)", topic, len(payload)))
	return err
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}

// --- Plugin Wiring ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Sparkplug B",
		Description: "Eclipse Sparkplug 3.0.0 工业 MQTT 规范 (1883、NBIRTH/NDEATH/DBIRTH/DDATA/NCMD/DCMD、Protobuf 载荷、Rebirth)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "Sparkplug 3.0.0",
		DefaultPort: DefaultPort,
	}
}

func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}

func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	return json.MarshalIndent(ServerFileConfig{Version: 1, Server: DefaultServerConfig()}, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		si := &serverInst{srv: NewServer(host)}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveCfg(p, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
			} else if err == nil {
				if fc, lerr := loadCfg(p); lerr == nil {
					si.srv.ApplyConfig(fc.Server)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	srv     *Server
	cfgPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
	}
	return nil
}
func (si *serverInst) Stop() error { return si.srv.Stop() }
func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "stats": si.srv.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	case "publish_birth":
		si.srv.PublishBirth()
		return map[string]any{"ok": true}, nil
	case "publish_data":
		var metrics []Metric
		_ = json.Unmarshal(params, &metrics)
		si.srv.PublishData(metrics)
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf("未知 Sparkplug B 服务端指令: %s", method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	return ci.cli.Start(cfg)
}
func (ci *clientInst) Stop() error { return ci.cli.Stop() }
func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status(), "messages": ci.cli.ListMessages()}, nil
	case "rebirth":
		return map[string]any{"ok": true}, ci.cli.RequestRebirth()
	case "send_dcmd":
		var p struct {
			Name     string `json:"name"`
			DataType uint32 `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SendDeviceCmd(p.Name, p.DataType, p.Value)
	default:
		return nil, fmt.Errorf("未知 Sparkplug B 客户端指令: %s", method)
	}
}

func loadCfg(path string) (ServerFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	err = json.Unmarshal(b, &fc)
	return fc, err
}

func saveCfg(path string, fc ServerFileConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
