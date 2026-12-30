package mtconnect

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
	ProtocolID           = "mtconnect"
	DefaultPort          = 5000
	ServerConfigFileName = "mtconnect-server.json"
)

func init() { core.Register(&factory{}) }

type DataItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"` // SAMPLE, EVENT, CONDITION
	Type     string `json:"type"`     // POSITION, EXECUTION, CONTROLLER_MODE, AVAILABILITY, etc.
	Units    string `json:"units,omitempty"`
	Value    string `json:"value"`
}

type HistoryEntry struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	ItemID    string `json:"itemId"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	Type      string `json:"type"`
	Value     string `json:"value"`
}

type ServerConfig struct {
	Host       string     `json:"host"`
	Port       int        `json:"port"`
	DeviceID   string     `json:"deviceId"`
	DeviceName string     `json:"deviceName"`
	UUID       string     `json:"uuid"`
	Items      []DataItem `json:"items"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:       "0.0.0.0",
		Port:       DefaultPort,
		DeviceID:   "cnc-01",
		DeviceName: "ProtoSim-VMC-850",
		UUID:       "00000000-0000-4000-8000-000000000001",
		Items: []DataItem{
			{ID: "avail", Name: "availability", Category: "EVENT", Type: "AVAILABILITY", Value: "AVAILABLE"},
			{ID: "mode", Name: "controller_mode", Category: "EVENT", Type: "CONTROLLER_MODE", Value: "AUTOMATIC"},
			{ID: "exec", Name: "execution", Category: "EVENT", Type: "EXECUTION", Value: "ACTIVE"},
			{ID: "prog", Name: "program", Category: "EVENT", Type: "PROGRAM", Value: "O1001.NC"},
			{ID: "xpos", Name: "Xact", Category: "SAMPLE", Type: "POSITION", Units: "MILLIMETER", Value: "120.500"},
			{ID: "ypos", Name: "Yact", Category: "SAMPLE", Type: "POSITION", Units: "MILLIMETER", Value: "45.200"},
			{ID: "zpos", Name: "Zact", Category: "SAMPLE", Type: "POSITION", Units: "MILLIMETER", Value: "-12.000"},
			{ID: "spindle", Name: "Srpm", Category: "SAMPLE", Type: "ROTARY_VELOCITY", Units: "REVOLUTION/MINUTE", Value: "6000"},
			{ID: "temp", Name: "system_temp", Category: "SAMPLE", Type: "TEMPERATURE", Units: "CELSIUS", Value: "36.2"},
		},
	}
}

type ClientConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func DefaultClientConfig() ClientConfig { return ClientConfig{Host: "127.0.0.1", Port: DefaultPort} }

// --- MTConnect XML Agent Server ---

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	instanceID uint64
	seq        atomic.Uint64
	history    []HistoryEntry
	probeHits  uint64
	currHits   uint64
	sampleHits uint64
	assetHits  uint64
	httpSrv    *http.Server
	ln         net.Listener
	listenAddr string
}

func NewServer(host core.Host) *Server {
	s := &Server{host: host, instanceID: uint64(time.Now().Unix())}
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
	s.cfg = cfg
	for _, it := range cfg.Items {
		seq := s.seq.Add(1)
		s.history = append(s.history, HistoryEntry{
			Seq: seq, Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			ItemID: it.ID, Name: it.Name, Category: it.Category, Type: it.Type, Value: it.Value,
		})
	}
	if len(s.history) > 500 {
		s.history = s.history[len(s.history)-500:]
	}
}

func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]any{"probeHits": s.probeHits, "currentHits": s.currHits, "sampleHits": s.sampleHits, "assetHits": s.assetHits, "lastSeq": s.seq.Load(), "historyCount": len(s.history)}
}

func (s *Server) UpdateItem(id, val string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.cfg.Items {
		if s.cfg.Items[i].ID == id {
			s.cfg.Items[i].Value = val
			it := s.cfg.Items[i]
			seq := s.seq.Add(1)
			s.history = append(s.history, HistoryEntry{
				Seq: seq, Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				ItemID: it.ID, Name: it.Name, Category: it.Category, Type: it.Type, Value: val,
			})
			if len(s.history) > 500 {
				s.history = s.history[len(s.history)-500:]
			}
			if s.host != nil {
				s.host.Emit("mtc:items", s.cfg.Items)
			}
			return nil
		}
	}
	return fmt.Errorf(core.Tr("DataItem 不存在: %s", "DataItem does not exist: %s"), id)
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
	mux := http.NewServeMux()
	mux.HandleFunc("/probe", s.handleProbe)
	mux.HandleFunc("/current", s.handleCurrent)
	mux.HandleFunc("/sample", s.handleSample)
	mux.HandleFunc("/assets", s.handleAssets)
	mux.HandleFunc("/", s.handleProbe)
	srv := &http.Server{Handler: mux}
	s.httpSrv = srv
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()

	s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("MTConnect Agent 已监听 HTTP %s", "MTConnect Agent listening on HTTP %s"), s.listenAddr))
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.ln
	s.httpSrv = nil
	s.ln = nil
	s.listenAddr = ""
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.log(core.DirSYS, "", "STOP", core.Tr("MTConnect Agent 已停止", "MTConnect Agent stopped"))
	return nil
}

func xmlEsc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.probeHits++
	cfg := s.cfg
	inst := s.instanceID
	s.mu.Unlock()
	pickedItems := FilterItems(cfg.Items, r.URL.Query().Get("path"))
	if wantsJSON(r) {
		writeJSON(w, map[string]any{"instanceId": inst, "deviceId": cfg.DeviceID, "deviceName": cfg.DeviceName, "uuid": cfg.UUID, "dataItems": pickedItems})
		s.log(core.DirRX, r.RemoteAddr, "PROBE", "GET "+r.URL.RequestURI())
		s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("PROBE JSON (%d items)", len(pickedItems)))
		return
	}
	var items strings.Builder
	for _, it := range pickedItems {
		u := ""
		if it.Units != "" {
			u = fmt.Sprintf(` units="%s"`, xmlEsc(it.Units))
		}
		fmt.Fprintf(&items, `        <DataItem category="%s" id="%s" name="%s" type="%s"%s/>`+"\n", xmlEsc(it.Category), xmlEsc(it.ID), xmlEsc(it.Name), xmlEsc(it.Type), u)
	}
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<MTConnectDevices xmlns="urn:mtconnect.org:MTConnectDevices:1.4">
  <Header creationTime="%s" sender="ProtoSim-Agent" instanceId="%d" version="1.4.0.0" assetBufferSize="100" assetCount="1" bufferSize="500"/>
  <Devices>
    <Device id="%s" name="%s" uuid="%s">
      <DataItems>
%s      </DataItems>
    </Device>
  </Devices>
</MTConnectDevices>`, time.Now().UTC().Format(time.RFC3339), inst, xmlEsc(cfg.DeviceID), xmlEsc(cfg.DeviceName), xmlEsc(cfg.UUID), items.String())
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = w.Write([]byte(body))
	s.log(core.DirRX, r.RemoteAddr, "PROBE", "GET "+r.URL.RequestURI())
	s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("PROBE XML (%d B)", len(body)))
}

func (s *Server) handleCurrent(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.currHits++
	cfg := s.cfg
	inst := s.instanceID
	last := s.seq.Load()
	first := uint64(1)
	if len(s.history) > 0 {
		first = s.history[0].Seq
	}
	s.mu.Unlock()
	pickedItems := FilterItems(cfg.Items, r.URL.Query().Get("path"))
	if wantsJSON(r) {
		writeJSON(w, map[string]any{"instanceId": inst, "firstSequence": first, "lastSequence": last, "nextSequence": last + 1, "deviceId": cfg.DeviceID, "dataItems": pickedItems})
		s.log(core.DirRX, r.RemoteAddr, "CURRENT", "GET "+r.URL.RequestURI())
		s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("CURRENT JSON (%d items)", len(pickedItems)))
		return
	}
	var samples, events, conds strings.Builder
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	for i, it := range pickedItems {
		switch strings.ToUpper(it.Category) {
		case "SAMPLE":
			fmt.Fprintf(&samples, `          <DataItem dataItemId="%s" name="%s" type="%s" sequence="%d" timestamp="%s">%s</DataItem>`+"\n",
				xmlEsc(it.ID), xmlEsc(it.Name), xmlEsc(it.Type), i+1, ts, xmlEsc(it.Value))
		case "CONDITION":
			tag := conditionTag(it.Value)
			fmt.Fprintf(&conds, `          <%s dataItemId="%s" name="%s" type="%s" sequence="%d" timestamp="%s">%s</%s>`+"\n",
				tag, xmlEsc(it.ID), xmlEsc(it.Name), xmlEsc(it.Type), i+1, ts, xmlEsc(it.Value), tag)
		default:
			fmt.Fprintf(&events, `          <DataItem dataItemId="%s" name="%s" type="%s" sequence="%d" timestamp="%s">%s</DataItem>`+"\n",
				xmlEsc(it.ID), xmlEsc(it.Name), xmlEsc(it.Type), i+1, ts, xmlEsc(it.Value))
		}
	}
	condBlock := ""
	if conds.Len() > 0 {
		condBlock = fmt.Sprintf("        <Condition>\n%s        </Condition>\n", conds.String())
	}
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<MTConnectStreams xmlns="urn:mtconnect.org:MTConnectStreams:1.4">
  <Header creationTime="%s" sender="ProtoSim-Agent" instanceId="%d" version="1.4.0.0" bufferSize="500" nextSequence="%d" firstSequence="%d" lastSequence="%d"/>
  <Streams>
    <DeviceStream name="%s" uuid="%s">
      <ComponentStream component="Device" name="%s" componentId="%s">
        <Samples>
%s        </Samples>
        <Events>
%s        </Events>
%s      </ComponentStream>
    </DeviceStream>
  </Streams>
</MTConnectStreams>`, time.Now().UTC().Format(time.RFC3339), inst, last+1, first, last, xmlEsc(cfg.DeviceName), xmlEsc(cfg.UUID), xmlEsc(cfg.DeviceName), xmlEsc(cfg.DeviceID), samples.String(), events.String(), condBlock)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = w.Write([]byte(body))
	s.log(core.DirRX, r.RemoteAddr, "CURRENT", "GET "+r.URL.RequestURI())
	s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("CURRENT XML (%d B)", len(body)))
}

func (s *Server) handleSample(w http.ResponseWriter, r *http.Request) {
	from, _ := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	if count <= 0 || count > 200 {
		count = 100
	}
	pathExpr := r.URL.Query().Get("path")
	if iv, err := strconv.Atoi(r.URL.Query().Get("interval")); err == nil && iv > 0 {
		s.mu.Lock()
		s.sampleHits++
		s.mu.Unlock()
		s.log(core.DirRX, r.RemoteAddr, "SAMPLE", "GET "+r.URL.RequestURI())
		s.handleSampleStream(w, r, iv, from, count, pathExpr)
		return
	}
	s.mu.Lock()
	s.sampleHits++
	cfg := s.cfg
	inst := s.instanceID
	last := s.seq.Load()
	first := uint64(1)
	if len(s.history) > 0 {
		first = s.history[0].Seq
	}
	var picked []HistoryEntry
	for _, h := range s.history {
		if h.Seq >= from {
			picked = append(picked, h)
			if len(picked) >= count {
				break
			}
		}
	}
	s.mu.Unlock()
	picked = FilterHistory(picked, pathExpr)
	if wantsJSON(r) {
		writeJSON(w, map[string]any{"instanceId": inst, "firstSequence": first, "lastSequence": last, "nextSequence": last + 1, "samples": picked})
		s.log(core.DirRX, r.RemoteAddr, "SAMPLE", "GET "+r.URL.RequestURI())
		s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("SAMPLE JSON (%d rows)", len(picked)))
		return
	}
	body := s.buildSampleXML(cfg, inst, first, last, picked)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = w.Write([]byte(body))
	s.log(core.DirRX, r.RemoteAddr, "SAMPLE", "GET "+r.URL.RequestURI())
	s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("SAMPLE XML (%d B)", len(body)))
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.assetHits++
	inst := s.instanceID
	s.mu.Unlock()
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<MTConnectAssets xmlns="urn:mtconnect.org:MTConnectAssets:1.4">
  <Header creationTime="%s" sender="ProtoSim-Agent" instanceId="%d" version="1.4.0.0" assetBufferSize="100" assetCount="1"/>
  <Assets>
    <CuttingTool assetId="CT-001" toolId="T01" serialNumber="SN-001" timestamp="%s">
      <Description>End Mill 10mm Carbide</Description>
    </CuttingTool>
  </Assets>
</MTConnectAssets>`, time.Now().UTC().Format(time.RFC3339), inst, time.Now().UTC().Format(time.RFC3339))
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = w.Write([]byte(body))
	s.log(core.DirRX, r.RemoteAddr, "ASSETS", "GET "+r.URL.RequestURI())
	s.log(core.DirTX, r.RemoteAddr, "200", fmt.Sprintf("ASSETS XML (%d B)", len(body)))
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, Fields: DescribeHTTPFields(fc, sum, "text/xml", "-")})
	}
}

// --- Client ---

type Client struct {
	host    core.Host
	mu      sync.RWMutex
	cfg     ClientConfig
	running bool
	hc      *http.Client
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), hc: &http.Client{Timeout: 3 * time.Second}}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{"running": c.running, "target": fmt.Sprintf("http://%s", net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)))}
}
func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	c.mu.Lock()
	c.cfg = cfg
	c.running = true
	c.mu.Unlock()
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("MTConnect 客户端已就绪 → http://%s", "MTConnect client ready → http://%s"), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))})
	}
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	c.running = false
	c.mu.Unlock()
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("MTConnect 客户端已停止", "MTConnect client stopped")})
	}
	return nil
}

func (c *Client) Fetch(path string) (string, error) {
	c.mu.RLock()
	if !c.running {
		c.mu.RUnlock()
		return "", errors.New(core.Tr("MTConnect 客户端未启动", "MTConnect client is not started"))
	}
	url := fmt.Sprintf("http://%s%s", net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)), path)
	c.mu.RUnlock()
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirTX, Peer: url, FC: "GET", Summary: "GET " + path, Fields: DescribeHTTPFields("GET", path, "-", "-")})
	}
	resp, err := c.hc.Get(url)
	if err != nil {
		if c.host != nil {
			c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, Peer: url, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("请求 %s 失败: %v", "Request to %s failed: %v"), url, err), IsError: true})
		}
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirRX, Peer: url, FC: strconv.Itoa(resp.StatusCode), Summary: fmt.Sprintf("GET %s (%d B)", path, len(b)), Fields: DescribeHTTPFields(strconv.Itoa(resp.StatusCode), path, resp.Header.Get("Content-Type"), strconv.Itoa(len(b))), IsError: resp.StatusCode >= 400})
	}
	return string(b), nil
}

// --- Plugin ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "MTConnect",
		Description: "ANSI/MTC1.4 CNC 机床采集标准 (HTTP XML、/probe、/current、/sample、/assets)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "MTConnect 1.4",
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
	case "update_item":
		var p struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateItem(p.ID, p.Value); err != nil {
			return nil, err
		}
		return si.srv.GetConfig().Items, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 MTConnect 服务端指令: %s", "Unknown MTConnect server command: %s"), method)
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
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status()}, nil
	case "fetch":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Path == "" {
			p.Path = "/current"
		}
		body, err := ci.cli.Fetch(p.Path)
		if err != nil {
			return nil, err
		}
		return map[string]any{"xml": body}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 MTConnect 客户端指令: %s", "Unknown MTConnect client command: %s"), method)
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
