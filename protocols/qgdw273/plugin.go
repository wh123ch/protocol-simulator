package qgdw273

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"protosim/core"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "QGDW273",
		Description: "继电保护故障信息处理系统主—子站通信规约（TCP/2404、APCI+13位长度、CP56Time2a、通用分类、录波/一般文件与故障历史）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "Q/GDW 273-2009",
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
	if role == core.RoleServer {
		return json.MarshalIndent(DefaultServerConfig(), "", "  ")
	}
	return json.MarshalIndent(DefaultClientConfig(), "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
						s.logSys("ERROR", "创建默认配置失败: "+werr.Error(), true)
					}
				} else if err == nil {
					var cfg ServerConfig
					if rerr := core.ReadJSONFile(p, &cfg); rerr != nil {
						s.logSys("ERROR", "读取配置文件失败: "+rerr.Error(), true)
					} else {
						s.ApplyConfig(cfg)
					}
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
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
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return si.server.Start(cfg)
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil

	case "save_config_file":
		var p struct {
			Path   string       `json:"path"`
			Config ServerConfig `json:"config"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		p.Config.normalize()
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, p.Config); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(p.Config)
		return si.snapshot(), nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(target, &cfg); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.ApplyConfig(cfg)
		return si.snapshot(), nil

	case "reset_config_path":
		def := DefaultServerConfig()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			if err := core.WriteJSONFileAtomic(defPath, def); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(def)
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
		}
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DisconnectConn(p.ID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "push_event":
		var p struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.PushEvent(p.Kind, params); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "import_file":
		var p struct {
			Category string `json:"category"`
			SrcPath  string `json:"srcPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.ImportStoredFile(p.Category, p.SrcPath); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "delete_file":
		var p struct {
			Category string `json:"category"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DeleteStoredFile(p.Category, p.Name); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf("未知 QGDW273 服务端指令: %s", method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func parseOptTime(s string) time.Time {
	s = trimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t
		}
	}
	return time.Time{}
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil
	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true, "status": ci.client.Status()}, nil
	case "start_dt":
		if err := ci.client.StartDT(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "stop_dt":
		if err := ci.client.StopDT(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "test_fr":
		if err := ci.client.TestFR(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "time_sync":
		var p struct {
			Time string `json:"time"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.TimeSync(parseOptTime(p.Time)); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "general_interrogation":
		var p struct {
			DevAddr byte `json:"devAddr"`
			SCN     byte `json:"scn"`
		}
		_ = json.Unmarshal(params, &p)
		if p.SCN == 0 {
			p.SCN = 1
		}
		if err := ci.client.GeneralInterrogation(p.DevAddr, p.SCN); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "read_generic":
		var p struct {
			DevAddr byte `json:"devAddr"`
			INF     byte `json:"inf"`
			Group   byte `json:"group"`
			Entry   byte `json:"entry"`
			KOD     byte `json:"kod"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.INF == 0 {
			p.INF = INFReadGroupDirs
		}
		if p.KOD == 0 && p.INF != INFReadGroupDirs && p.INF != INFReadEntryDir {
			p.KOD = KODActual
		}
		if err := ci.client.ReadGeneric(p.DevAddr, p.INF, p.Group, p.Entry, p.KOD); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "write_setting":
		var p struct {
			DevAddr   byte    `json:"devAddr"`
			Group     byte    `json:"group"`
			Entry     byte    `json:"entry"`
			ValueKind string  `json:"valueKind"`
			FloatVal  float64 `json:"floatVal"`
			UintVal   uint32  `json:"uintVal"`
			StrVal    string  `json:"strVal"`
			TwoStep   bool    `json:"twoStep"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cot, err := ci.client.WriteSetting(p.DevAddr, p.Group, p.Entry, p.ValueKind, p.FloatVal, p.UintVal, p.StrVal, p.TwoStep)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "cot": cot, "cotLabel": COTLabel(cot), "snapshot": ci.client.SnapshotMap()}, nil
	case "execute_write":
		var p struct {
			DevAddr byte `json:"devAddr"`
		}
		_ = json.Unmarshal(params, &p)
		cot, err := ci.client.ExecuteWrite(p.DevAddr)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "cot": cot, "cotLabel": COTLabel(cot), "snapshot": ci.client.SnapshotMap()}, nil
	case "list_dist_files":
		var p struct {
			INF       byte   `json:"inf"`
			StartTime string `json:"startTime"`
			EndTime   string `json:"endTime"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.ListDistFiles(p.INF, parseOptTime(p.StartTime), parseOptTime(p.EndTime)); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "download_dist_file":
		var p struct {
			INF          byte   `json:"inf"`
			FileName     string `json:"fileName"`
			StartPos     uint32 `json:"startPos"`
			DeviceFileNo uint32 `json:"deviceFileNo"`
			SaveDir      string `json:"saveDir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.DownloadDistFile(p.INF, p.FileName, p.StartPos, p.DeviceFileNo, p.SaveDir); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "list_gen_files":
		var p struct {
			Pattern   string `json:"pattern"`
			StartTime string `json:"startTime"`
			EndTime   string `json:"endTime"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Pattern == "" {
			p.Pattern = "*"
		}
		if err := ci.client.ListGenFiles(p.Pattern, parseOptTime(p.StartTime), parseOptTime(p.EndTime)); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "download_gen_file":
		var p struct {
			FileName string `json:"fileName"`
			StartPos uint32 `json:"startPos"`
			SaveDir  string `json:"saveDir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.DownloadGenFile(p.FileName, p.StartPos, p.SaveDir); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "query_history":
		var p struct {
			DevAddr   byte   `json:"devAddr"`
			INF       byte   `json:"inf"`
			EventType byte   `json:"eventType"`
			StartTime string `json:"startTime"`
			EndTime   string `json:"endTime"`
		}
		_ = json.Unmarshal(params, &p)
		if p.EventType == 0 {
			p.EventType = 0xFF
		}
		if err := ci.client.QueryHistory(p.DevAddr, p.INF, p.EventType, parseOptTime(p.StartTime), parseOptTime(p.EndTime)); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "cancel_op":
		var p struct {
			ASDUType byte `json:"asduType"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.CancelOp(p.ASDUType); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendRawHex(p.Hex); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf("未知 QGDW273 客户端指令: %s", method)
	}
}
