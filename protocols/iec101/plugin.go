package iec101

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
	"protosim/protocols/iec104"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "IEC101",
		Description: "IEC 60870-5-101 纯串口远动规约（FT 1.2 帧、平衡/非平衡传输、0/1/2B 链路地址、ACD/Class1/Class2、FCB 重发、CP24/CP56 时标、遥控 SBO、文件传输，无 TCP 透传）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 60870-5-101",
		DefaultPort: 0,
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
		return json.MarshalIndent(DefaultServerFileConfig(), "", "  ")
	}
	return json.MarshalIndent(DefaultClientConfig(), "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		store := iec104.NewPointStore()
		s := NewServer(host, store)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				fdir := filepath.Join(dir, DefaultFilesDirName)
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				cfg := s.GetConfig()
				cfg.FileDir = fdir
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					fc := ServerFileConfig{Version: 1, Server: cfg, Points: store.Snapshot()}
					if werr := core.WriteJSONFileAtomic(p, fc); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
					s.ApplyConfig(cfg)
				} else if err == nil {
					var fc ServerFileConfig
					if rerr := core.ReadJSONFile(p, &fc); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						fc.normalize()
						if fc.Server.FileDir == "" {
							fc.Server.FileDir = fdir
						}
						store.ApplySnapshot(fc.Points)
						s.ApplyConfig(fc.Server)
					}
				}
				_ = s.FileStore().SetRootDir(s.GetConfig().FileDir)
				_ = s.FileStore().EnsureDemoFiles()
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
			Path   string              `json:"path"`
			Config ServerConfig        `json:"config"`
			Points []iec104.PointEntry `json:"points"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		p.Config.normalize()
		pts := p.Points
		if pts == nil {
			pts = si.server.PointStore().Snapshot()
		}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			fc := ServerFileConfig{Version: 1, Server: p.Config, Points: pts}
			if err := core.WriteJSONFileAtomic(target, fc); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
		}
		si.server.PointStore().ApplySnapshot(pts)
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
		var fc ServerFileConfig
		if err := core.ReadJSONFile(target, &fc); err != nil {
			return nil, err
		}
		fc.normalize()
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.PointStore().ApplySnapshot(fc.Points)
		si.server.ApplyConfig(fc.Server)
		return si.snapshot(), nil
	case "reset_config_path":
		fc := DefaultServerFileConfig()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			fc.Server.FileDir = filepath.Join(filepath.Dir(defPath), DefaultFilesDirName)
			if err := core.WriteJSONFileAtomic(defPath, fc); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.PointStore().ApplySnapshot(fc.Points)
		si.server.ApplyConfig(fc.Server)
		return si.snapshot(), nil
	case "upsert_point":
		var pt iec104.PointEntry
		if err := json.Unmarshal(params, &pt); err != nil {
			return nil, err
		}
		if err := si.server.PointStore().Upsert(pt); err != nil {
			return nil, err
		}
		si.server.emitData(true)
		return si.snapshot(), nil
	case "delete_point":
		var p struct {
			CA  uint16 `json:"ca"`
			IOA uint32 `json:"ioa"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.PointStore().Delete(p.CA, p.IOA)
		si.server.emitData(true)
		return si.snapshot(), nil
	case "push_spontaneous":
		var p struct {
			CA  uint16 `json:"ca"`
			IOA uint32 `json:"ioa"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.PushSpontaneous(p.CA, p.IOA)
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
			fc := ServerFileConfig{Version: 1, Server: si.server.GetConfig(), Points: si.server.PointStore().Snapshot()}
			_ = core.WriteJSONFileAtomic(target, fc)
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil
	case "import_file":
		var p struct {
			Path string `json:"path"`
			NOF  uint16 `json:"nof"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if _, err := si.server.FileStore().ImportLocalFile(p.Path, p.NOF); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "delete_file":
		var p struct {
			NOF uint16 `json:"nof"`
		}
		_ = json.Unmarshal(params, &p)
		if err := si.server.FileStore().Delete(p.NOF); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 IEC101 服务端指令: %s", "Unknown IEC101 server command: %s"), method)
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

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil
	case "init_link":
		return ci.client.SnapshotMap(), ci.client.InitLink()
	case "reset_link":
		return ci.client.SnapshotMap(), ci.client.ResetLink()
	case "link_status":
		_, err := ci.client.RequestLinkStatus()
		return ci.client.SnapshotMap(), err
	case "test_link":
		return ci.client.SnapshotMap(), ci.client.TestLink()
	case "poll_class1":
		return ci.client.SnapshotMap(), ci.client.PollClass1()
	case "poll_class2":
		return ci.client.SnapshotMap(), ci.client.PollClass2()
	case "general_interrogation":
		var p struct {
			CA        uint16 `json:"ca"`
			QOI       uint8  `json:"qoi"`
			Broadcast bool   `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		if p.Broadcast {
			return ci.client.SnapshotMap(), ci.client.BroadcastGeneralInterrogation(p.QOI)
		}
		return ci.client.SnapshotMap(), ci.client.GeneralInterrogation(p.CA, p.QOI)
	case "counter_interrogation":
		var p struct {
			CA  uint16 `json:"ca"`
			QCC uint8  `json:"qcc"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.CounterInterrogation(p.CA, p.QCC)
	case "read_point":
		var p struct {
			CA  uint16 `json:"ca"`
			IOA uint32 `json:"ioa"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.ReadPoint(p.CA, p.IOA)
	case "clock_sync":
		var p struct {
			CA uint16 `json:"ca"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.ClockSync(p.CA)
	case "test_command":
		var p struct {
			CA  uint16 `json:"ca"`
			TSC uint16 `json:"tsc"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.TestCommand(p.CA, p.TSC)
	case "delay_acq":
		var p struct {
			CA      uint16 `json:"ca"`
			DelayMs uint16 `json:"delayMs"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.DelayAcquisition(p.CA, p.DelayMs)
	case "reset_process":
		var p struct {
			CA  uint16 `json:"ca"`
			QRP uint8  `json:"qrp"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.ResetProcess(p.CA, p.QRP)
	case "send_control":
		var p struct {
			CA         uint16  `json:"ca"`
			TypeID     uint8   `json:"typeId"`
			IOA        uint32  `json:"ioa"`
			BoolVal    bool    `json:"boolVal"`
			DPI        uint8   `json:"dpi"`
			FloatVal   float32 `json:"floatVal"`
			IntVal     int32   `json:"intVal"`
			UintVal    uint32  `json:"uintVal"`
			SelectExec bool    `json:"selectExec"`
			Deact      bool    `json:"deact"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		obj := iec104.InfoObject{
			IOA: p.IOA, BoolVal: p.BoolVal, DPI: p.DPI,
			FloatVal: p.FloatVal, IntVal: p.IntVal, UintVal: p.UintVal,
			SelectExec: p.SelectExec,
		}
		return ci.client.SnapshotMap(), ci.client.SendControl(p.CA, p.TypeID, obj, p.Deact)
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.SnapshotMap(), ci.client.SendRawHex(p.Hex)
	case "list_files":
		var p struct {
			CA uint16 `json:"ca"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		files, err := ci.client.ListFiles(p.CA)
		m := ci.client.SnapshotMap()
		m["files"] = files
		return m, err
	case "download_file":
		var p struct {
			CA      uint16 `json:"ca"`
			NOF     uint16 `json:"nof"`
			DstPath string `json:"dstPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		data, err := ci.client.DownloadFile(p.CA, p.NOF)
		if err != nil {
			return nil, err
		}
		if p.DstPath != "" {
			if err := os.MkdirAll(filepath.Dir(p.DstPath), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(p.DstPath, data, 0o644); err != nil {
				return nil, err
			}
		}
		return map[string]any{"nof": p.NOF, "size": len(data), "dstPath": p.DstPath}, nil
	case "delete_file":
		var p struct {
			CA  uint16 `json:"ca"`
			NOF uint16 `json:"nof"`
		}
		_ = json.Unmarshal(params, &p)
		if p.CA == 0 {
			p.CA = ci.client.GetConfig().CommonAddress
		}
		return ci.client.SnapshotMap(), ci.client.DeleteFile(p.CA, p.NOF)
	case "set_polls":
		var p struct {
			Polls []PollTask `json:"polls"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetPolls(p.Polls)
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 IEC101 客户端指令: %s", "Unknown IEC101 client command: %s"), method)
	}
}
