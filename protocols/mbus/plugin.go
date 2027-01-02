package mbus

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "M-Bus",
		Description: "EN 13757-2 / EN 13757-3 仪表总线协议：标准串口 FT 1.2 (2400 8E1) + M-Bus-over-TCP 透明网关 (默认 10001)；支持主/二级地址寻址、通配选择、DIF/VIF 可变数据编解码、多表模拟与故障注入",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "EN 13757-2 / -3 (Serial/TCP)",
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
		return json.MarshalIndent(DefaultServerFileConfig(), "", "  ")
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
					fc := DefaultServerFileConfig()
					if werr := core.WriteJSONFileAtomic(p, fc); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
					s.ApplyFileConfig(fc)
				} else if err == nil {
					var fc ServerFileConfig
					if rerr := core.ReadJSONFile(p, &fc); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						s.ApplyFileConfig(fc)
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

func (si *serverInstance) persistCurrentLocked() {
	si.cfgMu.RLock()
	target := si.cfgPath
	si.cfgMu.RUnlock()
	if target != "" {
		_ = core.WriteJSONFileAtomic(target, si.server.ExportFileConfig())
	}
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil

	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config ServerConfig  `json:"config"`
			Meters []MeterConfig `json:"meters"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cur := si.server.ExportFileConfig()
		fc := ServerFileConfig{
			Version: 1,
			Server:  p.Config,
			Meters:  p.Meters,
		}
		if fc.Meters == nil {
			fc.Meters = cur.Meters
		}
		fc.normalize()
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, fc); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
		}
		si.server.ApplyFileConfig(fc)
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
		si.server.ApplyFileConfig(fc)
		return si.snapshot(), nil

	case "reset_config_path":
		fc := DefaultServerFileConfig()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			if err := core.WriteJSONFileAtomic(defPath, fc); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.ApplyFileConfig(fc)
		return si.snapshot(), nil

	case "upsert_meter":
		var m MeterConfig
		if err := json.Unmarshal(params, &m); err != nil {
			return nil, err
		}
		si.server.UpsertMeter(m)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "delete_meter":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.DeleteMeter(p.ID)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		_ = si.server.DisconnectConn(p.ID)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 M-Bus 服务端指令: %s", "Unknown M-Bus server command: %s"), method)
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

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil

	case "snd_nke":
		var p struct {
			Addr uint8 `json:"addr"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.SndNKE(p.Addr)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("SND_NKE A=%d 成功 (0xE5)", "SND_NKE A=%d OK (0xE5)"), p.Addr))
		}
		return ci.client.SnapshotMap(), err

	case "req_ud2":
		var p struct {
			Addr uint8 `json:"addr"`
		}
		_ = json.Unmarshal(params, &p)
		ms, err := ci.client.ReqUD2(p.Addr)
		if err == nil && ms != nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("REQ_UD2 A=%d 读取 %s (%s) 共 %d 条记录", "REQ_UD2 A=%d read %s (%s), %d record(s)"), p.Addr, ms.ID, ms.Manufacturer, len(ms.Records)))
		}
		return ci.client.SnapshotMap(), err

	case "req_ud1":
		var p struct {
			Addr uint8 `json:"addr"`
		}
		_ = json.Unmarshal(params, &p)
		st, err := ci.client.ReqUD1(p.Addr)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("REQ_UD1 A=%d 告警状态: 0x%02X", "REQ_UD1 A=%d alarm status: 0x%02X"), p.Addr, st))
		}
		return ci.client.SnapshotMap(), err

	case "select_secondary":
		var p struct {
			Mask string `json:"mask"`
		}
		_ = json.Unmarshal(params, &p)
		res, err := ci.client.SelectSecondary(p.Mask)
		if err == nil {
			switch res {
			case "single":
				ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("已唯一选中二级地址 %s (可用 A=253 抄表)", "Selected unique secondary mask %s (poll A=253)"), p.Mask))
			case "none":
				ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("无表计匹配掩码 %s", "No meter matched mask %s"), p.Mask))
			}
		} else if errors.Is(err, ErrCollision) {
			ci.client.setLastCmdResult(core.Tr("总线冲突：多个表计匹配该通配掩码，请缩小范围", "Collision: multiple meters matched wildcard mask"))
		}
		return ci.client.SnapshotMap(), err

	case "set_primary":
		var p struct {
			OldAddr uint8 `json:"oldAddr"`
			NewAddr uint8 `json:"newAddr"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.SetPrimaryAddress(p.OldAddr, p.NewAddr)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("主地址已从 %d 修改为 %d", "Primary address changed %d -> %d"), p.OldAddr, p.NewAddr))
		}
		return ci.client.SnapshotMap(), err

	case "app_reset":
		var p struct {
			Addr    uint8 `json:"addr"`
			Subcode uint8 `json:"subcode"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.AppReset(p.Addr, p.Subcode)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("应用复位 A=%d (子码 0x%02X) 完成", "App reset A=%d (sub=0x%02X) done"), p.Addr, p.Subcode))
		}
		return ci.client.SnapshotMap(), err

	case "scan_primary":
		var p struct {
			Start uint8 `json:"start"`
			End   uint8 `json:"end"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Start == 0 && p.End == 0 {
			p.Start = 1
			p.End = 10
		}
		found, err := ci.client.ScanPrimary(p.Start, p.End)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("主地址扫描 [%d..%d] 发现 %d 块表计", "Primary scan [%d..%d] found %d meter(s)"), p.Start, p.End, len(found)))
		}
		return ci.client.SnapshotMap(), err

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.SendRawHex(p.Hex)
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("原始帧已发送", "Raw frame sent"))
		}
		return ci.client.SnapshotMap(), err

	case "set_polls":
		if err := ci.client.SetPolls(params); err != nil {
			var wrap struct {
				Polls json.RawMessage `json:"polls"`
			}
			if uerr := json.Unmarshal(params, &wrap); uerr == nil && len(wrap.Polls) > 0 {
				if err2 := ci.client.SetPolls(wrap.Polls); err2 != nil {
					return nil, err2
				}
				return ci.client.SnapshotMap(), nil
			}
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 M-Bus 客户端指令: %s", "Unknown M-Bus client command: %s"), method)
	}
}
