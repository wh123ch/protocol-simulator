package dali2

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
		Name:        ProtocolName,
		Description: "DALI-2（IEC 62386-101/-102/-103）智能照明控制总线：TCP 二进制网关（默认 50200）与串口 ASCII HEX 网关（9600 8N1）；支持 DAPC/组播/场景/查询、100ms 发两次规则、24 位二分搜索编址及 Part 103 24-bit 帧编解码（不含物理 1200 bps 曼彻斯特电平收发）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 62386-101/102/103",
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
			Path       string             `json:"path"`
			Config     ServerConfig       `json:"config"`
			Luminaires []LuminaireState   `json:"luminaires"`
			Device     ControlDeviceState `json:"device"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cur := si.server.ExportFileConfig()
		fc := ServerFileConfig{
			Version:    1,
			Server:     p.Config,
			Luminaires: p.Luminaires,
			Device:     p.Device,
		}
		if fc.Luminaires == nil {
			fc.Luminaires = cur.Luminaires
		}
		if fc.Device.Name == "" {
			fc.Device = cur.Device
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

	case "upsert_luminaire":
		var l LuminaireState
		if err := json.Unmarshal(params, &l); err != nil {
			return nil, err
		}
		si.server.UpsertLuminaire(l)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "delete_luminaire":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.DeleteLuminaire(p.ID)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "set_luminaire_level":
		var p struct {
			ID    string `json:"id"`
			Level int    `json:"level"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetLuminaireLevel(p.ID, p.Level)
		return si.snapshot(), nil

	case "toggle_lamp_failure":
		var p struct {
			ID     string `json:"id"`
			Failed bool   `json:"failed"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.ToggleLampFailure(p.ID, p.Failed)
		return si.snapshot(), nil

	case "set_luminaire_group":
		var p struct {
			ID     string `json:"id"`
			Group  int    `json:"group"`
			Member bool   `json:"member"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetLuminaireGroup(p.ID, p.Group, p.Member)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "set_luminaire_scene":
		var p struct {
			ID    string `json:"id"`
			Scene int    `json:"scene"`
			Level int    `json:"level"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetLuminaireScene(p.ID, p.Scene, p.Level)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "randomise_addresses":
		si.server.RandomiseAllAddresses()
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
		return nil, fmt.Errorf(core.Tr("未知 DALI-2 服务端指令: %s", "Unknown DALI-2 server command: %s"), method)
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

	case "direct_arc":
		var p struct {
			AddrType string `json:"addrType"`
			Addr     int    `json:"addr"`
			Level    int    `json:"level"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Level < 0 || p.Level > 255 {
			return nil, fmt.Errorf(core.Tr("亮度超出范围 (0..255): %d", "Level out of range (0..255): %d"), p.Level)
		}
		err := ci.client.DirectArc(p.AddrType, p.Addr, uint8(p.Level))
		return ci.client.SnapshotMap(), err

	case "gear_cmd":
		var p struct {
			AddrType  string `json:"addrType"`
			Addr      int    `json:"addr"`
			Opcode    int    `json:"opcode"`
			UseDTR0   bool   `json:"useDtr0"`
			DTR0      int    `json:"dtr0"`
			SendTwice *bool  `json:"sendTwice"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendGearCommand(p.AddrType, p.Addr, byte(p.Opcode), p.UseDTR0, byte(p.DTR0), p.SendTwice)
		return ci.client.SnapshotMap(), err

	case "special_cmd":
		var p struct {
			Opcode    int   `json:"opcode"`
			Param     int   `json:"param"`
			SendTwice *bool `json:"sendTwice"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendSpecialCommand(byte(p.Opcode), byte(p.Param), p.SendTwice)
		return ci.client.SnapshotMap(), err

	case "query":
		var p struct {
			AddrType string `json:"addrType"`
			Addr     int    `json:"addr"`
			Opcode   int    `json:"opcode"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, desc, err := ci.client.QueryGear(p.AddrType, p.Addr, byte(p.Opcode))
		m := ci.client.SnapshotMap()
		if err == nil {
			m["queryReply"] = map[string]any{
				"opcode":    p.Opcode,
				"silence":   resp.IsSilence(),
				"collision": resp.IsCollision(),
				"rawHex":    core.FormatHexBytes(resp.Data),
				"meaning":   desc,
			}
		}
		return m, err

	case "scan_bus":
		var p struct {
			MaxAddr int `json:"maxAddr"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if p.MaxAddr <= 0 {
			p.MaxAddr = 15
		}
		_, err := ci.client.ScanBus(p.MaxAddr)
		return ci.client.SnapshotMap(), err

	case "commission":
		var p struct {
			UnaddressedOnly bool `json:"unaddressedOnly"`
			Randomise       bool `json:"randomise"`
			StartShortAddr  int  `json:"startShortAddr"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		res, err := ci.client.Commission(p.UnaddressedOnly, p.Randomise, p.StartShortAddr)
		m := ci.client.SnapshotMap()
		m["commissionLog"] = res
		return m, err

	case "device_cmd":
		var p struct {
			AddrType     string `json:"addrType"`
			Addr         int    `json:"addr"`
			InstanceByte int    `json:"instanceByte"`
			Opcode       int    `json:"opcode"`
			IsQuery      bool   `json:"isQuery"`
			SendTwice    *bool  `json:"sendTwice"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.InstanceByte == 0 && params != nil {
			// allow explicit instance 0, default handled by frontend (0xFE)
		}
		resp, desc, err := ci.client.SendDevice24(p.AddrType, p.Addr, byte(p.InstanceByte), byte(p.Opcode), p.IsQuery, p.SendTwice)
		m := ci.client.SnapshotMap()
		if err == nil {
			m["deviceReply"] = map[string]any{
				"silence":   resp.IsSilence(),
				"collision": resp.IsCollision(),
				"rawHex":    core.FormatHexBytes(resp.Data),
				"meaning":   desc,
			}
		}
		return m, err

	case "send_raw":
		var p struct {
			Hex         string `json:"hex"`
			ExpectReply bool   `json:"expectReply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, replyHex, err := ci.client.SendRaw(p.Hex, p.ExpectReply)
		m := ci.client.SnapshotMap()
		m["rawReply"] = replyHex
		return m, err

	default:
		return nil, fmt.Errorf(core.Tr("未知 DALI-2 客户端指令: %s", "Unknown DALI-2 client command: %s"), method)
	}
}
