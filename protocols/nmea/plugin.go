package nmea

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
		Description: "NMEA 0183 + AIS (!AIVDM/!AIVDO) 航海/GPS 协议：支持 TCP/UDP 10110 与串口 4800/38400 8N1、GGA/RMC/GSA/GSV/VTG/GLL/ZDA/HDT、AIS 6-bit 装甲编解码与多片重组（Type 1/2/3/5/18/24）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "NMEA 0183 / AIS (TCP/UDP/Serial)",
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
			Path       string       `json:"path"`
			Config     ServerConfig `json:"config"`
			GPS        *GPSState    `json:"gps"`
			Satellites []SatInfo    `json:"satellites"`
			Vessels    []AISVessel  `json:"vessels"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cur := si.server.ExportFileConfig()
		fc := ServerFileConfig{
			Version:    1,
			Server:     p.Config,
			GPS:        cur.GPS,
			Satellites: cur.Satellites,
			Vessels:    cur.Vessels,
		}
		if p.GPS != nil {
			fc.GPS = *p.GPS
		}
		if p.Satellites != nil {
			fc.Satellites = p.Satellites
		}
		if p.Vessels != nil {
			fc.Vessels = p.Vessels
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

	case "update_gps":
		var g GPSState
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.UpdateGPS(g)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "upsert_vessel":
		var v AISVessel
		if err := json.Unmarshal(params, &v); err != nil {
			return nil, err
		}
		si.server.UpsertVessel(v)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "delete_vessel":
		var p struct {
			MMSI uint32 `json:"mmsi"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteVessel(p.MMSI)
		si.persistCurrentLocked()
		return si.snapshot(), nil

	case "send_gps_burst":
		if err := si.server.SendGPSBurst(); err != nil {
			return si.snapshot(), err
		}
		return si.snapshot(), nil

	case "send_sentence":
		var p struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SendSingleSentence(p.Kind); err != nil {
			return si.snapshot(), err
		}
		return si.snapshot(), nil

	case "send_ais":
		var p struct {
			MMSI uint32 `json:"mmsi"`
			Mode string `json:"mode"` // "pos" | "static" | "both"
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Mode == "" {
			p.Mode = "both"
		}
		if err := si.server.SendAISVessel(p.MMSI, p.Mode); err != nil {
			return si.snapshot(), err
		}
		return si.snapshot(), nil

	case "send_raw":
		var p struct {
			Raw          string `json:"raw"`
			AutoChecksum bool   `json:"autoChecksum"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SendRawSentence(p.Raw, p.AutoChecksum); err != nil {
			return si.snapshot(), err
		}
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
		return nil, fmt.Errorf(core.Tr("未知 NMEA/AIS 服务端指令: %s", "Unknown NMEA/AIS server command: %s"), method)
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

	case "clear_data":
		ci.client.ClearData()
		return ci.client.SnapshotMap(), nil

	case "send_raw":
		var p struct {
			Raw          string `json:"raw"`
			AutoChecksum bool   `json:"autoChecksum"`
			TargetAddr   string `json:"targetAddr"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendRawSentence(p.Raw, p.AutoChecksum, p.TargetAddr); err != nil {
			return ci.client.SnapshotMap(), err
		}
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 NMEA/AIS 客户端指令: %s", "Unknown NMEA/AIS client command: %s"), method)
	}
}
