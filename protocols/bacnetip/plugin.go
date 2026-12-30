package bacnetip

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"protosim/core"
)

const ProtocolID = "bacnet-ip"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "BACnet/IP",
		Description: "ASHRAE 135 Annex J 楼宇自控协议 (UDP 47808、BVLC/BBMD/FDT、Who-Is/Who-Has、RP/RPM/WP/WPM、PriorityArray、COV、文件读写)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ASHRAE 135",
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
		si := &serverInst{host: host, srv: NewServer(host)}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
			} else if err == nil {
				if fc, lerr := loadServerFileConfig(p); lerr == nil {
					si.srv.ApplyConfig(fc.Server)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	host    core.Host
	srv     *Server
	cfgPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
	}
	return nil
}

func (si *serverInst) Stop() error { return si.srv.Stop() }

func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{
			"config":         si.srv.GetConfig(),
			"configPath":     si.cfgPath,
			"listenAddr":     si.srv.ListenAddr(),
			"objects":        si.srv.ListObjects(),
			"covSubs":        si.srv.ListCOVSubs(),
			"foreignDevices": si.srv.ListForeignDevices(),
			"stats":          si.srv.Stats(),
		}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			if err := saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()}); err != nil {
				return nil, err
			}
		}
		return si.srv.GetConfig(), nil
	case "update_value":
		var p struct {
			Type     uint16 `json:"type"`
			Instance uint32 `json:"instance"`
			Value    Value  `json:"value"`
			Priority int    `json:"priority"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateObjectValue(p.Type, p.Instance, p.Value, p.Priority); err != nil {
			return nil, err
		}
		return si.srv.ListObjects(), nil
	case "reset_config":
		si.srv.ApplyConfig(DefaultServerConfig())
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 BACnet/IP 服务端指令: %s", "Unknown BACnet/IP server command: %s"), method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.cli.Start(cfg)
}

func (ci *clientInst) Stop() error { return ci.cli.Stop() }

func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{
			"config":  ci.cli.GetConfig(),
			"status":  ci.cli.Status(),
			"devices": ci.cli.ListDevices(),
			"covs":    ci.cli.ListCOV(),
			"polls":   ci.cli.ListPolls(),
		}, nil
	case "who_is":
		var p struct {
			Low       *uint32 `json:"low"`
			High      *uint32 `json:"high"`
			Broadcast bool    `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.WhoIs(p.Low, p.High, p.Broadcast)
	case "who_has":
		var p struct {
			Name     string  `json:"name"`
			ObjType  *uint16 `json:"objType"`
			Instance *uint32 `json:"instance"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.WhoHas(p.Name, p.ObjType, p.Instance)
	case "read_property":
		var p struct {
			ObjType    uint16 `json:"objType"`
			Instance   uint32 `json:"instance"`
			PropertyID uint32 `json:"propertyId"`
			ArrayIndex *int32 `json:"arrayIndex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.ReadProperty(p.ObjType, p.Instance, p.PropertyID, p.ArrayIndex)
	case "write_property":
		var p struct {
			ObjType    uint16 `json:"objType"`
			Instance   uint32 `json:"instance"`
			PropertyID uint32 `json:"propertyId"`
			Value      Value  `json:"value"`
			Priority   int    `json:"priority"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.cli.WriteProperty(p.ObjType, p.Instance, p.PropertyID, p.Value, p.Priority); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "subscribe_cov":
		var p struct {
			ProcessID uint32 `json:"processId"`
			ObjType   uint16 `json:"objType"`
			Instance  uint32 `json:"instance"`
			Confirmed bool   `json:"confirmed"`
			Lifetime  uint32 `json:"lifetime"`
			Cancel    bool   `json:"cancel"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SubscribeCOV(p.ProcessID, p.ObjType, p.Instance, p.Confirmed, p.Lifetime, p.Cancel)
	case "read_file":
		var p struct {
			Instance uint32 `json:"instance"`
			Start    int32  `json:"start"`
			Count    uint32 `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.AtomicReadFile(p.Instance, p.Start, p.Count)
	case "write_file":
		var p struct {
			Instance uint32 `json:"instance"`
			Start    int32  `json:"start"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		pos, err := ci.cli.AtomicWriteFile(p.Instance, p.Start, p.Content)
		if err != nil {
			return nil, err
		}
		return map[string]any{"position": pos}, nil
	case "create_object":
		var p struct {
			ObjType  uint16 `json:"objType"`
			Instance uint32 `json:"instance"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		oid, err := ci.cli.CreateObject(p.ObjType, p.Instance, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"object": oid.String()}, nil
	case "delete_object":
		var p struct {
			ObjType  uint16 `json:"objType"`
			Instance uint32 `json:"instance"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.DeleteObject(p.ObjType, p.Instance)
	case "dcc":
		var p struct {
			State    uint32 `json:"state"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.DeviceCommControl(p.State, p.Password)
	case "reinit":
		var p struct {
			State    uint32 `json:"state"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.ReinitializeDevice(p.State, p.Password)
	case "register_foreign":
		var p struct {
			TTL uint16 `json:"ttl"`
		}
		_ = json.Unmarshal(params, &p)
		if p.TTL == 0 {
			p.TTL = 60
		}
		return map[string]any{"ok": true}, ci.cli.RegisterForeignDevice(p.TTL)
	case "time_sync":
		var p struct {
			UTC bool `json:"utc"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"ok": true}, ci.cli.TimeSync(p.UTC)
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SendRawHex(p.Hex)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 BACnet/IP 客户端指令: %s", "Unknown BACnet/IP client command: %s"), method)
	}
}
