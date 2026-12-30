package enip

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "enip"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "ENIP",
		Description: "EtherNet/IP 与 CIP 工业协议 (ListIdentity/Services、RegisterSession、Read/Write Tag、Forward Open/Close)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ODVA EtherNet/IP / CIP",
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
	if role != core.RoleServer {
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
	return marshalServerFileConfig(DefaultServerFileConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		si := &serverInstance{host: host, server: NewServer(host)}
		if cfgDir := host.ConfigDir(); cfgDir != "" {
			defPath := filepath.Join(cfgDir, ServerConfigFileName)
			si.defaultConfigPath = defPath
			si.configPath = defPath
			if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
				_ = si.persistConfig()
			} else if err == nil {
				if fc, lerr := loadServerFileConfig(defPath); lerr == nil {
					si.server.ApplyConfig(fc.Server)
				}
			}
		}
		return si, nil
	case core.RoleClient:
		return &clientInstance{client: NewClient(host)}, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
}

type serverInstance struct {
	host              core.Host
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	p := si.configPath
	si.cfgMu.RUnlock()
	if p == "" {
		return nil
	}
	return saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: si.server.GetConfig()})
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return err
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persistConfig()
	return nil
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		si.cfgMu.RLock()
		cp, dp := si.configPath, si.defaultConfigPath
		si.cfgMu.RUnlock()
		inHex, outHex := si.server.AssemblySnapshot()
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cp,
			"defaultConfigPath": dp,
			"listenAddr":        si.server.ListenAddr(),
			"discAddr":          si.server.DiscListenAddr(),
			"ioAddr":            si.server.IOListenAddr(),
			"assemblyInHex":     inHex,
			"assemblyOutHex":    outHex,
			"sessions":          si.server.ListSessions(),
			"tags":              si.server.ListTags(),
			"stats":             si.server.Stats(),
		}, nil
	case "set_assembly_in":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SetAssemblyInHex(p.Hex); err != nil {
			return nil, err
		}
		inHex, outHex := si.server.AssemblySnapshot()
		return map[string]any{"inHex": inHex, "outHex": outHex}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		return si.server.GetConfig(), si.persistConfig()
	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.cfgMu.RLock()
		t := p.Path
		if t == "" {
			t = si.configPath
		}
		si.cfgMu.RUnlock()
		if err := saveServerFileConfig(t, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.configPath = t
		si.cfgMu.Unlock()
		return map[string]any{"configPath": t, "config": si.server.GetConfig()}, nil
	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fc, err := loadServerFileConfig(p.Path)
		if err != nil {
			return nil, err
		}
		si.server.ApplyConfig(fc.Server)
		si.cfgMu.Lock()
		si.configPath = p.Path
		si.cfgMu.Unlock()
		return map[string]any{"configPath": p.Path, "config": si.server.GetConfig()}, nil
	case "reset_config":
		si.server.ApplyConfig(DefaultServerConfig())
		return si.server.GetConfig(), si.persistConfig()
	case "set_tag":
		var p struct {
			Name     string `json:"name"`
			DataType string `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.server.SetTagValue(p.Name, p.DataType, p.Value)
	default:
		return nil, fmt.Errorf(core.Tr("未知 ENIP 服务端指令: %s", "Unknown ENIP server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return err
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.client.GetConfig(), "status": ci.client.Status(), "ioStatus": ci.client.GetIOStatus(), "polls": ci.client.ListPolls()}, nil
	case "udp_discover":
		var p struct {
			Command   string `json:"command"`
			Host      string `json:"host"`
			Port      int    `json:"port"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.UDPDiscover(p.Command, p.Host, p.Port, p.TimeoutMs)
	case "io_exchange":
		var p struct {
			Host      string `json:"host"`
			IOPort    int    `json:"ioPort"`
			OTHex     string `json:"otHex"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.IOExchange(p.Host, p.IOPort, p.OTHex, p.TimeoutMs)
	case "start_io":
		var p struct {
			Host   string `json:"host"`
			IOPort int    `json:"ioPort"`
			RPIMs  int    `json:"rpiMs"`
			OTHex  string `json:"otHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.StartIO(p.Host, p.IOPort, p.RPIMs, p.OTHex)
	case "stop_io":
		return ci.client.StopIO(), nil
	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil
	case "list_identity":
		return ci.client.ListIdentity()
	case "list_services":
		return ci.client.ListServices()
	case "get_identity_all":
		return ci.client.GetIdentityAll()
	case "read_tag":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadTag(p.Name)
	case "write_tag":
		var p struct {
			Name     string `json:"name"`
			DataType string `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.WriteTag(p.Name, p.DataType, p.Value)
	case "forward_open":
		return ci.client.ForwardOpen()
	case "forward_close":
		return ci.client.ForwardClose()
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 ENIP 客户端指令: %s", "Unknown ENIP client command: %s"), method)
	}
}
