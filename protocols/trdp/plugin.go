package trdp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"protosim/core"
)

const ProtocolID = "trdp"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "TRDP",
		Description: "列车实时数据协议 (PD UDP 17224 / MD UDP+TCP 17225、CRC32 headerFcs、Pr/Pp/Pd/Mn/Mr/Mp/Mq/Mc)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 61375-2-3",
		DefaultPort: DefaultPDPort,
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
			"config":     si.srv.GetConfig(),
			"configPath": si.cfgPath,
			"pdAddr":     si.srv.PDListenAddr(),
			"mdAddr":     si.srv.MDListenAddr(),
			"comIds":     si.srv.ListComIDs(),
			"mdLog":      si.srv.ListMDLog(),
			"stats":      si.srv.Stats(),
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
	case "update_comid":
		var p struct {
			ComID   uint32 `json:"comId"`
			DataHex string `json:"dataHex"`
			Text    string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateComID(p.ComID, p.DataHex, p.Text); err != nil {
			return nil, err
		}
		return si.srv.ListComIDs(), nil
	case "reset_config":
		si.srv.ApplyConfig(DefaultServerConfig())
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 TRDP 服务端指令: %s", "Unknown TRDP server command: %s"), method)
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
			"config": ci.cli.GetConfig(),
			"status": ci.cli.Status(),
			"polls":  ci.cli.ListPolls(),
		}, nil
	case "pd_request":
		var p struct {
			ComID      uint32 `json:"comId"`
			ReplyComID uint32 `json:"replyComId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.RequestPD(p.ComID, p.ReplyComID)
	case "pd_publish":
		var p struct {
			ComID   uint32 `json:"comId"`
			DataHex string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.PublishPD(p.ComID, p.DataHex)
	case "md_notify":
		var p struct {
			ComID   uint32 `json:"comId"`
			DestURI string `json:"destUri"`
			Text    string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SendMDNotify(p.ComID, p.DestURI, p.Text)
	case "md_request":
		var p struct {
			ComID   uint32 `json:"comId"`
			DestURI string `json:"destUri"`
			Text    string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.RequestMD(p.ComID, p.DestURI, p.Text)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	case "reconnect":
		return map[string]any{"ok": ci.cli.Reconnect() == nil}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 TRDP 客户端指令: %s", "Unknown TRDP client command: %s"), method)
	}
}
