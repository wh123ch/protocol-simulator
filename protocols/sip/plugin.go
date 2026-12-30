package sip

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"protosim/core"
)

const ProtocolID = "sip"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SIP",
		Description: "会话初始协议 (UDP/TCP/TLS 5060/5061、RFC 3261/3262/3515/6665/8866、Digest 401/407、Hold/REFER/PRACK/RTP回显)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 3261 / 3262 / 3515 / 6665",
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
			"config":        si.srv.GetConfig(),
			"configPath":    si.cfgPath,
			"listenAddr":    si.srv.ListenAddr(),
			"tlsAddr":       si.srv.TLSListenAddr(),
			"rtpAddr":       si.srv.RTPListenAddr(),
			"registrations": si.srv.ListRegistrations(),
			"dialogs":       si.srv.ListDialogs(),
			"subscriptions": si.srv.ListSubscriptions(),
			"messages":      si.srv.ListMessages(),
			"stats":         si.srv.Stats(),
		}, nil
	case "answer_dialog":
		var p struct {
			CallID string `json:"callId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.srv.AnswerDialog(p.CallID)
	case "reject_dialog":
		var p struct {
			CallID string `json:"callId"`
			Code   int    `json:"code"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.srv.RejectDialog(p.CallID, p.Code)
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
	case "reset_config":
		si.srv.ApplyConfig(DefaultServerConfig())
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SIP 服务端指令: %s", "Unknown SIP server command: %s"), method)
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
	case "register":
		var p struct {
			Expires int `json:"expires"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.Register(p.Expires)
	case "options":
		var p struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.Options(p.Target)
	case "message":
		var p struct {
			Target string `json:"target"`
			Body   string `json:"body"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SendMessage(p.Target, p.Body)
	case "info":
		var p struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.SendInfo(p.Body)
	case "subscribe":
		var p struct {
			Event   string `json:"event"`
			Expires int    `json:"expires"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.Subscribe(p.Event, p.Expires)
	case "refer":
		var p struct {
			ReferTo string `json:"referTo"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.Refer(p.ReferTo)
	case "hold":
		var p struct {
			Hold bool `json:"hold"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.HoldOrResume(p.Hold)
	case "invite":
		var p struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.Invite(p.Target)
	case "cancel":
		return ci.cli.Cancel()
	case "bye":
		return ci.cli.Bye()
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	case "reconnect":
		return map[string]any{"ok": ci.cli.Reconnect() == nil}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SIP 客户端指令: %s", "Unknown SIP client command: %s"), method)
	}
}
