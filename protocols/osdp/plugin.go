package osdp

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
		Name:        "OSDP",
		Description: "SIA OSDP v2.2 (IEC 60839-11-5) 纯串口门禁读卡器协议（RS-485 9600 8N1、CRC-16-CCITT/8位校验、AES-128 安全信道、SCBK-D/KEYSET、刷卡 RAW/按键 KEYPAD/I/O/LED/蜂鸣器/文本，无 TCP 透传）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "SIA OSDP v2.2",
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
					s.ApplyConfig(fc.Server)
				} else if err == nil {
					var fc ServerFileConfig
					if rerr := core.ReadJSONFile(p, &fc); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						fc.normalize()
						s.ApplyConfig(fc.Server)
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
			fc := ServerFileConfig{Version: 1, Server: p.Config}
			if err := core.WriteJSONFileAtomic(target, fc); err != nil {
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
		var fc ServerFileConfig
		if err := core.ReadJSONFile(target, &fc); err != nil {
			return nil, err
		}
		fc.normalize()
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.ApplyConfig(fc.Server)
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
		si.server.ApplyConfig(fc.Server)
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
			fc := ServerFileConfig{Version: 1, Server: si.server.GetConfig()}
			_ = core.WriteJSONFileAtomic(target, fc)
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil
	case "reset_sc":
		si.server.ResetSC()
		return si.snapshot(), nil
	case "set_pd_state":
		var p struct {
			Tamper       bool  `json:"tamper"`
			PowerFail    bool  `json:"powerFail"`
			ReaderTamper []int `json:"readerTamper"`
			Inputs       []int `json:"inputs"`
			Outputs      []int `json:"outputs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetPDState(p.Tamper, p.PowerFail, p.ReaderTamper, p.Inputs, p.Outputs)
		return si.snapshot(), nil
	case "queue_card":
		var p struct {
			ReaderNo  uint8  `json:"readerNo"`
			Format    uint8  `json:"format"`
			BitLength uint16 `json:"bitLength"`
			DataHex   string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.QueueCard(p.ReaderNo, p.Format, p.BitLength, p.DataHex); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "queue_keypad":
		var p struct {
			ReaderNo uint8  `json:"readerNo"`
			Keys     string `json:"keys"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.QueueKeypad(p.ReaderNo, p.Keys); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "clear_events":
		si.server.ClearEvents()
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 OSDP PD 服务端指令: %s", "Unknown OSDP PD server command: %s"), method)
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
	case "sc_handshake":
		var p struct {
			UseSCBKD bool   `json:"useScbkd"`
			SCBKHex  string `json:"scbkHex"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.EstablishSC(p.UseSCBKD, p.SCBKHex)
		return ci.client.SnapshotMap(), err
	case "sc_reset":
		ci.client.ResetSC()
		return ci.client.SnapshotMap(), nil
	case "poll":
		var p struct {
			Broadcast bool `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		_, err := ci.client.SendCommand(CmdPoll, nil, p.Broadcast)
		return ci.client.SnapshotMap(), err
	case "cmd_id":
		var p struct {
			Broadcast bool `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		_, err := ci.client.SendCommand(CmdID, []byte{0x00}, p.Broadcast)
		return ci.client.SnapshotMap(), err
	case "cmd_cap":
		var p struct {
			Broadcast bool `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		_, err := ci.client.SendCommand(CmdCAP, []byte{0x00}, p.Broadcast)
		return ci.client.SnapshotMap(), err
	case "cmd_lstat":
		_, err := ci.client.SendCommand(CmdLSTAT, nil, false)
		return ci.client.SnapshotMap(), err
	case "cmd_istat":
		_, err := ci.client.SendCommand(CmdISTAT, nil, false)
		return ci.client.SnapshotMap(), err
	case "cmd_ostat":
		_, err := ci.client.SendCommand(CmdOSTAT, nil, false)
		return ci.client.SnapshotMap(), err
	case "cmd_rstat":
		_, err := ci.client.SendCommand(CmdRSTAT, nil, false)
		return ci.client.SnapshotMap(), err
	case "cmd_out":
		var p struct {
			OutputNo    uint8  `json:"outputNo"`
			ControlCode uint8  `json:"controlCode"`
			TimerCount  uint16 `json:"timerCount"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendCommand(CmdOUT, EncodeOUTPayload(p.OutputNo, p.ControlCode, p.TimerCount), false)
		return ci.client.SnapshotMap(), err
	case "cmd_led":
		var p LEDState
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendCommand(CmdLED, EncodeLEDPayload(p), false)
		return ci.client.SnapshotMap(), err
	case "cmd_buz":
		var p struct {
			Reader   uint8 `json:"reader"`
			ToneCode uint8 `json:"toneCode"`
			OnCount  uint8 `json:"onCount"`
			OffCount uint8 `json:"offCount"`
			RepCount uint8 `json:"repCount"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendCommand(CmdBUZ, EncodeBUZPayload(p.Reader, p.ToneCode, p.OnCount, p.OffCount, p.RepCount), false)
		return ci.client.SnapshotMap(), err
	case "cmd_text":
		var p struct {
			Reader      uint8  `json:"reader"`
			ControlCode uint8  `json:"controlCode"`
			TempTime    uint8  `json:"tempTime"`
			Row         uint8  `json:"row"`
			Col         uint8  `json:"col"`
			Text        string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendCommand(CmdTEXT, EncodeTEXTPayload(p.Reader, p.ControlCode, p.TempTime, p.Row, p.Col, p.Text), false)
		return ci.client.SnapshotMap(), err
	case "cmd_comset":
		var p struct {
			Address  uint8  `json:"address"`
			BaudRate uint32 `json:"baudRate"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendCommand(CmdCOMSET, EncodeCOMSETPayload(p.Address, p.BaudRate), false)
		return ci.client.SnapshotMap(), err
	case "cmd_bioread":
		var p struct {
			Reader  uint8 `json:"reader"`
			BioType uint8 `json:"bioType"`
			Format  uint8 `json:"format"`
			Quality uint8 `json:"quality"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, err := ci.client.SendCommand(CmdBIOREAD, []byte{p.Reader, p.BioType, p.Format, p.Quality}, false)
		return ci.client.SnapshotMap(), err
	case "cmd_keyset":
		var p struct {
			KeyHex string `json:"keyHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendKeyset(p.KeyHex)
		return ci.client.SnapshotMap(), err
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawHex(p.Hex)
		return ci.client.SnapshotMap(), err
	case "clear_events":
		ci.client.ClearEvents()
		return ci.client.SnapshotMap(), nil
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
		return nil, fmt.Errorf(core.Tr("未知 OSDP CP 客户端指令: %s", "Unknown OSDP CP client command: %s"), method)
	}
}
