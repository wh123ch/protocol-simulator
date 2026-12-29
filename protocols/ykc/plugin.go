package ykc

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "云快充 (YKC)",
		Description: "国内主流充电桩接入协议 V1.5/V1.6（TCP 8768、0x68 帧/奇偶类型/CRC16-Modbus 小端、登录/心跳/监测/下行启停/对时/交易记录/连接统计与异常注入）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "V1.5 / V1.6",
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
					if err := core.WriteJSONFileAtomic(p, s.GetConfig()); err != nil {
						s.logSys("ERROR", "写入默认配置失败: "+err.Error(), true)
					}
				} else if err == nil {
					var cfg ServerConfig
					if err := core.ReadJSONFile(p, &cfg); err != nil {
						s.logSys("ERROR", "读取配置文件失败: "+err.Error(), true)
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
	mu      sync.Mutex
	host    core.Host
	server  *Server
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
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	si.mu.Lock()
	cp := si.cfgPath
	si.mu.Unlock()
	if cp != "" {
		if err := core.WriteJSONFileAtomic(cp, si.server.GetConfig()); err != nil {
			si.server.logSys("ERROR", "保存配置失败: "+err.Error(), true)
		}
	}
	return nil
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.mu.Lock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.mu.Unlock()
	return m
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		cp := si.cfgPath
		si.mu.Unlock()
		if cp != "" {
			if err := core.WriteJSONFileAtomic(cp, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.snapshot(), nil
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.mu.Lock()
		cp := si.cfgPath
		si.mu.Unlock()
		if cp != "" {
			_ = core.WriteJSONFileAtomic(cp, si.server.GetConfig())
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
	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.mu.Lock()
		t := si.cfgPath
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			t = strings.TrimSpace(p.Path)
		}
		if err := core.WriteJSONFileAtomic(t, si.server.GetConfig()); err != nil {
			return nil, err
		}
		si.mu.Lock()
		si.cfgPath = t
		si.mu.Unlock()
		return si.snapshot(), nil
	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		si.mu.Lock()
		t := si.cfgPath
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			t = strings.TrimSpace(p.Path)
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		si.cfgPath = t
		si.mu.Unlock()
		return si.snapshot(), nil
	case "reset_config_path":
		si.mu.Lock()
		dp := si.defPath
		si.mu.Unlock()
		if dp == "" {
			return nil, errors.New("未设置默认配置路径")
		}
		def := DefaultServerConfig()
		if err := core.WriteJSONFileAtomic(dp, def); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(def)
		si.mu.Lock()
		si.cfgPath = dp
		si.mu.Unlock()
		return si.snapshot(), nil
	case "read_realtime":
		var p struct {
			PileNo string `json:"pileNo"`
			ConnID string `json:"connId"`
			GunNo  uint8  `json:"gunNo"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return si.server.ReadRealtime(p.PileNo, p.ConnID, p.GunNo)
	case "remote_start":
		var p struct {
			PileNo      string  `json:"pileNo"`
			ConnID      string  `json:"connId"`
			TradeNo     string  `json:"tradeNo"`
			GunNo       uint8   `json:"gunNo"`
			LogicCard   string  `json:"logicCard"`
			PhysCardHex string  `json:"physCardHex"`
			BalanceYuan float64 `json:"balanceYuan"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return si.server.RemoteStart(p.PileNo, p.ConnID, p.TradeNo, p.GunNo, p.LogicCard, p.PhysCardHex, p.BalanceYuan)
	case "remote_stop":
		var p struct {
			PileNo string `json:"pileNo"`
			ConnID string `json:"connId"`
			GunNo  uint8  `json:"gunNo"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return si.server.RemoteStop(p.PileNo, p.ConnID, p.GunNo)
	case "time_sync":
		var p struct {
			PileNo string `json:"pileNo"`
			ConnID string `json:"connId"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return si.server.TimeSync(p.PileNo, p.ConnID)
	default:
		return nil, errors.New("未知 YKC 服务端指令: " + method)
	}
}

type clientInstance struct{ client *Client }

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	cfg := ci.client.GetConfig()
	pile := core.EncodeBCDDigits(cfg.PileNo, 7, false)
	switch method {
	case "get_snapshot":
		return map[string]any{"config": cfg, "status": ci.client.Status(), "history": ci.client.History()}, nil
	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil
	case "login":
		var p struct {
			ProtoVer string `json:"protoVer"`
			PileType *uint8 `json:"pileType"`
			GunCnt   *uint8 `json:"gunCnt"`
			FWVer    string `json:"fwVer"`
			NetType  *uint8 `json:"netType"`
			SIM      string `json:"sim"`
			Carrier  *uint8 `json:"carrier"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		ver := cfg.protoVerByte()
		if p.ProtoVer == "V1.5" {
			ver = ProtoVerV15
		} else if p.ProtoVer == "V1.6" {
			ver = ProtoVerV16
		}
		ptype, gcnt, ntype, carrier := cfg.PileType, cfg.GunCnt, cfg.NetType, cfg.Carrier
		if p.PileType != nil {
			ptype = *p.PileType
		}
		if p.GunCnt != nil {
			gcnt = *p.GunCnt
		}
		if p.NetType != nil {
			ntype = *p.NetType
		}
		if p.Carrier != nil {
			carrier = *p.Carrier
		}
		fw := cfg.FWVer
		if p.FWVer != "" {
			fw = p.FWVer
		}
		sim := cfg.SIM
		if p.SIM != "" {
			sim = p.SIM
		}
		body := BuildLoginBody(cfg.PileNo, ptype, gcnt, ver, fw, ntype, sim, carrier)
		return ci.client.Send(TypeLoginReq, body)
	case "heartbeat":
		var p struct {
			GunStatus byte `json:"gunStatus"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.Send(TypeHeartbeatReq, append(pile, uint8ToBCD(cfg.GunNo), p.GunStatus))
	case "billing_check":
		var p struct {
			ModelNo string `json:"modelNo"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		model := p.ModelNo
		if strings.TrimSpace(model) == "" {
			model = cfg.ModelNo
		}
		mb := core.EncodeBCDDigits(model, 2, false)
		return ci.client.Send(TypeBillingChkReq, append(pile, mb[0], mb[1]))
	case "billing_req":
		return ci.client.Send(TypeBillingReq, pile)
	case "report_realtime":
		var p struct {
			TradeNo string  `json:"tradeNo"`
			Status  uint8   `json:"status"`
			Voltage float64 `json:"voltage"`
			Current float64 `json:"current"`
			SOC     uint8   `json:"soc"`
			Energy  float64 `json:"energy"`
		}
		p.Status, p.Voltage, p.Current, p.SOC, p.Energy = 3, 400.5, 62.5, 78, 18.4321
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		ci.client.SetChargerState(p.Status, p.Voltage, p.Current, p.SOC, p.Energy)
		trade := strings.TrimSpace(p.TradeNo)
		if trade == "" {
			trade = ci.client.Status()["activeTradeNo"].(string)
		}
		plugged := byte(1)
		if p.Status == 0 || p.Status == 2 {
			plugged = 0
		}
		body := BuildRealtimeBody(trade, cfg.PileNo, cfg.GunNo,
			p.Status, 0x00, plugged, p.Voltage, p.Current, 32, nil, p.SOC, 36, 15, 25, p.Energy, p.Energy, p.Energy*1.2, 0)
		return ci.client.SendOneWay(TypeRealtimeData, body)
	case "report_trade":
		var p struct {
			TradeNo    string  `json:"tradeNo"`
			Energy     float64 `json:"energy"`
			Amount     float64 `json:"amount"`
			VIN        string  `json:"vin"`
			TradeType  byte    `json:"tradeType"`
			StopReason byte    `json:"stopReason"`
			CardNoHex  string  `json:"cardNoHex"`
		}
		p.Energy, p.Amount, p.VIN, p.TradeType, p.CardNoHex = 18.4321, 22.1185, "LNBSCU3H9JU000001", 0x01, "00000000D14B0A54"
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		trade := strings.TrimSpace(p.TradeNo)
		if trade == "" {
			trade = ci.client.Status()["activeTradeNo"].(string)
		}
		now := time.Now()
		body := BuildTradeRecordBody(trade, cfg.PileNo, cfg.GunNo,
			now.Add(-15*time.Minute), now, p.Energy, p.Amount, p.VIN, p.TradeType, p.StopReason, p.CardNoHex)
		return ci.client.Send(TypeTradeRecord, body)
	case "set_auto_report":
		var p struct {
			HBIntervalSec int `json:"hbIntervalSec"`
			RTIntervalSec int `json:"rtIntervalSec"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetAutoReport(p.HBIntervalSec, p.RTIntervalSec)
		return map[string]any{"status": ci.client.Status()}, nil
	case "set_charger_state":
		var p struct {
			Status  uint8   `json:"status"`
			Voltage float64 `json:"voltage"`
			Current float64 `json:"current"`
			SOC     uint8   `json:"soc"`
			Energy  float64 `json:"energy"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetChargerState(p.Status, p.Voltage, p.Current, p.SOC, p.Energy)
		return map[string]any{"status": ci.client.Status()}, nil
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawHex(p.Hex)
	case "clear_history":
		ci.client.ClearHistory()
		return map[string]any{"history": ci.client.History()}, nil
	default:
		return nil, errors.New("未知 YKC 客户端指令: " + method)
	}
}
