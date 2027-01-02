package iec102

import (
	"encoding/json"
	"errors"
	"fmt"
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
		Name:        "IEC102",
		Description: "IEC 60870-5-102（DL/T 719-2000）电能量累计量传输规约：标准串口 FT 1.2 (9600 8E1) + 工程常用 FT 1.2 over TCP (默认 2404，非 IEC 104 APCI)；2B 链路地址/公共地址、RAD、CP40Time2a/CP56Time2b、历史电量范围查询与 ACD=1 多帧续传",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 60870-5-102 (Serial/TCP)",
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

func (si *serverInstance) persistCurrent() {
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
			Path     string           `json:"path"`
			Config   ServerConfig     `json:"config"`
			Channels []CounterChannel `json:"channels"`
			History  []HistoryRecord  `json:"history"`
			SOEs     []SOERecord      `json:"soes"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cur := si.server.ExportFileConfig()
		fc := ServerFileConfig{
			Version:  1,
			Server:   p.Config,
			Channels: p.Channels,
			History:  p.History,
			SOEs:     p.SOEs,
		}
		if fc.Channels == nil {
			fc.Channels = cur.Channels
		}
		if fc.History == nil {
			fc.History = cur.History
		}
		if fc.SOEs == nil {
			fc.SOEs = cur.SOEs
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

	case "upsert_channel":
		var ch CounterChannel
		if err := json.Unmarshal(params, &ch); err != nil {
			return nil, err
		}
		si.server.UpsertChannel(ch)
		return si.snapshot(), nil

	case "delete_channel":
		var p struct {
			IOA uint8 `json:"ioa"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.DeleteChannel(p.IOA)
		return si.snapshot(), nil

	case "freeze_period":
		si.server.FreezeHistoryPeriod()
		return si.snapshot(), nil

	case "trigger_soe":
		var p struct {
			SPA       uint8  `json:"spa"`
			Name      string `json:"name"`
			On        bool   `json:"on"`
			Qualifier uint8  `json:"qualifier"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.SPA == 0 {
			p.SPA = 1
		}
		si.server.TriggerSOE(p.SPA, p.Name, p.On, p.Qualifier)
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.persistCurrent()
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
		return nil, fmt.Errorf(core.Tr("未知 IEC102 服务端指令: %s", "Unknown IEC102 server command: %s"), method)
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

func parseCP40Input(s string) CP40Time2a {
	s = strings.TrimSpace(s)
	if s == "" {
		return CP40Time2a{}
	}
	if t, ok := parseRecordTime(s); ok {
		return CP40FromTime(t, time.Local)
	}
	return CP40Time2a{}
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil

	case "init_link":
		err := ci.client.InitLink()
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("链路初始化完成 (FC=9 -> FC=0 -> 排空1级)", "Link initialized (FC=9 -> FC=0 -> Drain C1)"))
		}
		return ci.client.SnapshotMap(), err

	case "reset_link":
		err := ci.client.ResetLink()
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("复位远方链路成功 (FC=0)", "Reset remote link succeeded (FC=0)"))
		}
		return ci.client.SnapshotMap(), err

	case "link_status":
		fr, err := ci.client.RequestLinkStatus()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("链路状态: FC=%d ACD=%d DFC=%d", "Link status: FC=%d ACD=%d DFC=%d"), fr.FC, boolInt(fr.FCBOrACD), boolInt(fr.FCVOrDFC)))
		}
		return ci.client.SnapshotMap(), err

	case "poll_class1":
		fr, err := ci.client.PollClass1()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("召1级完成: FC=%d ACD=%d", "Class 1 poll: FC=%d ACD=%d"), fr.FC, boolInt(fr.FCBOrACD)))
		}
		return ci.client.SnapshotMap(), err

	case "poll_class2":
		fr, err := ci.client.PollClass2()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("召2级完成: FC=%d ACD=%d", "Class 2 poll: FC=%d ACD=%d"), fr.FC, boolInt(fr.FCBOrACD)))
		}
		return ci.client.SnapshotMap(), err

	case "drain_class1":
		list, err := ci.client.DrainClass1(64)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("已排空 %d 帧 1 级数据", "Drained %d Class 1 frame(s)"), len(list)))
		}
		return ci.client.SnapshotMap(), err

	case "read_product":
		p, err := ci.client.ReadProductSpec()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("产品规范 P_MP_NA_2: 20%02d-%02d Mfg=%d Prod=%d", "Product Spec P_MP_NA_2: 20%02d-%02d Mfg=%d Prod=%d"), p.Standard>>4, p.Standard&0x0F, p.Manufacturer, p.Product))
		}
		return ci.client.SnapshotMap(), err

	case "read_time":
		tm, err := ci.client.ReadTime()
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("终端时间 M_TI_TA_2: ", "RTU Time M_TI_TA_2: ") + tm.String())
		}
		return ci.client.SnapshotMap(), err

	case "time_sync":
		var p struct {
			TimeText  string `json:"timeText"`
			Broadcast bool   `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		tm := time.Now()
		if parsed, ok := parseRecordTime(p.TimeText); ok {
			tm = parsed
		}
		err := ci.client.TimeSync(tm, p.Broadcast)
		if err == nil {
			if p.Broadcast {
				ci.client.setLastCmdResult(core.Tr("广播时间同步已发送 (FC=4, TypeID=128)", "Broadcast time sync sent (FC=4, TypeID=128)"))
			} else {
				ci.client.setLastCmdResult(core.Tr("时间同步确认成功 (TypeID=128): ", "Time sync confirmed (TypeID=128): ") + tm.Format("2006-01-02 15:04:05"))
			}
		}
		return ci.client.SnapshotMap(), err

	case "read_single_points":
		var p struct {
			TypeID uint8  `json:"typeId"`
			RAD    uint8  `json:"rad"`
			From   string `json:"from"`
			To     string `json:"to"`
		}
		_ = json.Unmarshal(params, &p)
		if p.RAD == 0 {
			p.RAD = RecordAllSingle
		}
		var pts []SinglePointItem
		var err error
		if p.TypeID == TypeReadSingleRange {
			pts, err = ci.client.ReadSinglePointsRange(p.RAD, parseCP40Input(p.From), parseCP40Input(p.To))
		} else {
			pts, err = ci.client.ReadSinglePoints(p.RAD)
		}
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("读取单点事件完成: 共 %d 条", "Read single points done: %d event(s)"), len(pts)))
		}
		return ci.client.SnapshotMap(), err

	case "read_totals":
		var p struct {
			TypeID   uint8  `json:"typeId"`
			RAD      uint8  `json:"rad"`
			FirstIOA uint8  `json:"firstIoa"`
			LastIOA  uint8  `json:"lastIoa"`
			From     string `json:"from"`
			To       string `json:"to"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.TypeID == 0 {
			p.TypeID = TypeReadOpTimeRange
		}
		list, err := ci.client.ReadTotals(p.TypeID, p.RAD, p.FirstIOA, p.LastIOA, parseCP40Input(p.From), parseCP40Input(p.To))
		if err == nil {
			total := 0
			for _, b := range list {
				total += len(b.Totals)
			}
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("累计量查询完成 (TypeID=%d): %d 时段 / %d 条读数", "Totals read done (TypeID=%d): %d period(s) / %d reading(s)"), p.TypeID, len(list), total))
		}
		return ci.client.SnapshotMap(), err

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.SendRawHex(p.Hex)
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("原始 FT 1.2 帧已发送", "Raw FT 1.2 frame sent"))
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
		return nil, fmt.Errorf(core.Tr("未知 IEC102 客户端指令: %s", "Unknown IEC102 client command: %s"), method)
	}
}
