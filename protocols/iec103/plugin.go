package iec103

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
		Name:        "IEC103",
		Description: "IEC 60870-5-103（DL/T 667-1999）继电保护装置信息接口：标准串口 FT 1.2 (9600 8E1) + 工程常用 FT 1.2 over TCP (默认 2404，非 IEC 104 APCI)；支持 ASDU 1..11/20/21/23..31、通用分类服务与故障录波下载",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 60870-5-103 (Serial/TCP)",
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
			Path         string              `json:"path"`
			Config       ServerConfig        `json:"config"`
			Signals      []SignalEntry       `json:"signals"`
			MeasGroups   []MeasGroupEntry    `json:"measGroups"`
			Generics     []GenericEntry      `json:"generics"`
			Disturbances []DisturbanceRecord `json:"disturbances"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cur := si.server.ExportFileConfig()
		fc := ServerFileConfig{
			Version:      1,
			Server:       p.Config,
			Signals:      p.Signals,
			MeasGroups:   p.MeasGroups,
			Generics:     p.Generics,
			Disturbances: p.Disturbances,
		}
		if fc.Signals == nil {
			fc.Signals = cur.Signals
		}
		if fc.MeasGroups == nil {
			fc.MeasGroups = cur.MeasGroups
		}
		if fc.Generics == nil {
			fc.Generics = cur.Generics
		}
		if fc.Disturbances == nil {
			fc.Disturbances = cur.Disturbances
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

	case "trigger_event":
		var p struct {
			FUN        uint8  `json:"fun"`
			INF        uint8  `json:"inf"`
			DPI        uint8  `json:"dpi"`
			RET        uint16 `json:"ret"`
			FAN        uint16 `json:"fan"`
			UseRelTime bool   `json:"useRelTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.FUN == 0 {
			p.FUN = FunDistance
		}
		if p.DPI != DPIOff && p.DPI != DPIOn {
			p.DPI = DPIOn
		}
		si.server.TriggerEvent(p.FUN, p.INF, p.DPI, p.RET, p.FAN, p.UseRelTime)
		return si.snapshot(), nil

	case "upsert_signal":
		var sig SignalEntry
		if err := json.Unmarshal(params, &sig); err != nil {
			return nil, err
		}
		si.server.UpsertSignal(sig)
		return si.snapshot(), nil

	case "delete_signal":
		var p struct {
			FUN uint8 `json:"fun"`
			INF uint8 `json:"inf"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.DeleteSignal(p.FUN, p.INF)
		return si.snapshot(), nil

	case "update_meas_group":
		var mg MeasGroupEntry
		if err := json.Unmarshal(params, &mg); err != nil {
			return nil, err
		}
		si.server.UpdateMeasGroup(mg)
		return si.snapshot(), nil

	case "upsert_generic":
		var ge GenericEntry
		if err := json.Unmarshal(params, &ge); err != nil {
			return nil, err
		}
		si.server.UpsertGeneric(ge)
		return si.snapshot(), nil

	case "delete_generic":
		var p struct {
			Group uint8 `json:"group"`
			Entry uint8 `json:"entry"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.DeleteGeneric(p.Group, p.Entry)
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
		if err := si.server.DisconnectConn(p.ID); err != nil {
			return si.snapshot(), err
		}
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 IEC103 服务端指令: %s", "Unknown IEC103 server command: %s"), method)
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

	case "init_link":
		err := ci.client.InitLink()
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("链路初始化完成 (FC=9 → FC=0 → 召1级)", "Link initialized (FC=9 -> FC=0 -> Class 1)"), nil)
		}
		return ci.client.SnapshotMap(), err

	case "reset_link":
		err := ci.client.ResetLink()
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("复位通信单元成功 (FC=0)", "Reset CU succeeded (FC=0)"), nil)
		}
		return ci.client.SnapshotMap(), err

	case "reset_fcb":
		err := ci.client.ResetFCB()
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("复位 FCB 成功 (FC=7)", "Reset FCB succeeded (FC=7)"), nil)
		}
		return ci.client.SnapshotMap(), err

	case "link_status":
		fr, err := ci.client.RequestLinkStatus()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("链路状态: FC=%d ACD=%d DFC=%d", "Link status: FC=%d ACD=%d DFC=%d"), fr.FC, boolInt(fr.FCBOrACD), boolInt(fr.FCVOrDFC)), nil)
		}
		return ci.client.SnapshotMap(), err

	case "poll_class1":
		fr, err := ci.client.PollClass1()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("召唤1级完成: FC=%d ACD=%d", "Class 1 poll: FC=%d ACD=%d"), fr.FC, boolInt(fr.FCBOrACD)), nil)
		}
		return ci.client.SnapshotMap(), err

	case "poll_class2":
		fr, err := ci.client.PollClass2()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("召唤2级完成: FC=%d ACD=%d", "Class 2 poll: FC=%d ACD=%d"), fr.FC, boolInt(fr.FCBOrACD)), nil)
		}
		return ci.client.SnapshotMap(), err

	case "drain_class1":
		n, err := ci.client.DrainClass1(64)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("已排空 %d 条 1 级数据", "Drained %d Class 1 ASDU(s)"), n), nil)
		}
		return ci.client.SnapshotMap(), err

	case "clock_sync":
		var p struct {
			Broadcast bool `json:"broadcast"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.ClockSync(p.Broadcast)
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("时钟同步 ASDU 6 完成", "Time sync ASDU 6 done"), nil)
		}
		return ci.client.SnapshotMap(), err

	case "general_interrogation":
		var p struct {
			SCN uint8 `json:"scn"`
		}
		_ = json.Unmarshal(params, &p)
		n, err := ci.client.GeneralInterrogation(p.SCN)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("总查询 ASDU 7 完成，收到 %d 帧", "GI ASDU 7 done, received %d frame(s)"), n), nil)
		}
		return ci.client.SnapshotMap(), err

	case "general_command":
		var p struct {
			FUN uint8 `json:"fun"`
			INF uint8 `json:"inf"`
			DCO uint8 `json:"dco"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		msg, err := ci.client.GeneralCommand(p.FUN, p.INF, p.DCO)
		if err == nil {
			ci.client.setLastCmdResult(msg, nil)
		}
		return ci.client.SnapshotMap(), err

	case "generic_read":
		var p struct {
			INF   uint8 `json:"inf"`
			Group uint8 `json:"group"`
			Entry uint8 `json:"entry"`
			KOD   uint8 `json:"kod"`
		}
		_ = json.Unmarshal(params, &p)
		if p.INF == 0 {
			p.INF = InfReadEntry
		}
		if p.KOD == 0 {
			p.KOD = KODActualValue
		}
		n, err := ci.client.GenericRead(p.INF, p.Group, p.Entry, p.KOD)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("通用分类读 (INF=%d) 完成，收到 %d 帧", "Generic read (INF=%d) done, %d frame(s)"), p.INF, n), nil)
		}
		return ci.client.SnapshotMap(), err

	case "generic_write":
		var p struct {
			INF         uint8  `json:"inf"`
			Group       uint8  `json:"group"`
			Entry       uint8  `json:"entry"`
			DataType    string `json:"dataType"`
			Value       string `json:"value"`
			ConfirmOnly bool   `json:"confirmOnly"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		msg, err := ci.client.GenericWrite(p.INF, p.Group, p.Entry, p.DataType, p.Value, p.ConfirmOnly)
		if err == nil {
			ci.client.setLastCmdResult(msg, nil)
		}
		return ci.client.SnapshotMap(), err

	case "dist_list":
		list, err := ci.client.FetchDisturbanceList()
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("查询扰动表完成，共 %d 条故障记录", "Fetched disturbance list: %d record(s)"), len(list)), nil)
		}
		return ci.client.SnapshotMap(), err

	case "dist_download":
		var p struct {
			FUN uint8  `json:"fun"`
			FAN uint16 `json:"fan"`
		}
		_ = json.Unmarshal(params, &p)
		if p.FAN == 0 {
			p.FAN = 1
		}
		dl, err := ci.client.DownloadDisturbance(p.FUN, p.FAN)
		if err == nil {
			ci.client.setLastCmdResult(fmt.Sprintf(core.Tr("故障录波 FAN=%d 下载完成 (%d 通道 × %d 点)", "Disturbance FAN=%d downloaded (%d ch × %d pts)"), dl.FAN, len(dl.Channels), dl.NOE), nil)
		}
		return ci.client.SnapshotMap(), err

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.SendRawHex(p.Hex)
		if err == nil {
			ci.client.setLastCmdResult(core.Tr("原始帧已发送", "Raw frame sent"), nil)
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
		return nil, fmt.Errorf(core.Tr("未知 IEC103 客户端指令: %s", "Unknown IEC103 client command: %s"), method)
	}
}
