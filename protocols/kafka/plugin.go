package kafka

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Kafka",
		Description: "Apache Kafka 二进制线协议（明文 TCP 9092，ApiVersions v0–v3 含 KIP-482 flexible/Header v0、Metadata v1–v4、Produce v3–v5、Fetch v4–v7、ListOffsets v1–v2、Create/DeleteTopics、FindCoordinator、OffsetCommit/Fetch、Heartbeat、LeaveGroup、RecordBatch v2 + CRC-32C Castagnoli）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "v0–v7 / RecordBatch v2",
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
	return marshalServerFileConfig(defaultServerFileConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		srv := NewServer(host)
		si := &serverInstance{host: host, server: srv}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				defPath := filepath.Join(dir, ServerConfigFileName)
				si.defPath = defPath
				si.cfgPath = defPath
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 Kafka 配置失败 (%s): %v", "Failed to write default Kafka config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 Kafka 配置失败，使用默认配置 (%s): %v", "Failed to load Kafka config, keeping defaults (%s): %v"), defPath, lerr), "", true)
					} else {
						srv.ApplyConfig(fc.Server)
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath), "", false)
					}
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

// --- Server Plugin Adapter ---

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	path := si.cfgPath
	si.cfgMu.RUnlock()
	if path == "" {
		return nil
	}
	return saveServerFileConfig(path, ServerFileConfig{Version: 1, Server: si.server.GetConfig()})
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 && string(cfgRaw) != "{}" {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 Kafka 服务端配置失败: %w", "Failed to parse Kafka server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persistConfig()
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	broker := si.server.Broker()
	switch method {
	case "get_snapshot":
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
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := saveServerFileConfig(target, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
			si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target), "", false)
		}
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
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		fc, err := loadServerFileConfig(target)
		if err != nil {
			return nil, err
		}
		si.server.ApplyConfig(fc.Server)
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target), "", false)
		return si.snapshot(), nil

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		si.server.ApplyConfig(DefaultServerConfig())
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 Kafka 配置", "Restored default Kafka config"), "", false)
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		_ = si.persistConfig()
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
		err := si.server.DisconnectConn(p.ID)
		return si.snapshot(), err

	case "list_topics":
		return map[string]any{
			"topics": broker.SnapshotTopics(),
			"groups": broker.SnapshotGroups(),
		}, nil

	case "get_partition_records":
		var p struct {
			Topic     string `json:"topic"`
			Partition int32  `json:"partition"`
			Limit     int    `json:"limit"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{
			"topic":     p.Topic,
			"partition": p.Partition,
			"records":   broker.ListPartitionRecords(p.Topic, p.Partition, p.Limit),
		}, nil

	case "create_topic":
		var p struct {
			Name       string `json:"name"`
			Partitions int32  `json:"partitions"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ec, emsg := broker.CreateTopic(p.Name, p.Partitions, si.server.GetConfig().DefaultPartitions, false)
		if ec != ErrNone {
			return nil, &KafkaError{Code: ec, Message: emsg}
		}
		return si.snapshot(), nil

	case "delete_topic":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if ec := broker.DeleteTopic(p.Name); ec != ErrNone {
			return nil, &KafkaError{Code: ec}
		}
		return si.snapshot(), nil

	case "produce_record":
		var p struct {
			Topic     string `json:"topic"`
			Partition int32  `json:"partition"`
			Key       string `json:"key"`
			Value     string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := broker.ProduceSingle(p.Topic, p.Partition, p.Key, p.Value, p.Key != "", nil)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["record"] = rec
		return snap, nil

	case "delete_group_offset":
		var p struct {
			GroupID   string `json:"groupId"`
			Topic     string `json:"topic"`
			Partition int32  `json:"partition"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		broker.DeleteGroupOffset(p.GroupID, p.Topic, p.Partition)
		return si.snapshot(), nil

	case "seed_demo":
		broker.SeedDemo()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Kafka 服务端指令: %s", "Unknown Kafka server command: %s"), method)
	}
}

// --- Client Plugin Adapter ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(cfgRaw) > 0 && string(cfgRaw) != "{}" {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 Kafka 客户端配置失败: %w", "Failed to parse Kafka client config: %w"), err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error {
	return ci.client.Stop()
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "api_versions":
		var p struct {
			Version *int16 `json:"version"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		ver := int16(3)
		if p.Version != nil {
			ver = *p.Version
		}
		resp, err := ci.client.ApiVersions(ver)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "metadata":
		var p struct {
			Version         *int16   `json:"version"`
			Topics          []string `json:"topics"`
			AllTopics       *bool    `json:"allTopics"`
			AllowAutoCreate bool     `json:"allowAutoCreate"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		ver := int16(4)
		if p.Version != nil {
			ver = *p.Version
		}
		all := len(p.Topics) == 0
		if p.AllTopics != nil {
			all = *p.AllTopics
		}
		resp, err := ci.client.Metadata(ver, p.Topics, all, p.AllowAutoCreate)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "create_topic":
		var p struct {
			Version      *int16 `json:"version"`
			Name         string `json:"name"`
			Partitions   int32  `json:"partitions"`
			ValidateOnly bool   `json:"validateOnly"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ver := int16(2)
		if p.Version != nil {
			ver = *p.Version
		}
		resp, err := ci.client.CreateTopic(ver, p.Name, p.Partitions, 1, p.ValidateOnly)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "delete_topic":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.client.DeleteTopic(p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "produce":
		var p struct {
			Version   *int16             `json:"version"`
			Topic     string             `json:"topic"`
			Partition int32              `json:"partition"`
			Key       string             `json:"key"`
			HasKey    *bool              `json:"hasKey"`
			Value     string             `json:"value"`
			Acks      *int16             `json:"acks"`
			Headers   []RecordHeaderView `json:"headers"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ver := int16(5)
		if p.Version != nil {
			ver = *p.Version
		}
		acks := int16(1)
		if p.Acks != nil {
			acks = *p.Acks
		}
		hasKey := p.Key != ""
		if p.HasKey != nil {
			hasKey = *p.HasKey
		}
		var hdrs []RecordHeader
		for _, h := range p.Headers {
			if h.Key != "" {
				hdrs = append(hdrs, RecordHeader{Key: h.Key, Value: []byte(h.Value)})
			}
		}
		resp, err := ci.client.Produce(ver, p.Topic, p.Partition, p.Key, p.Value, hasKey, hdrs, acks)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "fetch":
		var p struct {
			Version   *int16 `json:"version"`
			Topic     string `json:"topic"`
			Partition int32  `json:"partition"`
			Offset    int64  `json:"offset"`
			MaxBytes  int32  `json:"maxBytes"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ver := int16(7)
		if p.Version != nil {
			ver = *p.Version
		}
		resp, err := ci.client.Fetch(ver, p.Topic, p.Partition, p.Offset, p.MaxBytes)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "list_offsets":
		var p struct {
			Version   *int16 `json:"version"`
			Topic     string `json:"topic"`
			Partition int32  `json:"partition"`
			Timestamp *int64 `json:"timestamp"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ver := int16(2)
		if p.Version != nil {
			ver = *p.Version
		}
		ts := OffsetLatest
		if p.Timestamp != nil {
			ts = *p.Timestamp
		}
		resp, err := ci.client.ListOffsets(ver, p.Topic, p.Partition, ts)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "find_coordinator":
		var p struct {
			Key     string `json:"key"`
			KeyType int8   `json:"keyType"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.client.FindCoordinator(p.Key, p.KeyType)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "offset_commit":
		var p struct {
			GroupID   string `json:"groupId"`
			Topic     string `json:"topic"`
			Partition int32  `json:"partition"`
			Offset    int64  `json:"offset"`
			Metadata  string `json:"metadata"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.client.OffsetCommit(p.GroupID, p.Topic, p.Partition, p.Offset, p.Metadata)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "offset_fetch":
		var p struct {
			Version    *int16  `json:"version"`
			GroupID    string  `json:"groupId"`
			Topic      string  `json:"topic"`
			Partitions []int32 `json:"partitions"`
			AllTopics  bool    `json:"allTopics"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ver := int16(3)
		if p.Version != nil {
			ver = *p.Version
		}
		resp, err := ci.client.OffsetFetch(ver, p.GroupID, p.Topic, p.Partitions, p.AllTopics)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "heartbeat":
		var p struct {
			GroupID      string `json:"groupId"`
			GenerationID int32  `json:"generationId"`
			MemberID     string `json:"memberId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.client.Heartbeat(p.GroupID, p.GenerationID, p.MemberID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "leave_group":
		var p struct {
			GroupID  string `json:"groupId"`
			MemberID string `json:"memberId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.client.LeaveGroup(p.GroupID, p.MemberID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp, "status": ci.client.Status()}, nil

	case "send_raw_hex":
		var p struct {
			Hex           string `json:"hex"`
			AddSizePrefix *bool  `json:"addSizePrefix"`
			WaitReply     *bool  `json:"waitReply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		addPrefix := true
		if p.AddSizePrefix != nil {
			addPrefix = *p.AddSizePrefix
		}
		wait := true
		if p.WaitReply != nil {
			wait = *p.WaitReply
		}
		respHex, err := ci.client.SendRawHex(p.Hex, addPrefix, wait)
		if err != nil {
			return nil, err
		}
		return map[string]any{"responseHex": respHex, "status": ci.client.Status()}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Kafka 客户端指令: %s", "Unknown Kafka client command: %s"), method)
	}
}
