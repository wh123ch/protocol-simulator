package nfs

import (
	"encoding/hex"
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
		Name:        "NFS",
		Description: "网络文件系统（NFSv3 / Mount v3 / ONC RPC v2 / XDR / Portmap v2，默认 TCP/UDP 2049，支持 Record Marking 分片、AUTH_NONE/AUTH_SYS、目录与文件读写/COMMIT/只读导出防护）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "NFSv3 (RFC 1813/5531/4506/1833)",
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
				fdir := filepath.Join(dir, DefaultFilesDirName)
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				cfg := s.GetConfig()
				cfg.RootDir = fdir
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if werr := core.WriteJSONFileAtomic(p, cfg); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
					s.ApplyConfig(cfg)
				} else if err == nil {
					var loaded ServerConfig
					if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						if loaded.RootDir == "" {
							loaded.RootDir = fdir
						}
						s.ApplyConfig(loaded)
					}
				}
				s.EnsureDemoFiles(s.GetConfig().RootDir)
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
			if err := core.WriteJSONFileAtomic(target, p.Config); err != nil {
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
		var cfg ServerConfig
		if err := core.ReadJSONFile(target, &cfg); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.ApplyConfig(cfg)
		return si.snapshot(), nil
	case "reset_config_path":
		def := DefaultServerConfig()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			def.RootDir = filepath.Join(filepath.Dir(defPath), DefaultFilesDirName)
			if err := core.WriteJSONFileAtomic(defPath, def); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(def)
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
			_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil
	case "import_file":
		var p struct {
			Path   string `json:"path"`
			Subdir string `json:"subdir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if _, err := si.server.ImportFile(p.Path, p.Subdir); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "delete_file":
		var p struct {
			Path string `json:"path"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		target := p.Path
		if target == "" {
			target = p.Name
		}
		if err := si.server.DeleteFile(target); err != nil {
			return nil, err
		}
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
	default:
		return nil, fmt.Errorf(core.Tr("未知 NFS 服务端指令: %s", "unknown NFS server command: %s"), method)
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
		err := ci.client.Reconnect()
		return ci.client.SnapshotMap(), err
	case "null_ping":
		var p struct {
			Prog string `json:"prog"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		err := ci.client.NullPing(p.Prog)
		return ci.client.SnapshotMap(), err
	case "portmap_getport":
		var p struct {
			Prog uint32 `json:"prog"`
			Vers uint32 `json:"vers"`
			Prot uint32 `json:"prot"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		port, err := ci.client.PortmapGetPort(p.Prog, p.Vers, p.Prot)
		m := ci.client.SnapshotMap()
		m["port"] = port
		return m, err
	case "portmap_dump":
		list, err := ci.client.PortmapDump()
		m := ci.client.SnapshotMap()
		m["portmapDump"] = list
		return m, err
	case "export_list":
		ex, err := ci.client.ExportList()
		m := ci.client.SnapshotMap()
		m["exports"] = ex
		return m, err
	case "mount_export":
		var p struct {
			ExportPath string `json:"exportPath"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		fh, flavors, err := ci.client.MountExport(p.ExportPath)
		m := ci.client.SnapshotMap()
		m["fhHex"] = fh
		m["authFlavors"] = flavors
		return m, err
	case "umount_export":
		var p struct {
			ExportPath string `json:"exportPath"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		err := ci.client.UmountExport(p.ExportPath)
		return ci.client.SnapshotMap(), err
	case "lookup":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fh, attr, err := ci.client.Lookup(p.DirFhHex, p.Name)
		m := ci.client.SnapshotMap()
		m["fhHex"] = fh
		m["attr"] = attr
		return m, err
	case "getattr":
		var p struct {
			FhHex string `json:"fhHex"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		attr, err := ci.client.GetAttr(p.FhHex)
		m := ci.client.SnapshotMap()
		m["attr"] = attr
		return m, err
	case "setattr":
		var p struct {
			FhHex      string `json:"fhHex"`
			SetSize    bool   `json:"setSize"`
			Size       uint64 `json:"size"`
			SetMode    bool   `json:"setMode"`
			Mode       uint32 `json:"mode"`
			GuardCheck bool   `json:"guardCheck"`
			GuardSec   uint32 `json:"guardSec"`
			GuardNSec  uint32 `json:"guardNSec"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SetAttr(p.FhHex, p.SetSize, p.Size, p.SetMode, p.Mode, p.GuardCheck, p.GuardSec, p.GuardNSec)
		return ci.client.SnapshotMap(), err
	case "access":
		var p struct {
			FhHex string `json:"fhHex"`
			Mask  uint32 `json:"mask"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		granted, err := ci.client.Access(p.FhHex, p.Mask)
		m := ci.client.SnapshotMap()
		m["granted"] = granted
		return m, err
	case "readdir":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		entries, err := ci.client.ReadDir(p.DirFhHex)
		m := ci.client.SnapshotMap()
		m["entries"] = entries
		return m, err
	case "readdirplus":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
			DirLabel string `json:"dirLabel"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		entries, err := ci.client.ReadDirPlus(p.DirFhHex, p.DirLabel)
		m := ci.client.SnapshotMap()
		m["entries"] = entries
		return m, err
	case "read_file":
		var p struct {
			FhHex  string `json:"fhHex"`
			Path   string `json:"path"`
			Offset uint64 `json:"offset"`
			Count  uint32 `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.ReadFile(p.FhHex, p.Path, p.Offset, p.Count)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "write_file":
		var p struct {
			FhHex  string `json:"fhHex"`
			Path   string `json:"path"`
			Offset uint64 `json:"offset"`
			Text   string `json:"text"`
			Hex    string `json:"hex"`
			Stable uint32 `json:"stable"`
			Commit bool   `json:"commit"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var data []byte
		if p.Hex != "" {
			b, herr := hex.DecodeString(p.Hex)
			if herr != nil {
				return nil, herr
			}
			data = b
		} else {
			data = []byte(p.Text)
		}
		written, committed, verf, err := ci.client.WriteFile(p.FhHex, p.Path, p.Offset, data, p.Stable, p.Commit)
		m := ci.client.SnapshotMap()
		m["written"] = written
		m["committed"] = committed
		m["verfHex"] = verf
		return m, err
	case "commit_file":
		var p struct {
			FhHex  string `json:"fhHex"`
			Offset uint64 `json:"offset"`
			Count  uint32 `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		verf, err := ci.client.Commit(p.FhHex, p.Offset, p.Count)
		m := ci.client.SnapshotMap()
		m["verfHex"] = verf
		return m, err
	case "create_file":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
			Name     string `json:"name"`
			Mode     uint32 `json:"mode"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var verf [NFS3CreateVerfSize]byte
		fh, err := ci.client.CreateFile(p.DirFhHex, p.Name, p.Mode, verf)
		m := ci.client.SnapshotMap()
		m["fhHex"] = fh
		return m, err
	case "mkdir":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fh, err := ci.client.Mkdir(p.DirFhHex, p.Name)
		m := ci.client.SnapshotMap()
		m["fhHex"] = fh
		return m, err
	case "remove":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.Remove(p.DirFhHex, p.Name)
		return ci.client.SnapshotMap(), err
	case "rmdir":
		var p struct {
			DirFhHex string `json:"dirFhHex"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.Rmdir(p.DirFhHex, p.Name)
		return ci.client.SnapshotMap(), err
	case "rename":
		var p struct {
			FromDirFhHex string `json:"fromDirFhHex"`
			FromName     string `json:"fromName"`
			ToDirFhHex   string `json:"toDirFhHex"`
			ToName       string `json:"toName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.Rename(p.FromDirFhHex, p.FromName, p.ToDirFhHex, p.ToName)
		return ci.client.SnapshotMap(), err
	case "fsstat":
		var p struct {
			FhHex string `json:"fhHex"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		info, err := ci.client.FSStat(p.FhHex)
		m := ci.client.SnapshotMap()
		m["fsStat"] = info
		return m, err
	case "fsinfo":
		var p struct {
			FhHex string `json:"fhHex"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		info, err := ci.client.FSInfo(p.FhHex)
		m := ci.client.SnapshotMap()
		m["fsInfo"] = info
		return m, err
	case "pathconf":
		var p struct {
			FhHex string `json:"fhHex"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		info, err := ci.client.PathConf(p.FhHex)
		m := ci.client.SnapshotMap()
		m["pathConf"] = info
		return m, err
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawHex(p.Hex)
		return ci.client.SnapshotMap(), err
	default:
		return nil, fmt.Errorf(core.Tr("未知 NFS 客户端指令: %s", "unknown NFS client command: %s"), method)
	}
}
