package mms

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const ServerConfigFileName = "mms-server.json"

// ServerFileConfig is the on-disk JSON configuration for the MMS server.
type ServerFileConfig struct {
	Version int              `json:"version"`
	Server  ServerConfig     `json:"server"`
	Model   VMDModelSnapshot `json:"model"`
}

func DefaultServerFileConfig() ServerFileConfig {
	store := NewVMDStore()
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
		Model:   store.Snapshot(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.Model.Identify.VendorName == "" && fc.Model.Identify.ModelName == "" {
		fc.Model.Identify = DefaultIdentifyInfo()
	}
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := DefaultServerFileConfig()
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return ServerFileConfig{}, fmt.Errorf("解析 MMS 配置文件失败: %w", err)
	}
	if _, ok := probe["model"]; ok {
		fc.Model = VMDModelSnapshot{Identify: DefaultIdentifyInfo()}
	}
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf("解析 MMS 配置文件失败: %w", err)
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if path == "" {
		return fmt.Errorf("配置文件路径不能为空")
	}
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("创建配置目录失败: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("写入配置文件失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if werr := os.WriteFile(path, data, 0o644); werr != nil {
			return fmt.Errorf("保存配置文件失败: %w", werr)
		}
	}
	return nil
}
