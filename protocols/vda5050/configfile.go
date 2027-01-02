package vda5050

import (
	"encoding/json"
	"os"
	"path/filepath"
)

func defaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
	}
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.Server.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := defaultServerFileConfig()
	if err := json.Unmarshal(b, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	fc.Server.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
