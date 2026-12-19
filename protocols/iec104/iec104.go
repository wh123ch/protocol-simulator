package iec104

import (
	"encoding/json"
	"errors"

	"protosim/core"
)

func init() {
	core.Register(&placeholderFactory{})
}

type placeholderFactory struct{}

func (f *placeholderFactory) Info() core.Info {
	return core.Info{
		ID:          "iec104",
		Name:        "IEC 60870-5-104",
		Description: "计划下一阶段实现（占位）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   false,
		Version:     "待开发",
		DefaultPort: 2404,
	}
}

func (f *placeholderFactory) New(role core.Role, host core.Host) (core.Instance, error) {
	return &placeholderInstance{}, nil
}

type placeholderInstance struct{}

func (p *placeholderInstance) Start(cfg json.RawMessage) error {
	return errors.New("IEC 60870-5-104 尚未实现")
}
func (p *placeholderInstance) Stop() error { return nil }
func (p *placeholderInstance) Invoke(method string, params json.RawMessage) (any, error) {
	return nil, errors.New("IEC 60870-5-104 尚未实现")
}
