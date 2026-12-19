package core

import (
	"encoding/json"
	"sync"
)

// Role identifies whether a simulator executable acts as a server or client.
type Role string

const (
	RoleServer Role = "server"
	RoleClient Role = "client"
)

// Direction identifies the direction of a logged frame or system event.
type Direction string

const (
	DirTX  Direction = "TX"
	DirRX  Direction = "RX"
	DirSYS Direction = "SYS"
)

// FieldDetail represents a single decoded field inside a protocol frame.
type FieldDetail struct {
	Name  string `json:"name"`
	Raw   string `json:"raw"`
	Value string `json:"value"`
}

// FrameLog is a protocol-agnostic frame/event record pushed to the GUI.
type FrameLog struct {
	ID        uint64        `json:"id"`
	Time      string        `json:"time"`
	Direction Direction     `json:"direction"`
	Peer      string        `json:"peer"`
	UnitID    *uint8        `json:"unitId,omitempty"`
	TxID      *uint16       `json:"txId,omitempty"`
	FC        string        `json:"fc,omitempty"`
	Summary   string        `json:"summary"`
	RawHex    string        `json:"rawHex,omitempty"`
	Fields    []FieldDetail `json:"fields,omitempty"`
	IsError   bool          `json:"isError,omitempty"`
}

// Info describes a registered protocol plugin.
type Info struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Roles       []Role `json:"roles"`
	Available   bool   `json:"available"`
	Version     string `json:"version"`
	DefaultPort int    `json:"defaultPort"`
}

// SupportsRole reports whether the protocol supports the given role.
func (i Info) SupportsRole(role Role) bool {
	for _, r := range i.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Host exposes framework services (events, logging, lifecycle notifications) to a protocol instance.
type Host interface {
	Emit(event string, payload any)
	Log(entry FrameLog)
	NotifyStopped(reason string)
	ConfigDir() string
}

// ConfigProvider is optionally implemented by protocols that persist a default
// configuration file per protocol (e.g. alongside the server executable).
type ConfigProvider interface {
	DefaultConfigFileName(role Role) string
	DefaultConfigJSON(role Role) ([]byte, error)
}

// Instance is a single active protocol plugin instance bound to a role.
type Instance interface {
	Start(cfg json.RawMessage) error
	Stop() error
	Invoke(method string, params json.RawMessage) (any, error)
}

// Factory constructs protocol instances and provides metadata.
type Factory interface {
	Info() Info
	New(role Role, host Host) (Instance, error)
}

var (
	regMu     sync.RWMutex
	factories = make(map[string]Factory)
	order     []string
)

// Register adds a protocol factory to the global registry.
func Register(f Factory) {
	info := f.Info()
	regMu.Lock()
	defer regMu.Unlock()
	if _, exists := factories[info.ID]; !exists {
		order = append(order, info.ID)
	}
	factories[info.ID] = f
}

// SetOrder sets the preferred display and default-selection ordering for
// registered protocol IDs. Any registered IDs not listed keep their relative
// registration order after the preferred ones.
func SetOrder(ids ...string) {
	regMu.Lock()
	defer regMu.Unlock()
	seen := make(map[string]bool, len(ids))
	next := make([]string, 0, len(order))
	for _, id := range ids {
		if _, exists := factories[id]; exists && !seen[id] {
			next = append(next, id)
			seen[id] = true
		}
	}
	for _, id := range order {
		if !seen[id] {
			next = append(next, id)
		}
	}
	order = next
}

// Lookup returns a registered factory by protocol ID.
func Lookup(id string) (Factory, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	f, ok := factories[id]
	return f, ok
}

// List returns metadata for all registered protocols supporting role, in registration order.
func List(role Role) []Info {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Info, 0, len(order))
	for _, id := range order {
		info := factories[id].Info()
		if info.SupportsRole(role) {
			out = append(out, info)
		}
	}
	return out
}
