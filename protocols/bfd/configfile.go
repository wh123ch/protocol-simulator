package bfd

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

const (
	minIntervalUs     uint32 = 10_000     // 10ms simulator floor (allows fast E2E/timeout tests)
	maxIntervalUs     uint32 = 10_000_000 // 10s
	defaultIntervalUs uint32 = 1_000_000  // 1s (RFC 5880 §6.8.3 non-Up default)
	defaultEchoUs     uint32 = 500_000    // 500ms
)

// AuthConfig stores authentication settings used by the FSM.
// Password is excluded from JSON view structs; only persisted in server config file.
type AuthConfig struct {
	AuthType uint8  `json:"authType"`
	KeyID    uint8  `json:"authKeyId"`
	Password string `json:"authPassword"`
}

func (a *AuthConfig) normalize() {
	if a.AuthType != AuthSimplePassword {
		a.AuthType = AuthNone
	}
	if a.KeyID == 0 && a.AuthType == AuthSimplePassword {
		a.KeyID = 1
	}
}

func (a AuthConfig) validate() error {
	if a.AuthType == AuthNone {
		return nil
	}
	if a.AuthType != AuthSimplePassword {
		return fmt.Errorf(core.Tr("当前仅支持无认证 (0) 或简单密码认证 (1)，收到 AuthType=%d", "Only None (0) or Simple Password (1) auth is currently supported, got AuthType=%d"), a.AuthType)
	}
	if len(a.Password) < 1 || len(a.Password) > 16 {
		return fmt.Errorf(core.Tr("简单密码长度必须为 1..16 字节（RFC 5880 §6.7.2），当前 %d 字节", "Simple Password must be 1..16 bytes (RFC 5880 §6.7.2), got %d"), len(a.Password))
	}
	return nil
}

// ServerConfig configures the UDP BFD server (Peer B).
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	Transport           string                `json:"transport"`   // always "udp"
	SessionMode         string                `json:"sessionMode"` // "single-hop" | "multi-hop"
	EchoEnabled         bool                  `json:"echoEnabled"` // ignored in multi-hop (RFC 5883 §3)
	EchoPort            int                   `json:"echoPort"`    // default 3785
	LocalRole           string                `json:"localRole"`   // "passive" | "active"
	BaseDiscriminator   uint32                `json:"myDiscriminator"`
	DetectMult          uint8                 `json:"detectMult"`
	DesiredMinTxUs      uint32                `json:"desiredMinTxUs"`
	RequiredMinRxUs     uint32                `json:"requiredMinRxUs"`
	RequiredMinEchoRxUs uint32                `json:"requiredMinEchoRxUs"`
	ControlPlaneIndep   bool                  `json:"controlPlaneIndep"`
	DemandMode          bool                  `json:"demandMode"`
	AuthType            uint8                 `json:"authType"`
	AuthKeyID           uint8                 `json:"authKeyId"`
	AuthPassword        string                `json:"authPassword"`
	LogEveryN           int                   `json:"logEveryN"`
	JitterEnabled       bool                  `json:"jitterEnabled"`
	Governance          core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		Transport:           "udp",
		SessionMode:         SessionModeSingleHop,
		EchoEnabled:         true,
		EchoPort:            DefaultEchoPort,
		LocalRole:           "passive",
		BaseDiscriminator:   0x10000001,
		DetectMult:          3,
		DesiredMinTxUs:      defaultIntervalUs,
		RequiredMinRxUs:     defaultIntervalUs,
		RequiredMinEchoRxUs: defaultEchoUs,
		ControlPlaneIndep:   false,
		DemandMode:          false,
		AuthType:            AuthNone,
		AuthKeyID:           1,
		AuthPassword:        "",
		LogEveryN:           1,
		JitterEnabled:       true,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.SessionMode != SessionModeMultiHop {
		c.SessionMode = SessionModeSingleHop
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPortForMode(c.SessionMode)
	}
	if c.EchoPort <= 0 || c.EchoPort > 65535 {
		c.EchoPort = DefaultEchoPort
	}
	if c.SessionMode == SessionModeMultiHop {
		c.EchoEnabled = false // RFC 5883 §3
		c.RequiredMinEchoRxUs = 0
	}
	if c.LocalRole != "active" {
		c.LocalRole = "passive"
	}
	if c.BaseDiscriminator == 0 {
		c.BaseDiscriminator = 0x10000001
	}
	if c.DetectMult == 0 {
		c.DetectMult = 3
	}
	c.DesiredMinTxUs = clampIntervalUs(c.DesiredMinTxUs, defaultIntervalUs, false)
	c.RequiredMinRxUs = clampIntervalUs(c.RequiredMinRxUs, defaultIntervalUs, true)
	if c.RequiredMinEchoRxUs > 0 {
		c.RequiredMinEchoRxUs = clampIntervalUs(c.RequiredMinEchoRxUs, defaultEchoUs, true)
	}
	auth := c.authConfig()
	auth.normalize()
	c.AuthType = auth.AuthType
	c.AuthKeyID = auth.KeyID
	if c.LogEveryN < 1 {
		c.LogEveryN = 1
	} else if c.LogEveryN > 1000 {
		c.LogEveryN = 1000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) authConfig() AuthConfig {
	return AuthConfig{AuthType: c.AuthType, KeyID: c.AuthKeyID, Password: c.AuthPassword}
}

// ClientConfig configures the UDP BFD client (Peer A).
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`   // always "udp"
	SessionMode         string `json:"sessionMode"` // "single-hop" | "multi-hop"
	EchoPort            int    `json:"echoPort"`
	MyDiscriminator     uint32 `json:"myDiscriminator"`
	YourDiscriminator   uint32 `json:"yourDiscriminator"`
	DetectMult          uint8  `json:"detectMult"`
	DesiredMinTxUs      uint32 `json:"desiredMinTxUs"`
	RequiredMinRxUs     uint32 `json:"requiredMinRxUs"`
	RequiredMinEchoRxUs uint32 `json:"requiredMinEchoRxUs"`
	ControlPlaneIndep   bool   `json:"controlPlaneIndep"`
	DemandMode          bool   `json:"demandMode"`
	AuthType            uint8  `json:"authType"`
	AuthKeyID           uint8  `json:"authKeyId"`
	AuthPassword        string `json:"authPassword"`
	LogEveryN           int    `json:"logEveryN"`
	TimeoutMs           int    `json:"timeoutMs"`
	JitterEnabled       bool   `json:"jitterEnabled"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "udp",
		SessionMode:         SessionModeSingleHop,
		EchoPort:            DefaultEchoPort,
		MyDiscriminator:     0x20000001,
		YourDiscriminator:   0,
		DetectMult:          3,
		DesiredMinTxUs:      defaultIntervalUs,
		RequiredMinRxUs:     defaultIntervalUs,
		RequiredMinEchoRxUs: defaultEchoUs,
		ControlPlaneIndep:   false,
		DemandMode:          false,
		AuthType:            AuthNone,
		AuthKeyID:           1,
		AuthPassword:        "",
		LogEveryN:           1,
		TimeoutMs:           2000,
		JitterEnabled:       true,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "udp"
	if c.SessionMode != SessionModeMultiHop {
		c.SessionMode = SessionModeSingleHop
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPortForMode(c.SessionMode)
	}
	if c.EchoPort <= 0 || c.EchoPort > 65535 {
		c.EchoPort = DefaultEchoPort
	}
	if c.SessionMode == SessionModeMultiHop {
		c.RequiredMinEchoRxUs = 0
	}
	if c.MyDiscriminator == 0 {
		c.MyDiscriminator = randomNonZeroDiscr()
	}
	if c.DetectMult == 0 {
		c.DetectMult = 3
	}
	c.DesiredMinTxUs = clampIntervalUs(c.DesiredMinTxUs, defaultIntervalUs, false)
	c.RequiredMinRxUs = clampIntervalUs(c.RequiredMinRxUs, defaultIntervalUs, true)
	if c.RequiredMinEchoRxUs > 0 {
		c.RequiredMinEchoRxUs = clampIntervalUs(c.RequiredMinEchoRxUs, defaultEchoUs, true)
	}
	auth := c.authConfig()
	auth.normalize()
	c.AuthType = auth.AuthType
	c.AuthKeyID = auth.KeyID
	if c.LogEveryN < 1 {
		c.LogEveryN = 1
	} else if c.LogEveryN > 1000 {
		c.LogEveryN = 1000
	}
	if c.TimeoutMs < 100 {
		c.TimeoutMs = 100
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
}

func (c ClientConfig) authConfig() AuthConfig {
	return AuthConfig{AuthType: c.AuthType, KeyID: c.AuthKeyID, Password: c.AuthPassword}
}

func clampIntervalUs(v, def uint32, allowZero bool) uint32 {
	if v == 0 {
		if allowZero {
			return 0
		}
		return def
	}
	if v < minIntervalUs {
		return minIntervalUs
	}
	if v > maxIntervalUs {
		return maxIntervalUs
	}
	return v
}

func randomNonZeroDiscr() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		v := binary.BigEndian.Uint32(b[:])
		if v != 0 {
			return v
		}
	}
	return 0x20000001
}

// StateEvent records a single BFD FSM state transition for timeline inspection.
type StateEvent struct {
	Time          string `json:"time"`
	FromState     uint8  `json:"fromState"`
	FromStateName string `json:"fromStateName"`
	ToState       uint8  `json:"toState"`
	ToStateName   string `json:"toStateName"`
	Diag          uint8  `json:"diag"`
	DiagName      string `json:"diagName"`
	Reason        string `json:"reason"`
}

// SessionView is a JSON-safe snapshot of a BFD session (zero []byte, zero plaintext passwords).
type SessionView struct {
	Key                 string       `json:"key"`
	PeerAddr            string       `json:"peerAddr"`
	LocalDiscr          uint32       `json:"localDiscr"`
	RemoteDiscr         uint32       `json:"remoteDiscr"`
	State               uint8        `json:"state"`
	StateName           string       `json:"stateName"`
	RemoteState         uint8        `json:"remoteState"`
	RemoteStateName     string       `json:"remoteStateName"`
	Diag                uint8        `json:"diag"`
	DiagName            string       `json:"diagName"`
	RemoteDiag          uint8        `json:"remoteDiag"`
	RemoteDiagName      string       `json:"remoteDiagName"`
	DetectMult          uint8        `json:"detectMult"`
	RemoteDetectMult    uint8        `json:"remoteDetectMult"`
	DesiredMinTxUs      uint32       `json:"desiredMinTxUs"`
	RequiredMinRxUs     uint32       `json:"requiredMinRxUs"`
	ActiveTxUs          uint32       `json:"activeTxUs"`
	ActiveRxUs          uint32       `json:"activeRxUs"`
	RemoteMinRxUs       uint32       `json:"remoteMinRxUs"`
	RemoteMinTxUs       uint32       `json:"remoteMinTxUs"`
	EffectiveTxUs       uint32       `json:"effectiveTxUs"`
	DetectionTimeUs     uint64       `json:"detectionTimeUs"`
	RequiredMinEchoRxUs uint32       `json:"requiredMinEchoRxUs"`
	RemoteMinEchoRxUs   uint32       `json:"remoteMinEchoRxUs"`
	ControlPlaneIndep   bool         `json:"controlPlaneIndep"`
	DemandMode          bool         `json:"demandMode"`
	RemoteDemandMode    bool         `json:"remoteDemandMode"`
	PollActive          bool         `json:"pollActive"`
	Flapping            bool         `json:"flapping"`
	AuthType            uint8        `json:"authType"`
	AuthKeyID           uint8        `json:"authKeyId"`
	TxCount             uint64       `json:"txCount"`
	RxCount             uint64       `json:"rxCount"`
	DropCount           uint64       `json:"dropCount"`
	PollCount           uint64       `json:"pollCount"`
	TimeoutCount        uint64       `json:"timeoutCount"`
	LastRxAt            string       `json:"lastRxAt"`
	LastTxAt            string       `json:"lastTxAt"`
	Timeline            []StateEvent `json:"timeline"`
}

// EchoResult summarizes a single BFD Echo loopback probe (UDP 3785).
type EchoResult struct {
	Time       string  `json:"time"`
	Peer       string  `json:"peer"`
	Seq        uint32  `json:"seq"`
	RTTMs      float64 `json:"rttMs"`
	Valid      bool    `json:"valid"`
	PayloadLen int     `json:"payloadLen"`
	Error      string  `json:"error"`
}

// PollUpdate carries dynamic timer renegotiation parameters for RFC 5880 §6.5 / §6.8.3.
type PollUpdate struct {
	LocalDiscr      uint32 `json:"localDiscr"`
	DesiredMinTxUs  uint32 `json:"desiredMinTxUs"`
	RequiredMinRxUs uint32 `json:"requiredMinRxUs"`
	DetectMult      uint8  `json:"detectMult"`
}
