package iccp

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"

	"protosim/core"
	"protosim/protocols/mms"
)

// ServerConfig configures the IEC 60870-6 (ICCP / TASE.2) server.
type ServerConfig struct {
	Host                      string                `json:"host"`
	Port                      int                   `json:"port"`
	TLSMode                   string                `json:"tlsMode"` // "off" | "tls" | "mtls"
	TLSPort                   int                   `json:"tlsPort"`
	CertsDir                  string                `json:"certsDir"`
	PinnedFingerprints        []string              `json:"pinnedFingerprints"`
	MaxPDUSize                int                   `json:"maxPduSize"`
	MaxOutstanding            int                   `json:"maxOutstanding"`
	TPDUSize                  int                   `json:"tpduSize"`
	LocalTSAP                 string                `json:"localTsap"`
	LocalSSEL                 string                `json:"localSsel"`
	LocalPSEL                 string                `json:"localPsel"`
	LocalAPTitle              string                `json:"localApTitle"`
	LocalAEQual               int                   `json:"localAeQual"`
	KeepAliveSec              int                   `json:"keepAliveSec"`
	GetNameListPage           int                   `json:"getNameListPage"`
	AuthEnabled               bool                  `json:"authEnabled"`
	AuthPassword              string                `json:"authPassword"`
	EnabledBlocks             []int                 `json:"enabledBlocks"`
	SBOTimeoutSec             int                   `json:"sboTimeoutSec"`
	CompatLegacyVersionVar    bool                  `json:"compatLegacyVersionVar"`
	CompatTwoFieldDataSetName bool                  `json:"compatTwoFieldDataSetName"`
	ShowIMPayloadInLog        bool                  `json:"showImPayloadInLog"`
	DropReportPct             int                   `json:"dropReportPct"`
	ForceBadQuality           bool                  `json:"forceBadQuality"`
	DuplicateStartAllow       bool                  `json:"duplicateStartAllow"`
	PostStopReportCount       int                   `json:"postStopReportCount"`
	SBOForceExpire            bool                  `json:"sboForceExpire"`
	Governance                core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		TLSMode:            TLSModeOff,
		TLSPort:            DefaultTLSPort,
		PinnedFingerprints: []string{},
		MaxPDUSize:         65000,
		MaxOutstanding:     10,
		TPDUSize:           mms.DefaultTPDUSize,
		LocalTSAP:          "00 01",
		LocalSSEL:          "00 01",
		LocalPSEL:          "00 00 00 01",
		LocalAPTitle:       "1.1.1.999.1",
		LocalAEQual:        12,
		KeepAliveSec:       30,
		GetNameListPage:    50,
		EnabledBlocks:      []int{1, 2, 4, 5},
		SBOTimeoutSec:      DefaultSBOTimeoutSec,
		Governance:         core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.TLSMode = strings.ToLower(strings.TrimSpace(c.TLSMode))
	switch c.TLSMode {
	case TLSModeTLS, TLSModeMTLS:
	default:
		c.TLSMode = TLSModeOff
	}
	if c.TLSPort <= 0 || c.TLSPort > 65535 {
		c.TLSPort = DefaultTLSPort
	}
	if c.PinnedFingerprints == nil {
		c.PinnedFingerprints = []string{}
	}
	if c.MaxPDUSize < 512 {
		c.MaxPDUSize = 65000
	}
	if c.MaxOutstanding < 1 || c.MaxOutstanding > 64 {
		c.MaxOutstanding = 10
	}
	if c.TPDUSize < mms.MinTPDUSize || c.TPDUSize > mms.MaxTPDUSize {
		c.TPDUSize = mms.DefaultTPDUSize
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
	if c.GetNameListPage <= 0 || c.GetNameListPage > 500 {
		c.GetNameListPage = 50
	}
	if len(c.EnabledBlocks) == 0 {
		c.EnabledBlocks = []int{1, 2, 4, 5}
	}
	if c.SBOTimeoutSec <= 0 {
		c.SBOTimeoutSec = DefaultSBOTimeoutSec
	}
	if c.DropReportPct < 0 {
		c.DropReportPct = 0
	} else if c.DropReportPct > 100 {
		c.DropReportPct = 100
	}
	if c.PostStopReportCount < 0 {
		c.PostStopReportCount = 0
	} else if c.PostStopReportCount > 10 {
		c.PostStopReportCount = 10
	}
	if c.LocalAPTitle == "" {
		c.LocalAPTitle = "1.1.1.999.1"
	}
	if c.LocalAEQual == 0 {
		c.LocalAEQual = 12
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) compat() CompatOptions {
	return CompatOptions{
		LegacyVersionVar:      c.CompatLegacyVersionVar,
		TwoFieldDataSetName:   c.CompatTwoFieldDataSetName,
		AllowSingleByteStateQ: true,
	}
}

func (c ServerConfig) effectivePort() int {
	if c.TLSMode != TLSModeOff && c.Port == DefaultPort {
		return c.TLSPort
	}
	return c.Port
}

// ClientConfig configures the IEC 60870-6 (ICCP / TASE.2) client.
type ClientConfig struct {
	Host                      string `json:"host"`
	Port                      int    `json:"port"`
	TLSMode                   string `json:"tlsMode"` // "off" | "tls" | "mtls"
	SkipTLSVerify             bool   `json:"skipTlsVerify"`
	CertsDir                  string `json:"certsDir"`
	ConnectTimeoutMs          int    `json:"connectTimeoutMs"`
	ResponseTimeoutMs         int    `json:"responseTimeoutMs"`
	MaxPDUSize                int    `json:"maxPduSize"`
	MaxOutstanding            int    `json:"maxOutstanding"`
	TPDUSize                  int    `json:"tpduSize"`
	CallingTSAP               string `json:"callingTsap"`
	CalledTSAP                string `json:"calledTsap"`
	CallingSSEL               string `json:"callingSsel"`
	CalledSSEL                string `json:"calledSsel"`
	CallingPSEL               string `json:"callingPsel"`
	CalledPSEL                string `json:"calledPsel"`
	CallingAPTitle            string `json:"callingApTitle"`
	CallingAEQual             int    `json:"callingAeQual"`
	CalledAPTitle             string `json:"calledApTitle"`
	CalledAEQual              int    `json:"calledAeQual"`
	AuthEnabled               bool   `json:"authEnabled"`
	AuthPassword              string `json:"authPassword"`
	AutoReconnect             bool   `json:"autoReconnect"`
	ReconnectIntervalMs       int    `json:"reconnectIntervalMs"`
	KeepAliveSec              int    `json:"keepAliveSec"`
	AutoBootstrap             bool   `json:"autoBootstrap"`
	AutoResubscribe           bool   `json:"autoResubscribe"`
	CompatLegacyVersionVar    bool   `json:"compatLegacyVersionVar"`
	CompatTwoFieldDataSetName bool   `json:"compatTwoFieldDataSetName"`
	ShowIMPayloadInLog        bool   `json:"showImPayloadInLog"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		TLSMode:             TLSModeOff,
		SkipTLSVerify:       true,
		ConnectTimeoutMs:    5000,
		ResponseTimeoutMs:   4000,
		MaxPDUSize:          65000,
		MaxOutstanding:      10,
		TPDUSize:            mms.DefaultTPDUSize,
		CallingTSAP:         "00 01",
		CalledTSAP:          "00 01",
		CallingSSEL:         "00 01",
		CalledSSEL:          "00 01",
		CallingPSEL:         "00 00 00 01",
		CalledPSEL:          "00 00 00 01",
		CallingAPTitle:      "1.1.1.999.2",
		CallingAEQual:       12,
		CalledAPTitle:       "1.1.1.999.1",
		CalledAEQual:        12,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
		KeepAliveSec:        30,
		AutoBootstrap:       true,
		AutoResubscribe:     true,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	c.TLSMode = strings.ToLower(strings.TrimSpace(c.TLSMode))
	switch c.TLSMode {
	case TLSModeTLS, TLSModeMTLS:
	default:
		c.TLSMode = TLSModeOff
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.TLSMode != TLSModeOff {
			c.Port = DefaultTLSPort
		} else {
			c.Port = DefaultPort
		}
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.ResponseTimeoutMs <= 0 {
		c.ResponseTimeoutMs = 4000
	}
	if c.MaxPDUSize < 512 {
		c.MaxPDUSize = 65000
	}
	if c.MaxOutstanding < 1 || c.MaxOutstanding > 64 {
		c.MaxOutstanding = 10
	}
	if c.TPDUSize < mms.MinTPDUSize || c.TPDUSize > mms.MaxTPDUSize {
		c.TPDUSize = mms.DefaultTPDUSize
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 500
	} else if c.ReconnectIntervalMs > 60000 {
		c.ReconnectIntervalMs = 60000
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
}

func (c ClientConfig) compat() CompatOptions {
	return CompatOptions{
		LegacyVersionVar:      c.CompatLegacyVersionVar,
		TwoFieldDataSetName:   c.CompatTwoFieldDataSetName,
		AllowSingleByteStateQ: true,
	}
}

func (c ClientConfig) toOSIParams() mms.OSIParams {
	parseOr := func(hexStr string, fallback []byte) []byte {
		b, err := mms.ParseHexString(hexStr)
		if err != nil {
			return fallback
		}
		return b
	}
	return mms.OSIParams{
		CallingTSAP:    parseOr(c.CallingTSAP, []byte{0x00, 0x01}),
		CalledTSAP:     parseOr(c.CalledTSAP, []byte{0x00, 0x01}),
		CallingSSEL:    parseOr(c.CallingSSEL, []byte{0x00, 0x01}),
		CalledSSEL:     parseOr(c.CalledSSEL, []byte{0x00, 0x01}),
		CallingPSEL:    parseOr(c.CallingPSEL, []byte{0x00, 0x00, 0x00, 0x01}),
		CalledPSEL:     parseOr(c.CalledPSEL, []byte{0x00, 0x00, 0x00, 0x01}),
		CallingAPTitle: c.CallingAPTitle,
		CallingAEQual:  c.CallingAEQual,
		CalledAPTitle:  c.CalledAPTitle,
		CalledAEQual:   c.CalledAEQual,
		TPDUSize:       c.TPDUSize,
		AuthEnabled:    c.AuthEnabled,
		AuthPassword:   c.AuthPassword,
	}
}

// ServerFileConfig is persisted as iccp-server.json.
type ServerFileConfig struct {
	Version int           `json:"version"`
	Server  ServerConfig  `json:"server"`
	Model   ModelSnapshot `json:"model"`
}

func DefaultServerFileConfig() ServerFileConfig {
	st := NewICCPStore()
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
		Model:   st.Snapshot(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(fc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.normalize()
	return core.WriteJSONFileAtomic(path, fc)
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	var fc ServerFileConfig
	if err := core.ReadJSONFile(path, &fc); err != nil {
		return fc, err
	}
	// If the file is a raw ServerConfig JSON without wrapper, tolerate it gracefully.
	if fc.Server.Host == "" && fc.Server.Port == 0 && len(fc.Model.Domains) == 0 {
		if raw, rerr := os.ReadFile(path); rerr == nil {
			var sc ServerConfig
			if jerr := json.Unmarshal(raw, &sc); jerr == nil && (sc.Host != "" || sc.Port > 0) {
				fc.Server = sc
			}
		}
	}
	fc.normalize()
	return fc, nil
}
