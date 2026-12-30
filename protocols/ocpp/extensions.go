package ocpp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"protosim/core"
)

// ConfigEntry represents an OCPP 1.6J Charge Point configuration key.
type ConfigEntry struct {
	Key      string `json:"key"`
	Readonly bool   `json:"readonly"`
	Value    string `json:"value"`
}

// CPExtState holds persistent OCPP 1.6J/2.0.1 device-side configuration & availability state.
type CPExtState struct {
	mu           sync.RWMutex
	configs      map[string]ConfigEntry
	availability map[int]string // connectorId -> Operative/Inoperative
}

func NewCPExtState() *CPExtState {
	return &CPExtState{
		configs: map[string]ConfigEntry{
			"HeartbeatInterval":         {Key: "HeartbeatInterval", Readonly: false, Value: "60"},
			"MeterValueSampleInterval":  {Key: "MeterValueSampleInterval", Readonly: false, Value: "30"},
			"AuthorizeRemoteTxRequests": {Key: "AuthorizeRemoteTxRequests", Readonly: false, Value: "true"},
			"ConnectionTimeOut":         {Key: "ConnectionTimeOut", Readonly: false, Value: "120"},
			"SupportedFeatureProfiles":  {Key: "SupportedFeatureProfiles", Readonly: true, Value: "Core,RemoteTrigger,LocalAuthListManagement"},
		},
		availability: map[int]string{0: "Operative", 1: "Operative"},
	}
}

func (st *CPExtState) HandleCSMSCall(action string, payload map[string]any) map[string]any {
	st.mu.Lock()
	defer st.mu.Unlock()
	switch action {
	case "ChangeConfiguration":
		key, _ := payload["key"].(string)
		val, _ := payload["value"].(string)
		ent, ok := st.configs[key]
		if !ok {
			return map[string]any{"status": "NotSupported"}
		}
		if ent.Readonly {
			return map[string]any{"status": "Rejected"}
		}
		ent.Value = val
		st.configs[key] = ent
		return map[string]any{"status": "Accepted"}
	case "GetConfiguration":
		var want []string
		if raw, ok := payload["key"].([]any); ok {
			for _, x := range raw {
				if ks, ok := x.(string); ok {
					want = append(want, ks)
				}
			}
		}
		var known []ConfigEntry
		var unknown []string
		if len(want) == 0 {
			for _, v := range st.configs {
				known = append(known, v)
			}
		} else {
			for _, k := range want {
				if v, ok := st.configs[k]; ok {
					known = append(known, v)
				} else {
					unknown = append(unknown, k)
				}
			}
		}
		return map[string]any{"configurationKey": known, "unknownKey": unknown}
	case "UnlockConnector":
		return map[string]any{"status": "Unlocked"}
	case "ChangeAvailability":
		cid := 0
		if f, ok := payload["connectorId"].(float64); ok {
			cid = int(f)
		}
		tp, _ := payload["type"].(string)
		if tp == "" {
			tp = "Operative"
		}
		st.availability[cid] = tp
		return map[string]any{"status": "Accepted"}
	case "TriggerMessage", "RequestStartTransaction", "RequestStopTransaction", "Reset":
		return map[string]any{"status": "Accepted"}
	default:
		return map[string]any{"status": "Accepted"}
	}
}

func (st *CPExtState) GetConfigValue(key string) (string, bool) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	ent, ok := st.configs[key]
	return ent.Value, ok
}

func (st *CPExtState) GetAvailability(connectorID int) string {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.availability[connectorID]
}

// GenerateSelfSignedTLS builds an ECDSA P-256 self-signed certificate for WSS testing.
func GenerateSelfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "protosim-ocpp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}, nil
}

// StartTLS starts a WSS (TLS 1.2+) CSMS listener with optional HTTP Basic Auth.
func (s *Server) StartTLS(addr, basicUser, basicPass string) (net.Listener, error) {
	tlsCfg, err := GenerateSelfSignedTLS()
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if basicUser != "" || basicPass != "" {
			u, p, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(basicUser)) != 1 || subtle.ConstantTimeCompare([]byte(p), []byte(basicPass)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="OCPP CSMS"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}
		s.handleWS(w, r)
	})
	srv := &http.Server{Handler: mux}
	s.mu.Lock()
	s.httpSrv = srv
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START_TLS", fmt.Sprintf(core.Tr("OCPP WSS CSMS 已监听 wss://%s/ocpp/<ChargeBoxID>", "OCPP WSS CSMS listening on wss://%s/ocpp/<ChargeBoxID>"), ln.Addr().String()))
	go func() { _ = srv.Serve(ln) }()
	return ln, nil
}

// DialWSS connects the Charge Point client over WSS with optional subprotocol ("ocpp1.6" or "ocpp2.0.1") and Basic Auth.
func (c *Client) DialWSS(url, subproto, basicUser, basicPass string) error {
	if subproto == "" {
		subproto = "ocpp1.6"
	}
	hdr := http.Header{}
	if basicUser != "" || basicPass != "" {
		tok := base64.StdEncoding.EncodeToString([]byte(basicUser + ":" + basicPass))
		hdr.Set("Authorization", "Basic "+tok)
	}
	d := websocket.Dialer{
		Subprotocols:     []string{subproto},
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout: 3 * time.Second,
	}
	conn, _, err := d.Dial(url, hdr)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.conn = conn
	c.connected = true
	c.pending = make(map[string]chan string)
	c.stopCh = make(chan struct{})
	c.mu.Unlock()
	c.wg.Add(1)
	go c.readLoop(conn, c.stopCh)
	c.log(core.DirSYS, url, "CONNECT_WSS", core.Tr("OCPP WSS 已连接 (", "OCPP WSS connected (")+subproto+")")
	return nil
}

// handleCall201 handles OCPP 2.0.1 CSMS messages (ocpp2.0.1 subprotocol).
func (s *Server) handleCall201(cpID, action string, p map[string]any) (map[string]any, bool) {
	s.mu.Lock()
	st := s.chargers[cpID]
	if st == nil {
		st = &ChargerState{ID: cpID}
		s.chargers[cpID] = st
	}
	st.LastAction = action
	st.LastSeen = time.Now().Format("15:04:05")
	hb := s.cfg.HeartbeatInterval
	s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	switch action {
	case "BootNotification":
		s.mu.Lock()
		st.Status = "Available"
		s.mu.Unlock()
		return map[string]any{"currentTime": now, "interval": hb, "status": "Accepted"}, true
	case "Heartbeat":
		return map[string]any{"currentTime": now}, true
	case "StatusNotification":
		if v, ok := p["connectorStatus"].(string); ok {
			s.mu.Lock()
			st.Status = v
			s.mu.Unlock()
		}
		return map[string]any{}, true
	case "Authorize":
		return map[string]any{"idTokenInfo": map[string]any{"status": "Accepted"}}, true
	case "TransactionEvent":
		evType, _ := p["eventType"].(string)
		s.mu.Lock()
		switch evType {
		case "Started":
			st.TransactionID = int(s.txSeq.Add(1))
			st.Status = "Charging"
		case "Ended":
			st.Status = "Available"
			st.TransactionID = 0
		}
		s.mu.Unlock()
		return map[string]any{"idTokenInfo": map[string]any{"status": "Accepted"}}, true
	default:
		return nil, false
	}
}
