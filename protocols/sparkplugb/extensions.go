package sparkplugb

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"net"
	"time"
)

// --- DataSet / PropertySet / Template Protobuf Codecs (sparkplug_b.proto lines 76-209) ---

const (
	TypeDataSet     uint32 = 16
	TypeBytes       uint32 = 17
	TypeTemplate    uint32 = 19
	TypePropertySet uint32 = 20
)

type DataSet struct {
	Columns []string
	Types   []uint32
	Rows    [][]string
}

func EncodeDataSet(ds DataSet) []byte {
	var out []byte
	out = putTag(out, 1, 0)
	out = putVarint(out, uint64(len(ds.Columns)))
	for _, col := range ds.Columns {
		out = putBytes(out, 2, []byte(col))
	}
	for _, tp := range ds.Types {
		out = putTag(out, 3, 0)
		out = putVarint(out, uint64(tp))
	}
	for _, row := range ds.Rows {
		var rBuf []byte
		for i, cell := range row {
			var elem []byte
			dt := TypeString
			if i < len(ds.Types) {
				dt = ds.Types[i]
			}
			switch dt {
			case TypeInt32, TypeUInt32:
				var v uint64
				fmt.Sscanf(cell, "%d", &v)
				elem = putTag(elem, 1, 0)
				elem = putVarint(elem, v)
			case TypeFloat:
				var f float64
				fmt.Sscanf(cell, "%f", &f)
				elem = putTag(elem, 3, 5)
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(f)))
				elem = append(elem, b[:]...)
			case TypeDouble:
				var f float64
				fmt.Sscanf(cell, "%f", &f)
				elem = putTag(elem, 4, 1)
				var b [8]byte
				binary.LittleEndian.PutUint64(b[:], math.Float64bits(f))
				elem = append(elem, b[:]...)
			case TypeBoolean:
				v := uint64(0)
				if cell == "true" || cell == "1" {
					v = 1
				}
				elem = putTag(elem, 5, 0)
				elem = putVarint(elem, v)
			default:
				elem = putBytes(elem, 6, []byte(cell))
			}
			rBuf = putBytes(rBuf, 1, elem)
		}
		out = putBytes(out, 4, rBuf)
	}
	return out
}

func EncodePropertySet(props map[string]string) []byte {
	var out []byte
	for k, v := range props {
		out = putBytes(out, 1, []byte(k))
		var pv []byte
		pv = putTag(pv, 1, 0)
		pv = putVarint(pv, uint64(TypeString))
		pv = putBytes(pv, 8, []byte(v))
		out = putBytes(out, 2, pv)
	}
	return out
}

func EncodeTemplate(version, ref string, isDef bool, metrics []Metric) []byte {
	var out []byte
	if version != "" {
		out = putBytes(out, 1, []byte(version))
	}
	for _, m := range metrics {
		out = putBytes(out, 2, encodeMetric(m))
	}
	if ref != "" {
		out = putBytes(out, 4, []byte(ref))
	}
	out = putTag(out, 5, 0)
	if isDef {
		out = putVarint(out, 1)
	} else {
		out = putVarint(out, 0)
	}
	return out
}

// --- NDEATH Will Publisher & MQTT TLS (8883) ---

// PublishNDeath broadcasts a Sparkplug B NDEATH payload matching the current bdSeq.
func (s *Server) PublishNDeath() {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	bd := s.bdSeq.Load()
	now := uint64(time.Now().UnixMilli())
	nd := Payload{
		Timestamp: now,
		Metrics:   []Metric{{Name: "bdSeq", Timestamp: now, DataType: TypeUInt64, Value: fmt.Sprintf("%d", bd)}},
	}
	s.broadcast(fmt.Sprintf("spBv1.0/%s/NDEATH/%s", cfg.GroupID, cfg.EdgeNodeID), EncodePayload(nd), false)
}

// ListenTLS starts an MQTTS (port 8883) TLS listener reusing the embedded Sparkplug B broker.
func (s *Server) ListenTLS(addr string) (net.Listener, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "protosim-spb-mqtts"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	s.tlsLn = ln
	ch := s.stopCh
	s.mu.Unlock()
	s.wg.Add(1)
	go s.acceptLoop(ln, ch)
	return ln, nil
}
