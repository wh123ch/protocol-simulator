package hartip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"time"
)

const MsgIDReadAuditLog byte = 0x05

// GenerateSelfSignedTLS creates an ECDSA self-signed TLS config for HART-IP v2 TCP/TLS.
func GenerateSelfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "protosim-hartip"},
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

// ListenTLS starts a HART-IP v2 TLS listener reusing Server.serveTCP.
func (s *Server) ListenTLS(addr string) (net.Listener, error) {
	tlsCfg, err := GenerateSelfSignedTLS()
	if err != nil {
		return nil, err
	}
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

// BuildBurstPublish builds a HART-IP Publish Notification (MsgType=0x02) carrying CMD 3 dynamic vars.
func (s *Server) BuildBurstPublish(seq uint16) []byte {
	respData := s.execHARTCmd(3, nil)
	hp := EncodeHARTPDU(HARTPDU{Delimiter: 0x06, Addr: []byte{0x00}, Command: 3, Data: respData})
	return EncodeFrame(Frame{Version: Version1, MsgType: MsgTypePublish, MsgID: MsgIDPassThrough, Status: StatusOK, SeqNum: seq, Payload: hp})
}

// ExecExtendedCommand implements HART CMD 11, 15, 19, 35.
func (s *Server) ExecExtendedCommand(cmd byte, req []byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execExtendedCommandLocked(cmd, req)
}

func (s *Server) execExtendedCommandLocked(cmd byte, req []byte) ([]byte, bool) {
	c := &s.cfg
	hdr := func(rc byte) []byte { return []byte{rc, 0x00} }
	switch cmd {
	case 11: // Read Unique Identifier Associated with Tag
		if len(req) >= 6 && UnpackASCII(req[:6]) != c.Tag {
			return hdr(16), true
		}
		d := append(hdr(0), 0xFE, c.ManufacturerID, c.DeviceType, 5, 7, 1, 1, 1, 0,
			byte(c.DeviceID>>16), byte(c.DeviceID>>8), byte(c.DeviceID))
		return d, true
	case 15: // Read Device Information
		d := append(hdr(0), 0, 0, c.PVUnit)
		d = putFloat32(d, c.UpperRange)
		d = putFloat32(d, c.LowerRange)
		d = putFloat32(d, 1.0) // damping
		return append(d, 0, 0, c.PollingAddr), true
	case 19: // Write Final Assembly Number
		if c.WriteProtect {
			return hdr(7), true
		}
		if len(req) < 3 {
			return hdr(5), true
		}
		c.FinalAssembly = uint32(req[0])<<16 | uint32(req[1])<<8 | uint32(req[2])
		return append(hdr(0), req[:3]...), true
	case 35: // Write PV Range Values
		if c.WriteProtect {
			return hdr(7), true
		}
		if len(req) < 9 {
			return hdr(5), true
		}
		c.PVUnit = req[0]
		c.UpperRange = getFloat32(req[1:5])
		c.LowerRange = getFloat32(req[5:9])
		return append(hdr(0), req[:9]...), true
	default:
		return nil, false
	}
}

// BuildAuditLogResponse encodes a HART-IP v2 Read Audit Log (MsgID=0x05) payload.
func BuildAuditLogResponse(seq uint16, sessions uint64) Frame {
	var p [16]byte
	binary.BigEndian.PutUint64(p[0:8], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint64(p[8:16], sessions)
	return Frame{Version: Version1, MsgType: MsgTypeResponse, MsgID: MsgIDReadAuditLog, Status: StatusOK, SeqNum: seq, Payload: p[:]}
}
