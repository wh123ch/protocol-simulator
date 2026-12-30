package amqp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"time"

	"protosim/core"
)

// AMQP10Header is the OASIS AMQP 1.0 protocol header (AMQP, id=0, 1.0.0).
var AMQP10Header = []byte{'A', 'M', 'Q', 'P', 0x00, 0x01, 0x00, 0x00}

// Performative descriptor codes per OASIS AMQP 1.0 Part 2 §2.7.
const (
	PerfOpen        byte = 0x10
	PerfBegin       byte = 0x11
	PerfAttach      byte = 0x12
	PerfFlow        byte = 0x13
	PerfTransfer    byte = 0x14
	PerfDisposition byte = 0x15
	PerfDetach      byte = 0x16
	PerfEnd         byte = 0x17
	PerfClose       byte = 0x18
)

type unackedMsg struct {
	queue    string
	exchange string
	routing  string
	body     string
}

// GenerateSelfSignedTLS creates an ECDSA self-signed TLS 1.2+ config for AMQPS (5671).
func GenerateSelfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "protosim-amqp"},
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

// ListenTLS starts an AMQPS (port 5671) TLS listener sharing the broker handler.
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

// --- AMQP 1.0 Framing & Minimal Described-List Performative Codec ---

// EncodeAMQP10Frame wraps a described performative list plus optional payload in an 8-byte AMQP 1.0 frame.
func EncodeAMQP10Frame(ch uint16, code byte, fields [][]byte, payload []byte) []byte {
	var listBody []byte
	for _, f := range fields {
		listBody = append(listBody, f...)
	}
	var perf []byte
	perf = append(perf, 0x00, 0x53, code) // descriptor: smallulong
	var lhdr [9]byte
	lhdr[0] = 0xD0 // list32
	binary.BigEndian.PutUint32(lhdr[1:5], uint32(4+len(listBody)))
	binary.BigEndian.PutUint32(lhdr[5:9], uint32(len(fields)))
	perf = append(perf, lhdr[:]...)
	perf = append(perf, listBody...)

	total := 8 + len(perf) + len(payload)
	out := make([]byte, total)
	binary.BigEndian.PutUint32(out[0:4], uint32(total))
	out[4] = 2 // doff = 2 * 4 = 8 bytes
	out[5] = 0 // AMQP frame type
	binary.BigEndian.PutUint16(out[6:8], ch)
	copy(out[8:], perf)
	copy(out[8+len(perf):], payload)
	return out
}

func AMQP10Null() []byte { return []byte{0x40} }
func AMQP10Bool(b bool) []byte {
	if b {
		return []byte{0x41}
	}
	return []byte{0x42}
}
func AMQP10UInt(v uint32) []byte {
	var b [5]byte
	b[0] = 0x70
	binary.BigEndian.PutUint32(b[1:5], v)
	return b[:]
}
func AMQP10Str(s string) []byte { return append([]byte{0xA1, byte(len(s))}, s...) }
func AMQP10Sym(s string) []byte { return append([]byte{0xA3, byte(len(s))}, s...) }

// ReadAMQP10Frame reads a single AMQP 1.0 frame and returns channel, performative code, and raw body.
func ReadAMQP10Frame(r io.Reader) (ch uint16, perfCode byte, body []byte, err error) {
	var hdr [8]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	sz := binary.BigEndian.Uint32(hdr[0:4])
	doff := int(hdr[4]) * 4
	if sz < 8 || doff < 8 || int(sz) < doff || sz > 16*1024*1024 {
		return 0, 0, nil, errors.New(core.Tr("无效 AMQP 1.0 帧头", "Invalid AMQP 1.0 frame header"))
	}
	ch = binary.BigEndian.Uint16(hdr[6:8])
	skip := doff - 8
	if skip > 0 {
		tmp := make([]byte, skip)
		if _, err = io.ReadFull(r, tmp); err != nil {
			return 0, 0, nil, err
		}
	}
	rem := int(sz) - doff
	if rem > 0 {
		body = make([]byte, rem)
		if _, err = io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	if len(body) >= 3 && body[0] == 0x00 && body[1] == 0x53 {
		perfCode = body[2]
	}
	return ch, perfCode, body, nil
}

// serveAMQP10 runs a minimal wire-accurate AMQP 1.0 server exchange
// (open -> begin -> attach -> transfer/disposition(accepted) -> detach -> close).
func (s *Server) serveAMQP10(c net.Conn) {
	if _, err := c.Write(AMQP10Header); err != nil {
		return
	}
	for {
		ch, code, _, err := ReadAMQP10Frame(c)
		if err != nil {
			return
		}
		switch code {
		case PerfOpen:
			_, _ = c.Write(EncodeAMQP10Frame(0, PerfOpen, [][]byte{AMQP10Str("protosim-amqp10")}, nil))
		case PerfBegin:
			_, _ = c.Write(EncodeAMQP10Frame(ch, PerfBegin, [][]byte{AMQP10Null(), AMQP10UInt(0), AMQP10UInt(100), AMQP10UInt(100)}, nil))
		case PerfAttach:
			_, _ = c.Write(EncodeAMQP10Frame(ch, PerfAttach, [][]byte{AMQP10Str("protosim-link"), AMQP10UInt(0), AMQP10Bool(true)}, nil))
		case PerfTransfer:
			// Reply with Disposition(role=receiver, first=0, settled=true, state=accepted(0x24))
			accepted := []byte{0x00, 0x53, 0x24, 0x45} // described list0 Accepted
			_, _ = c.Write(EncodeAMQP10Frame(ch, PerfDisposition, [][]byte{AMQP10Bool(true), AMQP10UInt(0), AMQP10Null(), AMQP10Bool(true), accepted}, nil))
		case PerfDetach:
			_, _ = c.Write(EncodeAMQP10Frame(ch, PerfDetach, [][]byte{AMQP10UInt(0), AMQP10Bool(true)}, nil))
		case PerfEnd:
			_, _ = c.Write(EncodeAMQP10Frame(ch, PerfEnd, nil, nil))
		case PerfClose:
			_, _ = c.Write(EncodeAMQP10Frame(0, PerfClose, nil, nil))
			return
		}
	}
}

// --- Client ACK/NACK/Get/Confirm helpers ---

func (c *Client) BasicAck(deliveryTag uint64, multiple bool) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	var args [9]byte
	binary.BigEndian.PutUint64(args[0:8], deliveryTag)
	if multiple {
		args[8] = 1
	}
	return writeFrame(conn, FrameMethod, 1, putMethod(60, 80, args[:]))
}

func (c *Client) BasicReject(deliveryTag uint64, requeue bool) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	var args [9]byte
	binary.BigEndian.PutUint64(args[0:8], deliveryTag)
	if requeue {
		args[8] = 1
	}
	return writeFrame(conn, FrameMethod, 1, putMethod(60, 90, args[:]))
}

func (c *Client) BasicNack(deliveryTag uint64, multiple, requeue bool) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	var args [9]byte
	binary.BigEndian.PutUint64(args[0:8], deliveryTag)
	var flags byte
	if multiple {
		flags |= 0x01
	}
	if requeue {
		flags |= 0x02
	}
	args[8] = flags
	return writeFrame(conn, FrameMethod, 1, putMethod(60, 120, args[:]))
}

func (c *Client) BasicGet(queue string, noAck bool) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	args := append([]byte{0, 0}, putShortStr(nil, queue)...)
	if noAck {
		args = append(args, 1)
	} else {
		args = append(args, 0)
	}
	return writeFrame(conn, FrameMethod, 1, putMethod(60, 70, args))
}

func (c *Client) ConfirmSelect() error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	return writeFrame(conn, FrameMethod, 1, putMethod(85, 10, []byte{0}))
}
