package bacnetip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/gorilla/websocket"

	"protosim/core"
)

// --- APDU Segmentation & Reassembly (ASHRAE 135 Clause 5.4 / 20.1.2) ---

// SplitComplexACKSegments splits a large ComplexACK payload into segmented APDUs.
func SplitComplexACKSegments(invokeID, svc byte, payload []byte, maxSegPayload int) [][]byte {
	if maxSegPayload <= 0 {
		maxSegPayload = 400
	}
	if len(payload) <= maxSegPayload {
		return [][]byte{EncodeComplexACK(invokeID, svc, payload)}
	}
	var segs [][]byte
	seq := byte(0)
	for off := 0; off < len(payload); off += maxSegPayload {
		end := off + maxSegPayload
		more := byte(0x00)
		if end < len(payload) {
			more = 0x04 // More-Follows bit
		} else {
			end = len(payload)
		}
		hdr := []byte{
			PDUComplexACK | 0x08 | more, // segmented-response=1, more-follows
			invokeID,
			seq,
			0x10, // proposed window size = 16
			svc,
		}
		segs = append(segs, append(hdr, payload[off:end]...))
		seq++
	}
	return segs
}

// ReassembleComplexACKSegments merges segmented ComplexACK APDUs back into payload.
func ReassembleComplexACKSegments(segs [][]byte) (invokeID, svc byte, payload []byte, err error) {
	if len(segs) == 0 {
		return 0, 0, nil, errors.New(core.Tr("空分片集合", "Empty segment list"))
	}
	for i, s := range segs {
		if len(s) < 5 || (s[0]&0xF0) != PDUComplexACK || (s[0]&0x08) == 0 {
			return 0, 0, nil, fmt.Errorf(core.Tr("无效 ComplexACK 分片 #%d", "Invalid ComplexACK segment #%d"), i)
		}
		if i == 0 {
			invokeID = s[1]
			svc = s[4]
		}
		if s[2] != byte(i) {
			return 0, 0, nil, fmt.Errorf(core.Tr("分片序号不连续: 期望 %d 实际 %d", "Non-contiguous segment sequence: expected %d got %d"), i, s[2])
		}
		payload = append(payload, s[5:]...)
	}
	return invokeID, svc, payload, nil
}

// EncodeSegmentACK creates an ASHRAE 135 Segment-ACK PDU (0x40).
func EncodeSegmentACK(invokeID, seqNum, windowSize byte, negative, server bool) []byte {
	flags := byte(0)
	if negative {
		flags |= 0x02
	}
	if server {
		flags |= 0x01
	}
	return []byte{PDUSegmentACK | flags, invokeID, seqNum, windowSize}
}

// --- AtomicReadFile / AtomicWriteFile Record Access (choice [1]) ---

// EncodeAtomicReadFileRecord builds a record-access AtomicReadFile payload.
func EncodeAtomicReadFileRecord(instance uint32, startRecord int32, recordCount uint32) []byte {
	var p []byte
	p = AppendAppObjectID(p, ObjectID{Type: ObjFile, Instance: instance})
	p = AppendOpeningTag(p, 1) // recordAccess [1]
	p = AppendAppSigned(p, startRecord)
	p = AppendAppUnsigned(p, uint64(recordCount))
	p = AppendClosingTag(p, 1)
	return p
}

// HandleAtomicReadFileRecord serves record-mode reads by splitting FileContent into lines.
func HandleAtomicReadFileRecord(content string, startRecord int32, recordCount uint32) (eof bool, records []string) {
	lines := splitRecords(content)
	if startRecord < 0 || int(startRecord) >= len(lines) {
		return true, nil
	}
	end := int(startRecord) + int(recordCount)
	if end >= len(lines) {
		end = len(lines)
		eof = true
	}
	return eof, lines[startRecord:end]
}

func splitRecords(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// --- BACnet/SC (Secure Connect, ASHRAE 135 Annex AB over WebSocket/TLS) ---

const (
	SCFuncResult               byte = 0x00
	SCFuncEncapsulatedNPDU     byte = 0x01
	SCFuncAddressResolution    byte = 0x02
	SCFuncAddressResolutionAck byte = 0x03
	SCFuncConnectRequest       byte = 0x06
	SCFuncConnectAccept        byte = 0x07
	SCFuncDisconnectRequest    byte = 0x08
	SCFuncDisconnectAck        byte = 0x09
	SCFuncHeartbeatRequest     byte = 0x0A
	SCFuncHeartbeatAck         byte = 0x0B
)

// SCMessage is a BACnet/SC BVLC-SC frame carried over WSS binary WebSocket messages.
type SCMessage struct {
	Function  byte
	MsgID     uint16
	OrigVAddr []byte // 6-byte VMAC when present
	DestVAddr []byte // 6-byte VMAC when present
	Payload   []byte
}

func EncodeSCMessage(m SCMessage) []byte {
	ctrl := byte(0)
	if len(m.OrigVAddr) == 6 {
		ctrl |= 0x08
	}
	if len(m.DestVAddr) == 6 {
		ctrl |= 0x04
	}
	out := make([]byte, 0, 4+len(m.OrigVAddr)+len(m.DestVAddr)+len(m.Payload))
	out = append(out, m.Function, ctrl, byte(m.MsgID>>8), byte(m.MsgID))
	if len(m.OrigVAddr) == 6 {
		out = append(out, m.OrigVAddr...)
	}
	if len(m.DestVAddr) == 6 {
		out = append(out, m.DestVAddr...)
	}
	return append(out, m.Payload...)
}

func DecodeSCMessage(raw []byte) (SCMessage, error) {
	if len(raw) < 4 {
		return SCMessage{}, errors.New(core.Tr("BVLC-SC 帧过短", "BVLC-SC frame too short"))
	}
	m := SCMessage{Function: raw[0], MsgID: binary.BigEndian.Uint16(raw[2:4])}
	ctrl := raw[1]
	pos := 4
	if ctrl&0x08 != 0 {
		if pos+6 > len(raw) {
			return SCMessage{}, errors.New(core.Tr("OrigVAddr 截断", "OrigVAddr truncated"))
		}
		m.OrigVAddr = append([]byte(nil), raw[pos:pos+6]...)
		pos += 6
	}
	if ctrl&0x04 != 0 {
		if pos+6 > len(raw) {
			return SCMessage{}, errors.New(core.Tr("DestVAddr 截断", "DestVAddr truncated"))
		}
		m.DestVAddr = append([]byte(nil), raw[pos:pos+6]...)
		pos += 6
	}
	m.Payload = append([]byte(nil), raw[pos:]...)
	return m, nil
}

// GenerateSelfSignedTLS generates a self-signed ECDSA TLS config for local BACnet/SC testing.
func GenerateSelfSignedTLS(cn string) (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// NewSCHubHandler handles BACnet/SC WebSocket hub connections (ConnectRequest/Accept, Heartbeat, Encapsulated-NPDU).
func NewSCHubHandler(srv *Server) http.Handler {
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"hub.bsc.bacnet.org"},
		CheckOrigin:  func(r *http.Request) bool { return true },
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			m, derr := DecodeSCMessage(data)
			if derr != nil {
				continue
			}
			switch m.Function {
			case SCFuncConnectRequest:
				ack := EncodeSCMessage(SCMessage{Function: SCFuncConnectAccept, MsgID: m.MsgID, Payload: []byte{0x00, 0x01, 0x05, 0xC4}})
				_ = conn.WriteMessage(websocket.BinaryMessage, ack)
			case SCFuncHeartbeatRequest:
				ack := EncodeSCMessage(SCMessage{Function: SCFuncHeartbeatAck, MsgID: m.MsgID})
				_ = conn.WriteMessage(websocket.BinaryMessage, ack)
			case SCFuncDisconnectRequest:
				ack := EncodeSCMessage(SCMessage{Function: SCFuncDisconnectAck, MsgID: m.MsgID})
				_ = conn.WriteMessage(websocket.BinaryMessage, ack)
				return
			case SCFuncEncapsulatedNPDU:
				if npdu, nerr := DecodeNPDU(m.Payload); nerr == nil && len(npdu.APDU) >= 2 && (npdu.APDU[0]&0xF0) == PDUUnconfirmedRequest && npdu.APDU[1] == USvcWhoIs {
					cfg := srv.GetConfig()
					var p []byte
					p = AppendAppObjectID(p, ObjectID{Type: ObjDevice, Instance: cfg.DeviceID})
					p = AppendAppUnsigned(p, uint64(cfg.MaxAPDU))
					p = AppendAppEnumerated(p, 0) // segmented-both
					p = AppendAppUnsigned(p, uint64(cfg.VendorID))
					respNPDU := EncodeNPDU(false, EncodeUnconfirmedRequest(USvcIAm, p))
					_ = conn.WriteMessage(websocket.BinaryMessage, EncodeSCMessage(SCMessage{Function: SCFuncEncapsulatedNPDU, MsgID: m.MsgID, Payload: respNPDU}))
				}
			}
		}
	})
}
