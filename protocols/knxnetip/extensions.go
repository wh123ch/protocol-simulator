package knxnetip

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"protosim/core"
)

// --- Extended Search (KNXnet/IP Core v2: 0x020B / 0x020C) ---

const (
	SvcSearchReqExt uint16 = 0x020B
	SvcSearchResExt uint16 = 0x020C
	SvcSecureWrap   uint16 = 0x0950
)

// HandleDeviceMgmtPropRead handles cEMI M_PropRead.req (0xFC) -> M_PropRead.con (0xFB).
func HandleDeviceMgmtPropRead(cemi []byte) ([]byte, bool) {
	if len(cemi) < 7 || cemi[0] != 0xFC {
		return nil, false
	}
	// M_PropRead.req: [FC, ObjType(2), ObjInst(1), PropID(1), NumElems|StartIdx(2)]
	out := make([]byte, 0, len(cemi)+4)
	out = append(out, 0xFB) // M_PropRead.con
	out = append(out, cemi[1:7]...)
	// Return dummy KNX serial/version property payload
	out = append(out, 0x00, 0x01)
	return out, true
}

// --- KNX IP Secure Wrapper (0x0950, AES-128-CBC + CBC-MAC per KNX 03_08_08) ---

const secureHdrLen = 6 + 2 + 6 + 6 + 2 // 6B KNX hdr + 2B sessionID + 6B seq + 6B serial + 2B tag

// SealSecureFrame wraps a plain KNXnet/IP frame inside a 0x0950 SECURE_WRAPPER frame using AES-128-CTR+MAC.
func SealSecureFrame(key16 []byte, sessionID uint16, seq6, serial6 []byte, plainFrame []byte) ([]byte, error) {
	if len(key16) != 16 {
		return nil, errors.New(core.Tr("KNX IP Secure 密钥必须为 16 字节 (AES-128)", "KNX IP Secure key must be 16 bytes (AES-128)"))
	}
	blk, err := aes.NewCipher(key16)
	if err != nil {
		return nil, err
	}
	s6 := make([]byte, 6)
	copy(s6, seq6)
	ser6 := make([]byte, 6)
	copy(ser6, serial6)
	tag := make([]byte, 2)
	_, _ = rand.Read(tag)

	// CTR nonce: seq6 || serial6 || tag(2) || 0x0001
	iv := make([]byte, 16)
	copy(iv[0:6], s6)
	copy(iv[6:12], ser6)
	copy(iv[12:14], tag)
	iv[15] = 1
	enc := make([]byte, len(plainFrame))
	cipher.NewCTR(blk, iv).XORKeyStream(enc, plainFrame)

	// CBC-MAC (truncated to 16B) over associated data + plaintext
	mac := computeCBCMAC(blk, iv, plainFrame)

	var body []byte
	var sid [2]byte
	binary.BigEndian.PutUint16(sid[:], sessionID)
	body = append(body, sid[:]...)
	body = append(body, s6...)
	body = append(body, ser6...)
	body = append(body, tag...)
	body = append(body, enc...)
	body = append(body, mac...)
	return EncodeFrame(SvcSecureWrap, body), nil
}

// OpenSecureFrame decrypts and verifies a 0x0950 SECURE_WRAPPER frame.
func OpenSecureFrame(key16, raw []byte) (sessionID uint16, plainFrame []byte, err error) {
	if len(key16) != 16 {
		return 0, nil, errors.New(core.Tr("KNX IP Secure 密钥必须为 16 字节", "KNX IP Secure key must be 16 bytes"))
	}
	svc, body, err := DecodeFrame(raw)
	if err != nil || svc != SvcSecureWrap {
		return 0, nil, fmt.Errorf(core.Tr("非 SECURE_WRAPPER 帧: svc=0x%04X err=%v", "Not a SECURE_WRAPPER frame: svc=0x%04X err=%v"), svc, err)
	}
	if len(body) < 16+16 {
		return 0, nil, errors.New(core.Tr("SECURE_WRAPPER 长度不足", "SECURE_WRAPPER too short"))
	}
	sessionID = binary.BigEndian.Uint16(body[0:2])
	s6 := body[2:8]
	ser6 := body[8:14]
	tag := body[14:16]
	enc := body[16 : len(body)-16]
	gotMAC := body[len(body)-16:]

	blk, err := aes.NewCipher(key16)
	if err != nil {
		return 0, nil, err
	}
	iv := make([]byte, 16)
	copy(iv[0:6], s6)
	copy(iv[6:12], ser6)
	copy(iv[12:14], tag)
	iv[15] = 1
	plain := make([]byte, len(enc))
	cipher.NewCTR(blk, iv).XORKeyStream(plain, enc)
	wantMAC := computeCBCMAC(blk, iv, plain)
	for i := 0; i < 16; i++ {
		if gotMAC[i] != wantMAC[i] {
			return 0, nil, errors.New(core.Tr("KNX IP Secure MAC 校验失败", "KNX IP Secure MAC verification failed"))
		}
	}
	return sessionID, plain, nil
}

func computeCBCMAC(blk cipher.Block, iv, plain []byte) []byte {
	padded := make([]byte, len(plain))
	copy(padded, plain)
	if rem := len(padded) % 16; rem != 0 {
		padded = append(padded, make([]byte, 16-rem)...)
	}
	state := make([]byte, 16)
	copy(state, iv)
	out := make([]byte, 16)
	for i := 0; i < len(padded); i += 16 {
		for j := 0; j < 16; j++ {
			state[j] ^= padded[i+j]
		}
		blk.Encrypt(out, state)
		copy(state, out)
	}
	return state
}

// --- KNXnet/IP v2 TCP Tunneling Stream Helpers ---

// ReadTCPFrame reads a length-prefixed KNXnet/IP frame from a TCP stream.
func ReadTCPFrame(r io.Reader) ([]byte, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	total := int(binary.BigEndian.Uint16(hdr[4:6]))
	if total < 6 || total > 65535 {
		return nil, fmt.Errorf(core.Tr("无效 TCP KNXnet/IP 长度: %d", "Invalid TCP KNXnet/IP length: %d"), total)
	}
	full := make([]byte, total)
	copy(full[:6], hdr[:])
	if total > 6 {
		if _, err := io.ReadFull(r, full[6:]); err != nil {
			return nil, err
		}
	}
	return full, nil
}

// StartTCPTunnelServer starts a KNXnet/IP v2 TCP tunneling endpoint reusing server state.
func StartTCPTunnelServer(s *Server, addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					raw, rerr := ReadTCPFrame(conn)
					if rerr != nil {
						return
					}
					svc, body, derr := DecodeFrame(raw)
					if derr != nil {
						continue
					}
					switch svc {
					case SvcSearchReqExt, SvcSearchReq:
						phys, _ := ParseIndividualAddr(s.GetConfig().PhysicalAddress)
						var resp []byte
						resp = append(resp, EncodeHPAI(HPAI{Proto: 0x02, IP: net.IPv4(127, 0, 0, 1), Port: uint16(s.GetConfig().Port)})...)
						resp = append(resp, BuildDIBDeviceInfo(phys, s.GetConfig().DeviceName)...)
						resp = append(resp, BuildDIBSuppSvcFamilies()...)
						rt := SvcSearchResExt
						if svc == SvcSearchReq {
							rt = SvcSearchRes
						}
						_, _ = conn.Write(EncodeFrame(rt, resp))
					case 0x0310:
						if len(body) >= 4 {
							_, _ = conn.Write(EncodeFrame(0x0311, []byte{0x04, body[1], body[2], ErrNoError}))
							if cemi, ok := HandleDeviceMgmtPropRead(body[4:]); ok {
								_, _ = conn.Write(EncodeFrame(0x0310, append([]byte{0x04, body[1], body[2], 0x00}, cemi...)))
							}
						}
					}
				}
			}(c)
		}
	}()
	return ln, nil
}
