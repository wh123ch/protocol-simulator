package dlmscosem

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"protosim/core"
)

// --- HDLC-over-TCP Framing (IEC 62056-46, Flag 0x7E + CRC-16/X-25 0x8408) ---

const (
	HDLCFlag byte = 0x7E
	HDLCSNRM byte = 0x93
	HDLCUA   byte = 0x73
	HDLCDISC byte = 0x53
)

// HDLCCRC16 computes standard PPP/HDLC CRC-16/X-25 (init 0xFFFF, reflected poly 0x8408, final ^0xFFFF).
func HDLCCRC16(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// EncodeHDLC wraps an LLC+APDU payload (or SNRM/UA/DISC control frame) into an IEC 62056-46 HDLC frame.
func EncodeHDLC(dstAddr, srcAddr, ctrl byte, payload []byte) []byte {
	// Format type 3 (0xA0) + length (11 bits)
	innerLen := 2 + 1 + 1 + 1 + 2 + len(payload) + 2 // fmt+dst+src+ctrl+HCS+payload+FCS
	fmtHi := byte(0xA0 | ((innerLen >> 8) & 0x07))
	fmtLo := byte(innerLen & 0xFF)
	hdr := []byte{fmtHi, fmtLo, dstAddr, srcAddr, ctrl}
	hcs := HDLCCRC16(hdr)
	frame := append(hdr, byte(hcs), byte(hcs>>8))
	if len(payload) > 0 {
		frame = append(frame, payload...)
		fcs := HDLCCRC16(frame)
		frame = append(frame, byte(fcs), byte(fcs>>8))
	}
	out := make([]byte, 0, len(frame)+2)
	out = append(out, HDLCFlag)
	out = append(out, frame...)
	out = append(out, HDLCFlag)
	return out
}

// DecodeHDLC validates flags, HCS, and FCS and returns addresses, control byte, and payload.
func DecodeHDLC(raw []byte) (dst, src, ctrl byte, payload []byte, err error) {
	if len(raw) < 9 || raw[0] != HDLCFlag || raw[len(raw)-1] != HDLCFlag {
		return 0, 0, 0, nil, errors.New(core.Tr("HDLC 定界符 0x7E 无效", "Invalid HDLC delimiter 0x7E"))
	}
	inner := raw[1 : len(raw)-1]
	if inner[0]&0xF0 != 0xA0 {
		return 0, 0, 0, nil, errors.New(core.Tr("非 HDLC Format Type 3", "Not HDLC Format Type 3"))
	}
	gotHCS := uint16(inner[5]) | uint16(inner[6])<<8
	if gotHCS != HDLCCRC16(inner[:5]) {
		return 0, 0, 0, nil, errors.New(core.Tr("HDLC HCS 校验失败", "HDLC HCS checksum failed"))
	}
	dst, src, ctrl = inner[2], inner[3], inner[4]
	if len(inner) > 7 {
		if len(inner) < 9 {
			return 0, 0, 0, nil, errors.New(core.Tr("HDLC FCS 截断", "HDLC FCS truncated"))
		}
		gotFCS := uint16(inner[len(inner)-2]) | uint16(inner[len(inner)-1])<<8
		if gotFCS != HDLCCRC16(inner[:len(inner)-2]) {
			return 0, 0, 0, nil, errors.New(core.Tr("HDLC FCS 校验失败", "HDLC FCS checksum failed"))
		}
		payload = append([]byte(nil), inner[7:len(inner)-2]...)
	}
	return dst, src, ctrl, payload, nil
}

// --- xDLMS Block Transfer & GET-With-List (IEC 62056-53) ---

const (
	TagGloGetRequest  byte = 0xC8
	TagGloGetResponse byte = 0xCC
)

// BuildGetResponseBlocks splits a large COSEM encoded value into xDLMS GET-Response-With-Datablock (0xC4 0x02) frames.
func BuildGetResponseBlocks(invokeID byte, fullData []byte, blockSize int) [][]byte {
	if blockSize <= 0 {
		blockSize = 128
	}
	var out [][]byte
	blk := uint32(1)
	for off := 0; off < len(fullData); off += blockSize {
		end := off + blockSize
		last := byte(0)
		if end >= len(fullData) {
			end = len(fullData)
			last = 1
		}
		chunk := fullData[off:end]
		pdu := make([]byte, 0, 10+len(chunk))
		pdu = append(pdu, TagGetResponse, 0x02, invokeID, last)
		var bn [4]byte
		binary.BigEndian.PutUint32(bn[:], blk)
		pdu = append(pdu, bn[:]...)
		pdu = append(pdu, 0x00) // raw-data choice
		pdu = append(pdu, byte(len(chunk)))
		pdu = append(pdu, chunk...)
		out = append(out, pdu)
		blk++
	}
	return out
}

// BuildGetRequestNext builds a GET-Request-Next (0xC0 0x02) APDU.
func BuildGetRequestNext(invokeID byte, blockNum uint32) []byte {
	var bn [4]byte
	binary.BigEndian.PutUint32(bn[:], blockNum)
	return append([]byte{TagGetRequest, 0x02, invokeID}, bn[:]...)
}

// BuildGetRequestWithList encodes multiple (classID, OBIS, attr) descriptors into 0xC0 0x03.
type AttrDescriptor struct {
	ClassID uint16
	OBIS    string
	Attr    byte
}

func BuildGetRequestWithList(invokeID byte, items []AttrDescriptor) ([]byte, error) {
	out := []byte{TagGetRequest, 0x03, invokeID, byte(len(items))}
	for _, it := range items {
		ob, err := ParseOBIS(it.OBIS)
		if err != nil {
			return nil, err
		}
		out = append(out, byte(it.ClassID>>8), byte(it.ClassID))
		out = append(out, ob[:]...)
		out = append(out, it.Attr, 0x00)
	}
	return out, nil
}

// HandleGetWithList resolves a GET-Request-With-List (0xC0 0x03) against Server objects.
func (s *Server) HandleGetWithList(p []byte) []byte {
	if len(p) < 4 || p[1] != 0x03 {
		return []byte{TagGetResponse, 0x03, 0, 0}
	}
	invoke := p[2]
	cnt := int(p[3])
	pos := 4
	out := []byte{TagGetResponse, 0x03, invoke, byte(cnt)}
	for i := 0; i < cnt && pos+10 <= len(p); i++ {
		var ob [6]byte
		copy(ob[:], p[pos+2:pos+8])
		obis := FormatOBIS(ob)
		s.mu.RLock()
		o, ok := s.objects[obis]
		var cp COSEMObject
		if ok {
			cp = *o
		}
		s.mu.RUnlock()
		if !ok {
			out = append(out, 0x01, ResObjectUndefined)
		} else {
			enc, _ := EncodeCOSEMData(cp.Value)
			out = append(out, 0x00)
			out = append(out, enc...)
		}
		pos += 10
	}
	return out
}

// --- HLS-GMAC / AES-128-GCM Ciphering (IEC 62056-53 Suite 0) ---

const SecCtrlEncAuth byte = 0x30

// CipherAPDU encrypts & authenticates a plain xDLMS APDU using AES-128-GCM (glo-GetRequest 0xC8 / glo-GetResponse 0xCC).
func CipherAPDU(tag byte, key16, sysTitle8 []byte, invCounter uint32, plain []byte) ([]byte, error) {
	if len(key16) != 16 || len(sysTitle8) != 8 {
		return nil, errors.New(core.Tr("AES-128-GCM 密钥需 16B，SystemTitle 需 8B", "AES-128-GCM key must be 16B and SystemTitle 8B"))
	}
	blk, err := aes.NewCipher(key16)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithTagSize(blk, 12) // DLMS uses 12-byte GCM tag
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce[0:8], sysTitle8)
	binary.BigEndian.PutUint32(nonce[8:12], invCounter)
	aad := []byte{SecCtrlEncAuth} // simplified AAD
	sealed := gcm.Seal(nil, nonce, plain, aad)

	body := make([]byte, 0, 5+len(sealed))
	body = append(body, SecCtrlEncAuth)
	body = append(body, nonce[8:12]...)
	body = append(body, sealed...)
	return append([]byte{tag, byte(len(body))}, body...), nil
}

// DecipherAPDU verifies & decrypts a glo-* AES-128-GCM ciphered APDU.
func DecipherAPDU(key16, sysTitle8, raw []byte) (byte, []byte, error) {
	if len(raw) < 2+5+12 {
		return 0, nil, errors.New(core.Tr("密文 APDU 过短", "Ciphered APDU too short"))
	}
	tag := raw[0]
	ln := int(raw[1])
	if 2+ln > len(raw) {
		return 0, nil, fmt.Errorf(core.Tr("密文长度越界: %d", "Ciphertext length out of bounds: %d"), ln)
	}
	body := raw[2 : 2+ln]
	blk, err := aes.NewCipher(key16)
	if err != nil {
		return 0, nil, err
	}
	gcm, err := cipher.NewGCMWithTagSize(blk, 12)
	if err != nil {
		return 0, nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce[0:8], sysTitle8)
	copy(nonce[8:12], body[1:5])
	plain, err := gcm.Open(nil, nonce, body[5:], []byte{body[0]})
	if err != nil {
		return 0, nil, err
	}
	return tag, plain, nil
}
