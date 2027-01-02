package osdp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

const scEOMMarker byte = 0x80

// SecureChannel implements SIA OSDP v2.2 AES-128 Secure Channel state & framing,
// matching osdp_sc.c.ref and osdp_phy.c.ref.
type SecureChannel struct {
	Active   bool
	UseSCBKD bool
	SCBK     [16]byte
	SEnc     [16]byte
	SMac1    [16]byte
	SMac2    [16]byte
	RMac     [16]byte
	CMac     [16]byte
	RndA     [8]byte
	RndB     [8]byte
	CUID     [8]byte
	CPCrypt  [16]byte
	PDCrypt  [16]byte
	Step     uint8 // 0=none, 1=CHLNG, 2=CCRYPT, 3=SCRYPT, 4=RMAC_I
}

// ComputeCUID builds the 8-byte client UID from PDIDConfig.
// Note: matches libosdp osdp_sc.c.ref field order (vendor[0..1], model, version, serial[0..3]),
// keeping single-byte Version directly so edits are visible in CCRYPT.
func ComputeCUID(id PDIDConfig) [8]byte {
	var uid [8]byte
	uid[0] = byte(id.VendorCode)
	uid[1] = byte(id.VendorCode >> 8)
	uid[2] = id.Model
	uid[3] = id.Version
	uid[4] = byte(id.SerialNumber)
	uid[5] = byte(id.SerialNumber >> 8)
	uid[6] = byte(id.SerialNumber >> 16)
	uid[7] = byte(id.SerialNumber >> 24)
	return uid
}

// DeriveSCBK derives a per-PD SCBK from a 16-byte master key and 8-byte cUID:
// AES-128-ECB(masterKey, cUID[0..7] || ~cUID[0..7]).
func DeriveSCBK(masterKey [16]byte, cuid [8]byte) [16]byte {
	var block [16]byte
	copy(block[0:8], cuid[:])
	for i := 0; i < 8; i++ {
		block[8+i] = ^cuid[i]
	}
	aesECBEncrypt(masterKey[:], block[:])
	return block
}

func aesECBEncrypt(key, data []byte) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	for off := 0; off+16 <= len(data); off += 16 {
		blk.Encrypt(data[off:off+16], data[off:off+16])
	}
}

func aesCBCEncrypt(key, iv, data []byte) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(data, data)
}

func aesCBCDecrypt(key, iv, data []byte) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(data, data)
}

func invertBlock(src [16]byte) []byte {
	iv := make([]byte, 16)
	for i := 0; i < 16; i++ {
		iv[i] = ^src[i]
	}
	return iv
}

func fillRand8(dst *[8]byte) {
	if _, err := rand.Read(dst[:]); err != nil {
		for i := range dst {
			dst[i] = byte(0xA5 + i)
		}
	}
}

func (sc *SecureChannel) ResetSession() {
	sc.Active = false
	sc.Step = 0
	clear(sc.SEnc[:])
	clear(sc.SMac1[:])
	clear(sc.SMac2[:])
	clear(sc.RMac[:])
	clear(sc.CMac[:])
	clear(sc.RndB[:])
	clear(sc.CPCrypt[:])
	clear(sc.PDCrypt[:])
}

func (sc *SecureChannel) activeKey() [16]byte {
	if sc.UseSCBKD {
		return SCBKDefault()
	}
	return sc.SCBK
}

// DeriveSessionKeys derives S-ENC, S-MAC1, and S-MAC2 from key and RndA[0..5].
func (sc *SecureChannel) DeriveSessionKeys() {
	key := sc.activeKey()
	sc.SEnc = [16]byte{0x01, 0x82}
	sc.SMac1 = [16]byte{0x01, 0x01}
	sc.SMac2 = [16]byte{0x01, 0x02}
	copy(sc.SEnc[2:8], sc.RndA[0:6])
	copy(sc.SMac1[2:8], sc.RndA[0:6])
	copy(sc.SMac2[2:8], sc.RndA[0:6])
	aesECBEncrypt(key[:], sc.SEnc[:])
	aesECBEncrypt(key[:], sc.SMac1[:])
	aesECBEncrypt(key[:], sc.SMac2[:])
}

func (sc *SecureChannel) computePDCryptogram() [16]byte {
	var out [16]byte
	copy(out[0:8], sc.RndA[:])
	copy(out[8:16], sc.RndB[:])
	aesECBEncrypt(sc.SEnc[:], out[:])
	return out
}

func (sc *SecureChannel) computeCPCryptogram() [16]byte {
	var out [16]byte
	copy(out[0:8], sc.RndB[:])
	copy(out[8:16], sc.RndA[:])
	aesECBEncrypt(sc.SEnc[:], out[:])
	return out
}

func (sc *SecureChannel) computeRMACI() [16]byte {
	var out [16]byte
	copy(out[:], sc.CPCrypt[:])
	aesECBEncrypt(sc.SMac1[:], out[:])
	aesECBEncrypt(sc.SMac2[:], out[:])
	return out
}

// --- Handshake helpers ---

// CPBeginCHLNG initializes a new SC handshake on the CP side and returns the 8-byte RND.A.
func (sc *SecureChannel) CPBeginCHLNG(useSCBKD bool, scbk [16]byte, customRndA *[8]byte) []byte {
	sc.ResetSession()
	sc.UseSCBKD = useSCBKD
	sc.SCBK = scbk
	if customRndA != nil {
		sc.RndA = *customRndA
	} else {
		fillRand8(&sc.RndA)
	}
	sc.Step = 1
	out := make([]byte, 8)
	copy(out, sc.RndA[:])
	return out
}

// PDHandleCHLNG processes RND.A on the PD side and returns the 32-byte CCRYPT payload.
func (sc *SecureChannel) PDHandleCHLNG(rndA []byte, cuid [8]byte, useSCBKD bool, scbk [16]byte, customRndB *[8]byte) ([]byte, error) {
	if len(rndA) != 8 {
		return nil, errors.New("CHLNG payload must be 8 bytes")
	}
	sc.ResetSession()
	sc.UseSCBKD = useSCBKD
	sc.SCBK = scbk
	sc.CUID = cuid
	copy(sc.RndA[:], rndA)
	if customRndB != nil {
		sc.RndB = *customRndB
	} else {
		fillRand8(&sc.RndB)
	}
	sc.DeriveSessionKeys()
	sc.PDCrypt = sc.computePDCryptogram()
	sc.Step = 2

	out := make([]byte, 32)
	copy(out[0:8], sc.CUID[:])
	copy(out[8:16], sc.RndB[:])
	copy(out[16:32], sc.PDCrypt[:])
	return out, nil
}

// CPHandleCCRYPT validates CCRYPT (32B) and returns the 16-byte SCRYPT payload (server cryptogram).
func (sc *SecureChannel) CPHandleCCRYPT(data []byte) ([]byte, error) {
	if sc.Step != 1 {
		return nil, errors.New("unexpected CCRYPT out of order")
	}
	if len(data) != 32 {
		return nil, errors.New("CCRYPT payload must be 32 bytes")
	}
	copy(sc.CUID[:], data[0:8])
	copy(sc.RndB[:], data[8:16])
	copy(sc.PDCrypt[:], data[16:32])
	sc.DeriveSessionKeys()
	exp := sc.computePDCryptogram()
	if subtle.ConstantTimeCompare(sc.PDCrypt[:], exp[:]) != 1 {
		sc.ResetSession()
		return nil, errors.New("PD client cryptogram mismatch (wrong SCBK/SCBK-D)")
	}
	sc.CPCrypt = sc.computeCPCryptogram()
	sc.Step = 3
	out := make([]byte, 16)
	copy(out, sc.CPCrypt[:])
	return out, nil
}

// PDHandleSCRYPT validates SCRYPT (16B), activates SC, and returns the 16-byte RMAC_I payload.
func (sc *SecureChannel) PDHandleSCRYPT(data []byte) ([]byte, error) {
	if sc.Step != 2 {
		return nil, errors.New("unexpected SCRYPT out of order")
	}
	if len(data) != 16 {
		return nil, errors.New("SCRYPT payload must be 16 bytes")
	}
	copy(sc.CPCrypt[:], data)
	exp := sc.computeCPCryptogram()
	if subtle.ConstantTimeCompare(sc.CPCrypt[:], exp[:]) != 1 {
		sc.ResetSession()
		return nil, errors.New("CP server cryptogram mismatch")
	}
	sc.RMac = sc.computeRMACI()
	clear(sc.CMac[:])
	sc.Active = true
	sc.Step = 4
	out := make([]byte, 16)
	copy(out, sc.RMac[:])
	return out, nil
}

// CPHandleRMACI validates RMAC_I (16B) and activates SC on the CP side.
func (sc *SecureChannel) CPHandleRMACI(data []byte) error {
	if sc.Step != 3 {
		return errors.New("unexpected RMAC_I out of order")
	}
	if len(data) != 16 {
		return errors.New("RMAC_I payload must be 16 bytes")
	}
	exp := sc.computeRMACI()
	if subtle.ConstantTimeCompare(data, exp[:]) != 1 {
		sc.ResetSession()
		return errors.New("RMAC_I mismatch")
	}
	sc.RMac = exp
	clear(sc.CMac[:])
	sc.Active = true
	sc.Step = 4
	return nil
}

// ComputeMAC computes OSDP chained CBC-MAC (S-MAC1 for B[1..N-1], S-MAC2 for B[N])
// and updates sc.CMac (when isCmd=true) or sc.RMac (when isCmd=false).
// Note: initial IV is sc.RMac (when isCmd=true) or sc.CMac (when isCmd=false).
func (sc *SecureChannel) ComputeMAC(isCmd bool, body []byte) [16]byte {
	var iv [16]byte
	if isCmd {
		iv = sc.RMac
	} else {
		iv = sc.CMac
	}
	fullBlocks := len(body) / 16
	rem := len(body) % 16
	n := fullBlocks
	if rem != 0 || n == 0 {
		n = fullBlocks + 1
	}
	var block [16]byte
	off := 0
	for i := 0; i < n-1; i++ {
		copy(block[:], body[off:off+16])
		for j := 0; j < 16; j++ {
			block[j] ^= iv[j]
		}
		aesECBEncrypt(sc.SMac1[:], block[:])
		iv = block
		off += 16
	}
	clear(block[:])
	if rem == 0 && fullBlocks > 0 {
		copy(block[:], body[off:off+16])
	} else {
		copy(block[:], body[off:off+rem])
		block[rem] = scEOMMarker
	}
	for j := 0; j < 16; j++ {
		block[j] ^= iv[j]
	}
	aesECBEncrypt(sc.SMac2[:], block[:])
	if isCmd {
		sc.CMac = block
	} else {
		sc.RMac = block
	}
	return block
}

// EncryptData pads plaintext with 0x80 + zeros to a 16-byte boundary and
// encrypts using AES-128-CBC with S-ENC and bit-inverted peer MAC as IV.
func (sc *SecureChannel) EncryptData(isCmd bool, plaintext []byte) []byte {
	padLen := ((len(plaintext) + 1) + 15) & ^15
	buf := make([]byte, padLen)
	copy(buf, plaintext)
	buf[len(plaintext)] = scEOMMarker
	var mac [16]byte
	if isCmd {
		mac = sc.RMac
	} else {
		mac = sc.CMac
	}
	aesCBCEncrypt(sc.SEnc[:], invertBlock(mac), buf)
	return buf
}

// DecryptData decrypts a 16-byte-aligned ciphertext with AES-128-CBC using S-ENC
// and bit-inverted peer MAC as IV, then strips 0x00* and trailing 0x80 marker.
func (sc *SecureChannel) DecryptData(isCmd bool, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if len(ciphertext)%16 != 0 {
		return nil, fmt.Errorf("ciphertext length %d is not multiple of 16", len(ciphertext))
	}
	buf := make([]byte, len(ciphertext))
	copy(buf, ciphertext)
	var mac [16]byte
	if isCmd {
		mac = sc.RMac
	} else {
		mac = sc.CMac
	}
	aesCBCDecrypt(sc.SEnc[:], invertBlock(mac), buf)
	idx := len(buf) - 1
	for idx > 0 && buf[idx] == 0x00 {
		idx--
	}
	if buf[idx] != scEOMMarker {
		return nil, errors.New("missing 0x80 EOM padding marker after decrypt")
	}
	return buf[:idx], nil
}

// WrapPacket builds, optionally encrypts (SCS_17/18), MACs (SCS_15..18), and
// checksums/CRCs an active Secure Channel packet.
func (sc *SecureChannel) WrapPacket(hasMark, isReply bool, addr, sqn byte, useCRC bool, msgID byte, plaintext []byte) ([]byte, error) {
	if !sc.Active {
		return nil, errors.New("secure channel is not active")
	}
	isCmd := !isReply
	var scs byte
	var wirePayload []byte
	if len(plaintext) > 0 {
		if isCmd {
			scs = SCS17
		} else {
			scs = SCS18
		}
		wirePayload = sc.EncryptData(isCmd, plaintext)
	} else {
		if isCmd {
			scs = SCS15
		} else {
			scs = SCS16
		}
	}
	chkLen := 1
	if useCRC {
		chkLen = 2
	}
	totalLen := 5 + 2 + 1 + len(wirePayload) + 4 + chkLen
	if totalLen > MaxPacketLen {
		return nil, fmt.Errorf("OSDP SC packet length %d exceeds %d", totalLen, MaxPacketLen)
	}
	prefix := 0
	if hasMark {
		prefix = 1
	}
	out := make([]byte, prefix+totalLen)
	pos := 0
	if hasMark {
		out[pos] = PacketMark
		pos++
	}
	somPos := pos
	out[pos] = PacketSOM
	pos++
	a := addr & AddrMask
	if isReply {
		a |= AddrReplyFlag
	}
	out[pos] = a
	pos++
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(totalLen))
	pos += 2
	ctrl := (sqn & CtrlSQNMask) | CtrlSCBFlag
	if useCRC {
		ctrl |= CtrlCRCFlag
	}
	out[pos] = ctrl
	pos++
	out[pos] = 2 // SCB len
	out[pos+1] = scs
	pos += 2
	out[pos] = msgID
	pos++
	copy(out[pos:], wirePayload)
	pos += len(wirePayload)

	// Compute MAC over SOM..end of payload (with finalized LEN including MAC+CHK).
	fullMAC := sc.ComputeMAC(isCmd, out[somPos:pos])
	copy(out[pos:pos+4], fullMAC[0:4])
	pos += 4

	if useCRC {
		crc := CRC16OSDP(out[somPos:pos])
		binary.LittleEndian.PutUint16(out[pos:pos+2], crc)
	} else {
		out[pos] = Checksum8(out[somPos:pos])
	}
	return out, nil
}

// UnwrapPacket validates the 4-byte MAC and decrypts payload (if SCS_17/18) for a decoded packet.
// On MAC or decrypt error, it returns an error; caller decides whether to deactivate SC.
func (sc *SecureChannel) UnwrapPacket(p Packet) (plaintext []byte, err error) {
	if !sc.Active {
		return nil, errors.New("secure channel is not active")
	}
	if !p.HasSCB || p.SCBType < SCS15 || p.SCBType > SCS18 {
		return nil, fmt.Errorf("expected SCS_15..18 packet, got SCB=0x%02X", p.SCBType)
	}
	isCmd := !p.IsReply
	wrongDir := (isCmd && p.SCBType != SCS15 && p.SCBType != SCS17) ||
		(!isCmd && p.SCBType != SCS16 && p.SCBType != SCS18)
	if wrongDir {
		return nil, fmt.Errorf("SCS_0x%02X has wrong direction for isReply=%v", p.SCBType, p.IsReply)
	}
	if len(p.BodyRaw) < 4 {
		return nil, errors.New("missing MAC bytes")
	}
	macInput := p.BodyRaw[:len(p.BodyRaw)-4]
	gotMAC := p.MAC
	expFull := sc.ComputeMAC(isCmd, macInput)
	if subtle.ConstantTimeCompare(gotMAC, expFull[0:4]) != 1 {
		return nil, fmt.Errorf("MAC mismatch: got=%s exp=%s", UpperHex(gotMAC), UpperHex(expFull[0:4]))
	}
	if p.SCBType == SCS17 || p.SCBType == SCS18 {
		return sc.DecryptData(isCmd, p.Payload)
	}
	if len(p.Payload) > 0 && !(p.IsReply && p.MsgID == ReplyNAK) {
		return nil, fmt.Errorf("SCS_%02X must not carry unencrypted payload (%d B)", p.SCBType, len(p.Payload))
	}
	return p.Payload, nil
}
