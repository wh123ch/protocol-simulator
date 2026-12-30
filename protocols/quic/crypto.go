package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"protosim/core"
)

func suiteHashAndLens(suite uint16) (hashFn func() hash.Hash, keyLen, ivLen, hpLen int, isChaCha bool, err error) {
	switch suite {
	case 0, tls.TLS_AES_128_GCM_SHA256:
		return sha256.New, 16, 12, 16, false, nil
	case tls.TLS_AES_256_GCM_SHA384:
		return sha512.New384, 32, 12, 32, false, nil
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return sha256.New, 32, 12, 32, true, nil
	default:
		return nil, 0, 0, 0, false, fmt.Errorf(core.Tr("不支持的 QUIC TLS 1.3 密码套件: 0x%04X", "Unsupported QUIC TLS 1.3 cipher suite: 0x%04X"), suite)
	}
}

// HKDFExtract implements RFC 5869 HKDF-Extract.
func HKDFExtract(hashFn func() hash.Hash, salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, hashFn().Size())
	}
	mac := hmac.New(hashFn, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// HKDFExpand implements RFC 5869 HKDF-Expand.
func HKDFExpand(hashFn func() hash.Hash, prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(hashFn, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// HKDFExpandLabel implements TLS 1.3 / RFC 9001 §5.1 HKDF-Expand-Label.
func HKDFExpandLabel(hashFn func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return HKDFExpand(hashFn, secret, info, length)
}

// DeriveInitialSecrets derives client and server Initial secrets per RFC 9001 §5.2.
func DeriveInitialSecrets(clientDCID []byte) (clientSecret, serverSecret []byte) {
	initialSecret := HKDFExtract(sha256.New, InitialSaltV1, clientDCID)
	clientSecret = HKDFExpandLabel(sha256.New, initialSecret, "client in", nil, sha256.Size)
	serverSecret = HKDFExpandLabel(sha256.New, initialSecret, "server in", nil, sha256.Size)
	return clientSecret, serverSecret
}

// DeriveNextTrafficSecret derives the next 1-RTT traffic secret using label "quic ku" (RFC 9001 §6.1).
func DeriveNextTrafficSecret(suite uint16, secret []byte) ([]byte, error) {
	hashFn, _, _, _, _, err := suiteHashAndLens(suite)
	if err != nil {
		return nil, err
	}
	return HKDFExpandLabel(hashFn, secret, "quic ku", nil, hashFn().Size()), nil
}

// PacketProtector performs RFC 9001 AEAD packet protection and Header Protection.
type PacketProtector struct {
	Suite    uint16
	Key      []byte
	IV       []byte
	HPKey    []byte
	aead     cipher.AEAD
	aesHP    cipher.Block
	isChaCha bool
}

// NewPacketProtector derives key, iv, and hp from secret for the given TLS 1.3 cipher suite.
func NewPacketProtector(suite uint16, secret []byte) (*PacketProtector, error) {
	hashFn, keyLen, ivLen, hpLen, isChaCha, err := suiteHashAndLens(suite)
	if err != nil {
		return nil, err
	}
	key := HKDFExpandLabel(hashFn, secret, "quic key", nil, keyLen)
	iv := HKDFExpandLabel(hashFn, secret, "quic iv", nil, ivLen)
	hp := HKDFExpandLabel(hashFn, secret, "quic hp", nil, hpLen)

	var aead cipher.AEAD
	var aesHP cipher.Block
	if isChaCha {
		aead, err = chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
	} else {
		block, berr := aes.NewCipher(key)
		if berr != nil {
			return nil, berr
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		aesHP, err = aes.NewCipher(hp)
		if err != nil {
			return nil, err
		}
	}
	if suite == 0 {
		suite = tls.TLS_AES_128_GCM_SHA256
	}
	return &PacketProtector{
		Suite:    suite,
		Key:      key,
		IV:       iv,
		HPKey:    hp,
		aead:     aead,
		aesHP:    aesHP,
		isChaCha: isChaCha,
	}, nil
}

func (p *PacketProtector) makeNonce(pn uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], p.IV)
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBytes[i]
	}
	return nonce
}

// HeaderMask computes the 5-byte RFC 9001 §5.4 header protection mask from a 16-byte sample.
func (p *PacketProtector) HeaderMask(sample []byte) ([5]byte, error) {
	var mask [5]byte
	if len(sample) < HPSampleLen {
		return mask, errors.New(core.Tr("HP 采样长度不足 16 字节", "HP sample shorter than 16 bytes"))
	}
	if p.isChaCha {
		counter := binary.LittleEndian.Uint32(sample[0:4])
		nonce := sample[4:16]
		c, err := chacha20.NewUnauthenticatedCipher(p.HPKey, nonce)
		if err != nil {
			return mask, err
		}
		c.SetCounter(counter)
		var zeros [5]byte
		c.XORKeyStream(mask[:], zeros[:])
		return mask, nil
	}
	var block [16]byte
	p.aesHP.Encrypt(block[:], sample[:16])
	copy(mask[:], block[:5])
	return mask, nil
}

// ProtectPacket encrypts payload (with unmasked header as AAD) and applies header protection.
// header must already contain the unprotected first byte, fields, and encoded PN at pnOffset..pnOffset+pnLen.
func (p *PacketProtector) ProtectPacket(header []byte, pnOffset, pnLen int, payload []byte, pn uint64) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 || pnOffset+pnLen != len(header) {
		return nil, errors.New(core.Tr("包头 PN 偏移或长度非法", "Invalid packet header PN offset or length"))
	}
	// Ensure sample_offset + 16 <= total packet length (RFC 9001 §5.4.2).
	minPayload := 4 + HPSampleLen - AEADTagLen - pnLen
	if len(payload) < minPayload {
		padded := make([]byte, minPayload)
		copy(padded, payload)
		payload = padded
	}
	nonce := p.makeNonce(pn)
	out := make([]byte, len(header), len(header)+len(payload)+AEADTagLen)
	copy(out, header)
	out = p.aead.Seal(out, nonce[:], payload, header)

	sampleOffset := pnOffset + 4
	if sampleOffset+HPSampleLen > len(out) {
		return nil, errors.New(core.Tr("密文长度不足以采样 16B Header Protection Sample", "Ciphertext too short for 16B Header Protection sample"))
	}
	mask, err := p.HeaderMask(out[sampleOffset : sampleOffset+HPSampleLen])
	if err != nil {
		return nil, err
	}
	if (out[0] & 0x80) != 0 {
		out[0] ^= mask[0] & 0x0f
	} else {
		out[0] ^= mask[0] & 0x1f
	}
	for i := 0; i < pnLen; i++ {
		out[pnOffset+i] ^= mask[1+i]
	}
	return out, nil
}

// UnprotectResult holds the authenticated header, reconstructed packet number, and plaintext payload.
type UnprotectResult struct {
	Header     []byte
	FirstByte  byte
	PNLen      int
	FullPN     uint64
	Plaintext  []byte
	KeyPhase   bool
	SpinBit    bool
	SampleHex  string
}

// UnprotectPacket removes header protection, reconstructs full PN, and decrypts/authenticates payload.
// raw must contain exactly one QUIC packet (for long headers, sliced to header + Length).
func (p *PacketProtector) UnprotectPacket(raw []byte, pnOffset int, largestPN int64) (UnprotectResult, error) {
	var res UnprotectResult
	sampleOffset := pnOffset + 4
	if sampleOffset+HPSampleLen > len(raw) {
		return res, fmt.Errorf(core.Tr("密文过短，无法获取 HP Sample (len=%d, need>=%d)", "Ciphertext too short for HP sample (len=%d, need>=%d)"), len(raw), sampleOffset+HPSampleLen)
	}
	sample := raw[sampleOffset : sampleOffset+HPSampleLen]
	mask, err := p.HeaderMask(sample)
	if err != nil {
		return res, err
	}
	isLong := (raw[0] & 0x80) != 0
	var b0 byte
	if isLong {
		b0 = raw[0] ^ (mask[0] & 0x0f)
	} else {
		b0 = raw[0] ^ (mask[0] & 0x1f)
	}
	pnLen := int(b0&0x03) + 1
	if pnOffset+pnLen > len(raw) {
		return res, errors.New(core.Tr("PN 字段超出报文边界", "PN field exceeds packet boundary"))
	}
	hdr := make([]byte, pnOffset+pnLen)
	copy(hdr, raw[:pnOffset+pnLen])
	hdr[0] = b0
	var truncPN uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
		truncPN = (truncPN << 8) | uint64(hdr[pnOffset+i])
	}
	fullPN := DecodePacketNumber(largestPN, truncPN, pnLen*8)
	nonce := p.makeNonce(fullPN)
	pt, err := p.aead.Open(nil, nonce[:], raw[pnOffset+pnLen:], hdr)
	if err != nil {
		return res, fmt.Errorf(core.Tr("AEAD 解密/认证失败: %w", "AEAD decrypt/auth failed: %w"), err)
	}
	// Per RFC 9000 §17.2/17.3, check Reserved Bits only after removing packet protection.
	if isLong && (b0&0x0c) != 0 {
		return res, errors.New(core.Tr("Long Header Reserved Bits 非零 (PROTOCOL_VIOLATION)", "Long Header reserved bits are non-zero (PROTOCOL_VIOLATION)"))
	}
	if !isLong && (b0&0x18) != 0 {
		return res, errors.New(core.Tr("Short Header Reserved Bits 非零 (PROTOCOL_VIOLATION)", "Short Header reserved bits are non-zero (PROTOCOL_VIOLATION)"))
	}
	res.Header = hdr
	res.FirstByte = b0
	res.PNLen = pnLen
	res.FullPN = fullPN
	res.Plaintext = pt
	if !isLong {
		res.KeyPhase = (b0 & 0x04) != 0
		res.SpinBit = (b0 & 0x20) != 0
	}
	return res, nil
}
