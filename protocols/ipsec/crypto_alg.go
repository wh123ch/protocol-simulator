package ipsec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/chacha20poly1305"

	"protosim/core"
)

// EncrSpec describes an IKE/ESP encryption transform (Tier 1).
type EncrSpec struct {
	Name      string
	ID        uint16 // IKEv2 ENCR Transform ID
	KeyLen    int    // Encryption key bytes (excl. salt)
	SaltLen   int    // Nonce salt bytes (CTR=4, GCM=4, GMAC=4, ChaCha20=4, CCM=3)
	IVLen     int    // Explicit IV bytes on wire
	BlockSize int    // Cipher block size (1 for stream/AEAD)
	TagLen    int    // AEAD tag/ICV bytes (0 for non-AEAD)
	AEAD      bool
	AuthOnly  bool // ENCR_NULL_AUTH_AES_GMAC (RFC 4543)
	VarKey    bool // Must emit 0x800E Key Length attribute
}

// PRFSpec describes an IKEv2 PRF (or IKEv1 Hash-based PRF).
type PRFSpec struct {
	Name       string
	ID         uint16
	KeyLen     int  // Preferred key bytes
	OutLen     int  // Output bytes
	FixedNonce bool // RFC 4434 / 4615: SKEYSEED truncates Ni/Nr to KeyLen/2 each!
}

// IntegSpec describes an IKE/ESP/AH integrity transform.
type IntegSpec struct {
	Name    string
	ID      uint16
	KeyLen  int // Total KEYMAT bytes (incl. 4B salt for AH GMAC)
	SaltLen int // 4B for AH AES-GMAC
	TagLen  int // Truncated ICV bytes on wire
	IsGMAC  bool
}

var encrRegistry = []EncrSpec{
	{Name: "aes128-gcm16", ID: EncrAESGCM16, KeyLen: 16, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: true},
	{Name: "aes192-gcm16", ID: EncrAESGCM16, KeyLen: 24, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: true},
	{Name: "aes256-gcm16", ID: EncrAESGCM16, KeyLen: 32, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: true},
	{Name: "aes128-gcm12", ID: EncrAESGCM12, KeyLen: 16, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 12, AEAD: true, VarKey: true},
	{Name: "aes192-gcm12", ID: EncrAESGCM12, KeyLen: 24, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 12, AEAD: true, VarKey: true},
	{Name: "aes256-gcm12", ID: EncrAESGCM12, KeyLen: 32, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 12, AEAD: true, VarKey: true},
	{Name: "aes128-gcm8", ID: EncrAESGCM8, KeyLen: 16, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 8, AEAD: true, VarKey: true},
	{Name: "aes192-gcm8", ID: EncrAESGCM8, KeyLen: 24, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 8, AEAD: true, VarKey: true},
	{Name: "aes256-gcm8", ID: EncrAESGCM8, KeyLen: 32, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 8, AEAD: true, VarKey: true},
	{Name: "aes128-ccm16", ID: EncrAESCCM16, KeyLen: 16, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: true},
	{Name: "aes192-ccm16", ID: EncrAESCCM16, KeyLen: 24, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: true},
	{Name: "aes256-ccm16", ID: EncrAESCCM16, KeyLen: 32, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: true},
	{Name: "aes128-ccm12", ID: EncrAESCCM12, KeyLen: 16, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 12, AEAD: true, VarKey: true},
	{Name: "aes256-ccm12", ID: EncrAESCCM12, KeyLen: 32, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 12, AEAD: true, VarKey: true},
	{Name: "aes128-ccm8", ID: EncrAESCCM8, KeyLen: 16, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 8, AEAD: true, VarKey: true},
	{Name: "aes256-ccm8", ID: EncrAESCCM8, KeyLen: 32, SaltLen: 3, IVLen: 8, BlockSize: 1, TagLen: 8, AEAD: true, VarKey: true},
	{Name: "chacha20poly1305", ID: EncrChaCha20Poly, KeyLen: 32, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, VarKey: false},
	{Name: "aes128-gmac", ID: EncrNullAuthAESGMAC, KeyLen: 16, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, AuthOnly: true, VarKey: true},
	{Name: "aes192-gmac", ID: EncrNullAuthAESGMAC, KeyLen: 24, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, AuthOnly: true, VarKey: true},
	{Name: "aes256-gmac", ID: EncrNullAuthAESGMAC, KeyLen: 32, SaltLen: 4, IVLen: 8, BlockSize: 1, TagLen: 16, AEAD: true, AuthOnly: true, VarKey: true},
	{Name: "aes128-cbc", ID: EncrAESCBC, KeyLen: 16, IVLen: 16, BlockSize: 16, VarKey: true},
	{Name: "aes192-cbc", ID: EncrAESCBC, KeyLen: 24, IVLen: 16, BlockSize: 16, VarKey: true},
	{Name: "aes256-cbc", ID: EncrAESCBC, KeyLen: 32, IVLen: 16, BlockSize: 16, VarKey: true},
	{Name: "aes128-ctr", ID: EncrAESCTR, KeyLen: 16, SaltLen: 4, IVLen: 8, BlockSize: 1, VarKey: true},
	{Name: "aes192-ctr", ID: EncrAESCTR, KeyLen: 24, SaltLen: 4, IVLen: 8, BlockSize: 1, VarKey: true},
	{Name: "aes256-ctr", ID: EncrAESCTR, KeyLen: 32, SaltLen: 4, IVLen: 8, BlockSize: 1, VarKey: true},
	{Name: "3des-cbc", ID: Encr3DES, KeyLen: 24, IVLen: 8, BlockSize: 8, VarKey: false},
	{Name: "des-cbc", ID: EncrDES, KeyLen: 8, IVLen: 8, BlockSize: 8, VarKey: false},
	{Name: "blowfish-cbc", ID: EncrBlowfish, KeyLen: 16, IVLen: 8, BlockSize: 8, VarKey: true},
	{Name: "cast128-cbc", ID: EncrCAST, KeyLen: 16, IVLen: 8, BlockSize: 8, VarKey: true},
	{Name: "null", ID: EncrNULL, KeyLen: 0, IVLen: 0, BlockSize: 1, VarKey: false},
}

var prfRegistry = []PRFSpec{
	{Name: "prf-sha2-256", ID: PRFHMACSHA256, KeyLen: 32, OutLen: 32},
	{Name: "prf-sha2-384", ID: PRFHMACSHA384, KeyLen: 48, OutLen: 48},
	{Name: "prf-sha2-512", ID: PRFHMACSHA512, KeyLen: 64, OutLen: 64},
	{Name: "prf-sha1", ID: PRFHMACSHA1, KeyLen: 20, OutLen: 20},
	{Name: "prf-md5", ID: PRFHMACMD5, KeyLen: 16, OutLen: 16},
	{Name: "prf-aes128-xcbc", ID: PRFAES128XCBC, KeyLen: 16, OutLen: 16, FixedNonce: true},
	{Name: "prf-aes128-cmac", ID: PRFAES128CMAC, KeyLen: 16, OutLen: 16, FixedNonce: true},
}

var integRegistry = []IntegSpec{
	{Name: "none", ID: IntegNone, KeyLen: 0, TagLen: 0},
	{Name: "hmac-sha2-256-128", ID: IntegHMACSHA256, KeyLen: 32, TagLen: 16},
	{Name: "hmac-sha2-384-192", ID: IntegHMACSHA384, KeyLen: 48, TagLen: 24},
	{Name: "hmac-sha2-512-256", ID: IntegHMACSHA512, KeyLen: 64, TagLen: 32},
	{Name: "hmac-sha1-96", ID: IntegHMACSHA1_96, KeyLen: 20, TagLen: 12},
	{Name: "hmac-sha1-160", ID: IntegHMACSHA1_160, KeyLen: 20, TagLen: 20},
	{Name: "hmac-md5-96", ID: IntegHMACMD5_96, KeyLen: 16, TagLen: 12},
	{Name: "hmac-md5-128", ID: IntegHMACMD5_128, KeyLen: 16, TagLen: 16},
	{Name: "aes-xcbc-96", ID: IntegAESXCBC_96, KeyLen: 16, TagLen: 12},
	{Name: "aes-cmac-96", ID: IntegAESCMAC_96, KeyLen: 16, TagLen: 12},
	{Name: "aes128-gmac", ID: IntegAES128GMAC, KeyLen: 20, SaltLen: 4, TagLen: 16, IsGMAC: true},
	{Name: "aes192-gmac", ID: IntegAES192GMAC, KeyLen: 28, SaltLen: 4, TagLen: 16, IsGMAC: true},
	{Name: "aes256-gmac", ID: IntegAES256GMAC, KeyLen: 36, SaltLen: 4, TagLen: 16, IsGMAC: true},
}

func (e EncrSpec) KeyMatLen() int { return e.KeyLen + e.SaltLen }

func LookupEncrByName(name string) (EncrSpec, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "aes128-gcm" {
		n = "aes128-gcm16"
	} else if n == "aes256-gcm" {
		n = "aes256-gcm16"
	} else if n == "aes128" {
		n = "aes128-cbc"
	} else if n == "aes256" {
		n = "aes256-cbc"
	} else if n == "3des" {
		n = "3des-cbc"
	}
	for _, s := range encrRegistry {
		if s.Name == n {
			return s, true
		}
	}
	return EncrSpec{}, false
}

func LookupEncrByID(id uint16, keyBits int) (EncrSpec, bool) {
	for _, s := range encrRegistry {
		if s.ID == id && (!s.VarKey || s.KeyLen*8 == keyBits) {
			return s, true
		}
	}
	// Default key size if omitted for blowfish/cast/aes.
	if keyBits == 0 {
		for _, s := range encrRegistry {
			if s.ID == id && s.KeyLen == 16 {
				return s, true
			}
		}
	}
	return EncrSpec{}, false
}

func LookupPRFByName(name string) (PRFSpec, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "sha256", "hmac-sha2-256", "sha2-256":
		n = "prf-sha2-256"
	case "sha384", "hmac-sha2-384", "sha2-384":
		n = "prf-sha2-384"
	case "sha512", "hmac-sha2-512", "sha2-512":
		n = "prf-sha2-512"
	case "sha1", "hmac-sha1":
		n = "prf-sha1"
	case "md5", "hmac-md5":
		n = "prf-md5"
	case "aes-xcbc", "aes128-xcbc":
		n = "prf-aes128-xcbc"
	case "aes-cmac", "aes128-cmac":
		n = "prf-aes128-cmac"
	}
	for _, s := range prfRegistry {
		if s.Name == n {
			return s, true
		}
	}
	return PRFSpec{}, false
}

func LookupPRFByID(id uint16) (PRFSpec, bool) {
	for _, s := range prfRegistry {
		if s.ID == id {
			return s, true
		}
	}
	return PRFSpec{}, false
}

func LookupIntegByName(name string) (IntegSpec, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "":
		n = "none"
	case "sha256", "sha2-256", "hmac-sha256":
		n = "hmac-sha2-256-128"
	case "sha384", "sha2-384", "hmac-sha384":
		n = "hmac-sha2-384-192"
	case "sha512", "sha2-512", "hmac-sha512":
		n = "hmac-sha2-512-256"
	case "sha1":
		n = "hmac-sha1-96"
	case "md5":
		n = "hmac-md5-96"
	}
	for _, s := range integRegistry {
		if s.Name == n {
			return s, true
		}
	}
	return IntegSpec{}, false
}

func LookupIntegByID(id uint16) (IntegSpec, bool) {
	for _, s := range integRegistry {
		if s.ID == id {
			return s, true
		}
	}
	return IntegSpec{}, false
}

// IKEv1 Phase 1 / Phase 2 ID conversions.
func V1P1EncrID(e EncrSpec) (uint16, bool) {
	switch e.ID {
	case EncrDES:
		return V1EncrDESCBC, true
	case Encr3DES:
		return V1Encr3DESCBC, true
	case EncrBlowfish:
		return V1EncrBlowfishCBC, true
	case EncrCAST:
		return V1EncrCASTCBC, true
	case EncrAESCBC:
		return V1EncrAESCBC, true
	default:
		return 0, false
	}
}

func FromV1P1Encr(id uint16, keyBits int) (EncrSpec, bool) {
	switch id {
	case V1EncrDESCBC:
		return LookupEncrByID(EncrDES, 0)
	case V1Encr3DESCBC:
		return LookupEncrByID(Encr3DES, 0)
	case V1EncrBlowfishCBC:
		return LookupEncrByID(EncrBlowfish, keyBits)
	case V1EncrCASTCBC:
		return LookupEncrByID(EncrCAST, keyBits)
	case V1EncrAESCBC:
		if keyBits == 0 {
			keyBits = 128
		}
		return LookupEncrByID(EncrAESCBC, keyBits)
	default:
		return EncrSpec{}, false
	}
}

func V1P1HashID(p PRFSpec) (uint16, bool) {
	switch p.ID {
	case PRFHMACMD5:
		return V1HashMD5, true
	case PRFHMACSHA1:
		return V1HashSHA1, true
	case PRFHMACSHA256:
		return V1HashSHA256, true
	case PRFHMACSHA384:
		return V1HashSHA384, true
	case PRFHMACSHA512:
		return V1HashSHA512, true
	default:
		return 0, false
	}
}

func FromV1P1Hash(id uint16) (PRFSpec, bool) {
	switch id {
	case V1HashMD5:
		return LookupPRFByID(PRFHMACMD5)
	case V1HashSHA1:
		return LookupPRFByID(PRFHMACSHA1)
	case V1HashSHA256:
		return LookupPRFByID(PRFHMACSHA256)
	case V1HashSHA384:
		return LookupPRFByID(PRFHMACSHA384)
	case V1HashSHA512:
		return LookupPRFByID(PRFHMACSHA512)
	default:
		return PRFSpec{}, false
	}
}

func V1ESPTransID(e EncrSpec) byte {
	if e.ID == EncrNullAuthAESGMAC {
		return V1ESPNulAuthAESGMAC // 23 in IKEv1 vs 21 in IKEv2!
	}
	return byte(e.ID)
}

func FromV1ESPTrans(transID byte, keyBits int) (EncrSpec, bool) {
	id := uint16(transID)
	if transID == V1ESPNulAuthAESGMAC {
		id = EncrNullAuthAESGMAC
	}
	return LookupEncrByID(id, keyBits)
}

func V1P2AuthID(ig IntegSpec) (uint16, bool) {
	switch ig.ID {
	case IntegHMACMD5_96:
		return V1P2AuthHMACMD5, true
	case IntegHMACSHA1_96:
		return V1P2AuthHMACSHA1, true
	case IntegHMACSHA256:
		return V1P2AuthHMACSHA256, true
	case IntegHMACSHA384:
		return V1P2AuthHMACSHA384, true
	case IntegHMACSHA512:
		return V1P2AuthHMACSHA512, true
	case IntegAESXCBC_96:
		return V1P2AuthAESXCBC, true
	case IntegAES128GMAC:
		return V1P2AuthAES128GMAC, true
	case IntegAES192GMAC:
		return V1P2AuthAES192GMAC, true
	case IntegAES256GMAC:
		return V1P2AuthAES256GMAC, true
	default:
		return 0, false
	}
}

func FromV1P2Auth(id uint16) (IntegSpec, bool) {
	switch id {
	case V1P2AuthHMACMD5:
		return LookupIntegByID(IntegHMACMD5_96)
	case V1P2AuthHMACSHA1:
		return LookupIntegByID(IntegHMACSHA1_96)
	case V1P2AuthHMACSHA256:
		return LookupIntegByID(IntegHMACSHA256)
	case V1P2AuthHMACSHA384:
		return LookupIntegByID(IntegHMACSHA384)
	case V1P2AuthHMACSHA512:
		return LookupIntegByID(IntegHMACSHA512)
	case V1P2AuthAESXCBC:
		return LookupIntegByID(IntegAESXCBC_96)
	case V1P2AuthAES128GMAC:
		return LookupIntegByID(IntegAES128GMAC)
	case V1P2AuthAES192GMAC:
		return LookupIntegByID(IntegAES192GMAC)
	case V1P2AuthAES256GMAC:
		return LookupIntegByID(IntegAES256GMAC)
	default:
		return IntegSpec{}, false
	}
}

func V1AHTransID(ig IntegSpec) (byte, bool) {
	switch ig.ID {
	case IntegHMACMD5_96:
		return V1AHMD5, true
	case IntegHMACSHA1_96:
		return V1AHSHA1, true
	case IntegHMACSHA256:
		return V1AHSHA256, true
	case IntegHMACSHA384:
		return V1AHSHA384, true
	case IntegHMACSHA512:
		return V1AHSHA512, true
	case IntegAESXCBC_96:
		return V1AHAESXCBC, true
	case IntegAES128GMAC:
		return V1AHGMAC128, true
	case IntegAES192GMAC:
		return V1AHGMAC192, true
	case IntegAES256GMAC:
		return V1AHGMAC256, true
	default:
		return 0, false
	}
}

// ComputeHash runs the raw unkeyed hash corresponding to a PRF (used for IKEv1 IV & NAT-D).
func ComputeHash(p PRFSpec, data []byte) []byte {
	var h hash.Hash
	switch p.ID {
	case PRFHMACMD5:
		h = md5.New()
	case PRFHMACSHA1:
		h = sha1.New()
	case PRFHMACSHA256:
		h = sha256.New()
	case PRFHMACSHA384:
		h = sha512.New384()
	case PRFHMACSHA512:
		h = sha512.New()
	default:
		h = sha256.New()
	}
	h.Write(data)
	return h.Sum(nil)
}

// ComputePRF evaluates the negotiated PRF(key, data).
func ComputePRF(p PRFSpec, key, data []byte) ([]byte, error) {
	switch p.ID {
	case PRFHMACMD5:
		return computeHMAC(md5.New, key, data), nil
	case PRFHMACSHA1:
		return computeHMAC(sha1.New, key, data), nil
	case PRFHMACSHA256:
		return computeHMAC(sha256.New, key, data), nil
	case PRFHMACSHA384:
		return computeHMAC(sha512.New384, key, data), nil
	case PRFHMACSHA512:
		return computeHMAC(sha512.New, key, data), nil
	case PRFAES128XCBC:
		return aesXCBCPRF128(key, data)
	case PRFAES128CMAC:
		return aesCMACPRF128(key, data)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 PRF: %s (%d)", "Unsupported PRF: %s (%d)"), p.Name, p.ID)
	}
}

// ComputePRFPlus evaluates RFC 7296 §2.13 prf+(key, seed) returning outLen bytes.
func ComputePRFPlus(p PRFSpec, key, seed []byte, outLen int) ([]byte, error) {
	var out []byte
	var prev []byte
	for i := 1; len(out) < outLen; i++ {
		if i > 255 {
			return nil, errors.New(core.Tr("prf+ 输出长度超过 255 轮上限", "prf+ output length exceeds 255-round limit"))
		}
		buf := make([]byte, 0, len(prev)+len(seed)+1)
		buf = append(buf, prev...)
		buf = append(buf, seed...)
		buf = append(buf, byte(i))
		t, err := ComputePRF(p, key, buf)
		if err != nil {
			return nil, err
		}
		prev = t
		out = append(out, t...)
	}
	return out[:outLen], nil
}

// ComputeInteg evaluates the integrity MAC truncated to ig.TagLen bytes.
func ComputeInteg(ig IntegSpec, key, data []byte) ([]byte, error) {
	var mac []byte
	var err error
	switch ig.ID {
	case IntegNone:
		return nil, nil
	case IntegHMACMD5_96, IntegHMACMD5_128:
		mac = computeHMAC(md5.New, key, data)
	case IntegHMACSHA1_96, IntegHMACSHA1_160:
		mac = computeHMAC(sha1.New, key, data)
	case IntegHMACSHA256:
		mac = computeHMAC(sha256.New, key, data)
	case IntegHMACSHA384:
		mac = computeHMAC(sha512.New384, key, data)
	case IntegHMACSHA512:
		mac = computeHMAC(sha512.New, key, data)
	case IntegAESXCBC_96:
		if len(key) != 16 {
			return nil, fmt.Errorf(core.Tr("AES-XCBC-MAC-96 密钥必须为 16B，收到 %dB", "AES-XCBC-MAC-96 key must be 16B, got %dB"), len(key))
		}
		mac, err = aesXCBCMAC128(key, data)
	case IntegAESCMAC_96:
		if len(key) != 16 {
			return nil, fmt.Errorf(core.Tr("AES-CMAC-96 密钥必须为 16B，收到 %dB", "AES-CMAC-96 key must be 16B, got %dB"), len(key))
		}
		mac, err = aesCMAC128(key, data)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的完整性算法: %s (%d)", "Unsupported integrity algorithm: %s (%d)"), ig.Name, ig.ID)
	}
	if err != nil {
		return nil, err
	}
	return mac[:ig.TagLen], nil
}

func computeHMAC(fn func() hash.Hash, key, data []byte) []byte {
	m := hmac.New(fn, key)
	m.Write(data)
	return m.Sum(nil)
}

// --- RFC 3566 AES-XCBC-MAC-96 & RFC 4434 AES-XCBC-PRF-128 ---

func aesXCBCMAC128(key16, msg []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key16)
	if err != nil {
		return nil, err
	}
	var k1, k2, k3 [16]byte
	blk.Encrypt(k1[:], bytes.Repeat([]byte{0x01}, 16))
	blk.Encrypt(k2[:], bytes.Repeat([]byte{0x02}, 16))
	blk.Encrypt(k3[:], bytes.Repeat([]byte{0x03}, 16))
	blk1, err := aes.NewCipher(k1[:])
	if err != nil {
		return nil, err
	}
	var e [16]byte
	n := len(msg)
	if n == 0 {
		var last [16]byte
		last[0] = 0x80
		xorBlock(last[:], k3[:])
		blk1.Encrypt(e[:], last[:])
		return e[:], nil
	}
	blocks := (n + 15) / 16
	for i := 0; i < blocks-1; i++ {
		var tmp [16]byte
		copy(tmp[:], msg[i*16:(i+1)*16])
		xorBlock(tmp[:], e[:])
		blk1.Encrypt(e[:], tmp[:])
	}
	rem := msg[(blocks-1)*16:]
	var last [16]byte
	copy(last[:], rem)
	if len(rem) == 16 {
		xorBlock(last[:], e[:])
		xorBlock(last[:], k2[:])
	} else {
		last[len(rem)] = 0x80
		xorBlock(last[:], e[:])
		xorBlock(last[:], k3[:])
	}
	blk1.Encrypt(e[:], last[:])
	return e[:], nil
}

func aesXCBCPRF128(key, msg []byte) ([]byte, error) {
	var k16 [16]byte
	switch {
	case len(key) == 16:
		copy(k16[:], key)
	case len(key) < 16:
		copy(k16[:], key) // right zero padded per RFC 4434 §2
	default:
		var zero [16]byte
		derived, err := aesXCBCMAC128(zero[:], key)
		if err != nil {
			return nil, err
		}
		copy(k16[:], derived)
	}
	return aesXCBCMAC128(k16[:], msg)
}

// --- RFC 4493 / 4494 AES-CMAC & RFC 4615 AES-CMAC-PRF-128 ---

func shiftLeftOne(dst, src []byte) {
	var overflow byte
	for i := len(src) - 1; i >= 0; i-- {
		b := src[i]
		dst[i] = (b << 1) | overflow
		overflow = (b >> 7) & 1
	}
}

func aesCMAC128(key16, msg []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key16)
	if err != nil {
		return nil, err
	}
	var l, k1, k2 [16]byte
	blk.Encrypt(l[:], make([]byte, 16))
	shiftLeftOne(k1[:], l[:])
	if l[0]&0x80 != 0 {
		k1[15] ^= 0x87
	}
	shiftLeftOne(k2[:], k1[:])
	if k1[0]&0x80 != 0 {
		k2[15] ^= 0x87
	}
	n := (len(msg) + 15) / 16
	complete := len(msg) > 0 && len(msg)%16 == 0
	if n == 0 {
		n = 1
		complete = false
	}
	var x [16]byte
	for i := 0; i < n-1; i++ {
		var y [16]byte
		copy(y[:], msg[i*16:(i+1)*16])
		xorBlock(y[:], x[:])
		blk.Encrypt(x[:], y[:])
	}
	var last [16]byte
	rem := msg[(n-1)*16:]
	copy(last[:], rem)
	if complete {
		xorBlock(last[:], k1[:])
	} else {
		last[len(rem)] = 0x80
		xorBlock(last[:], k2[:])
	}
	xorBlock(last[:], x[:])
	blk.Encrypt(x[:], last[:])
	return x[:], nil
}

func aesCMACPRF128(key, msg []byte) ([]byte, error) {
	var k16 [16]byte
	if len(key) == 16 {
		copy(k16[:], key)
	} else {
		// RFC 4615 §2.1: if len(key) != 16, VK = AES-CMAC(0^128, key)
		var zero [16]byte
		derived, err := aesCMAC128(zero[:], key)
		if err != nil {
			return nil, err
		}
		copy(k16[:], derived)
	}
	return aesCMAC128(k16[:], msg)
}

func xorBlock(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}

// --- Encryption / Decryption Helpers (CBC, CTR, GCM, CCM, ChaCha20-Poly1305, GMAC) ---

func newBlockCipher(spec EncrSpec, key []byte) (cipher.Block, error) {
	if len(key) != spec.KeyLen {
		return nil, fmt.Errorf(core.Tr("%s 密钥长度错误: got %d, want %d", "%s invalid key length: got %d, want %d"), spec.Name, len(key), spec.KeyLen)
	}
	switch spec.ID {
	case EncrAESCBC, EncrAESCTR:
		return aes.NewCipher(key)
	case Encr3DES:
		return des.NewTripleDESCipher(key)
	case EncrDES:
		return des.NewCipher(key)
	case EncrBlowfish:
		return blowfish.NewCipher(key)
	case EncrCAST:
		return cast5.NewCipher(key)
	default:
		return nil, fmt.Errorf(core.Tr("非分组加密算法: %s", "Not a block cipher: %s"), spec.Name)
	}
}

// EncryptRaw encrypts plaintext with a non-AEAD cipher (CBC/CTR/NULL).
// For CBC, plaintext length must be a multiple of BlockSize.
// For CTR (RFC 3686), keyMat = key || 4B salt, iv is 8B explicit IV.
func EncryptRaw(spec EncrSpec, keyMat, iv, plaintext []byte) ([]byte, error) {
	if spec.ID == EncrNULL {
		return append([]byte(nil), plaintext...), nil
	}
	if spec.ID == EncrAESCTR {
		if len(keyMat) != spec.KeyLen+4 || len(iv) != 8 {
			return nil, errors.New(core.Tr("AES-CTR 参数长度非法", "Invalid AES-CTR parameter length"))
		}
		blk, err := aes.NewCipher(keyMat[:spec.KeyLen])
		if err != nil {
			return nil, err
		}
		var ctrIV [16]byte
		copy(ctrIV[0:4], keyMat[spec.KeyLen:])
		copy(ctrIV[4:12], iv)
		binary.BigEndian.PutUint32(ctrIV[12:16], 1)
		out := make([]byte, len(plaintext))
		cipher.NewCTR(blk, ctrIV[:]).XORKeyStream(out, plaintext)
		return out, nil
	}
	blk, err := newBlockCipher(spec, keyMat[:spec.KeyLen])
	if err != nil {
		return nil, err
	}
	if len(plaintext)%blk.BlockSize() != 0 {
		return nil, fmt.Errorf(core.Tr("%s 明文未按 %dB 对齐 (%d)", "%s plaintext not aligned to %dB (%d)"), spec.Name, blk.BlockSize(), len(plaintext))
	}
	if len(iv) != blk.BlockSize() {
		return nil, fmt.Errorf(core.Tr("%s IV 长度错误: got %d, want %d", "%s invalid IV length: got %d, want %d"), spec.Name, len(iv), blk.BlockSize())
	}
	out := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, plaintext)
	return out, nil
}

func DecryptRaw(spec EncrSpec, keyMat, iv, ciphertext []byte) ([]byte, error) {
	if spec.ID == EncrNULL {
		return append([]byte(nil), ciphertext...), nil
	}
	if spec.ID == EncrAESCTR {
		return EncryptRaw(spec, keyMat, iv, ciphertext)
	}
	blk, err := newBlockCipher(spec, keyMat[:spec.KeyLen])
	if err != nil {
		return nil, err
	}
	if len(ciphertext)%blk.BlockSize() != 0 {
		return nil, fmt.Errorf(core.Tr("%s 密文未按 %dB 对齐 (%d)", "%s ciphertext not aligned to %dB (%d)"), spec.Name, blk.BlockSize(), len(ciphertext))
	}
	if len(iv) != blk.BlockSize() {
		return nil, fmt.Errorf(core.Tr("%s IV 长度错误: got %d, want %d", "%s invalid IV length: got %d, want %d"), spec.Name, len(iv), blk.BlockSize())
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, ciphertext)
	return out, nil
}

// AEADSeal seals plaintext + aad using keyMat = key || salt and 8B explicit IV.
func AEADSeal(spec EncrSpec, keyMat, iv, plaintext, aad []byte) ([]byte, error) {
	if len(keyMat) != spec.KeyMatLen() || len(iv) != spec.IVLen {
		return nil, fmt.Errorf(core.Tr("%s AEAD 密钥/IV 长度非法", "%s invalid AEAD key/IV length"), spec.Name)
	}
	key := keyMat[:spec.KeyLen]
	salt := keyMat[spec.KeyLen:]
	nonce := make([]byte, len(salt)+len(iv))
	copy(nonce, salt)
	copy(nonce[len(salt):], iv)

	switch spec.ID {
	case EncrAESGCM8, EncrAESGCM12, EncrAESGCM16:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if spec.TagLen < 12 {
			// Go stdlib NewGCMWithTagSize enforces tagSize >= 12; per NIST SP 800-38D & RFC 4106,
			// GCM-8 takes the leftmost 8 bytes of the 16-byte authentication tag.
			aead, err := cipher.NewGCMWithTagSize(blk, 16)
			if err != nil {
				return nil, err
			}
			full := aead.Seal(nil, nonce, plaintext, aad)
			return full[:len(plaintext)+spec.TagLen], nil
		}
		aead, err := cipher.NewGCMWithTagSize(blk, spec.TagLen)
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, nonce, plaintext, aad), nil
	case EncrNullAuthAESGMAC:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithTagSize(blk, 16)
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, nonce, nil, aad), nil
	case EncrChaCha20Poly:
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, nonce, plaintext, aad), nil
	case EncrAESCCM8, EncrAESCCM12, EncrAESCCM16:
		return aesCCMSeal(key, nonce, plaintext, aad, spec.TagLen)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 AEAD 算法: %s", "Unsupported AEAD algorithm: %s"), spec.Name)
	}
}

func AEADOpen(spec EncrSpec, keyMat, iv, ciphertext, aad []byte) ([]byte, error) {
	if len(keyMat) != spec.KeyMatLen() || len(iv) != spec.IVLen {
		return nil, fmt.Errorf(core.Tr("%s AEAD 密钥/IV 长度非法", "%s invalid AEAD key/IV length"), spec.Name)
	}
	key := keyMat[:spec.KeyLen]
	salt := keyMat[spec.KeyLen:]
	nonce := make([]byte, len(salt)+len(iv))
	copy(nonce, salt)
	copy(nonce[len(salt):], iv)

	switch spec.ID {
	case EncrAESGCM8, EncrAESGCM12, EncrAESGCM16:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if spec.TagLen < 12 {
			if len(ciphertext) < spec.TagLen {
				return nil, errors.New(core.Tr("AES-GCM-8 密文短于 Tag", "AES-GCM-8 ciphertext shorter than tag"))
			}
			aead, err := cipher.NewGCMWithTagSize(blk, 16)
			if err != nil {
				return nil, err
			}
			ct := ciphertext[:len(ciphertext)-spec.TagLen]
			wantTag := ciphertext[len(ciphertext)-spec.TagLen:]
			var ctr [16]byte
			copy(ctr[:12], nonce)
			binary.BigEndian.PutUint32(ctr[12:], 2) // inc32(J0) where J0 = nonce || 0x00000001
			pt := make([]byte, len(ct))
			cipher.NewCTR(blk, ctr[:]).XORKeyStream(pt, ct)
			recomputed := aead.Seal(nil, nonce, pt, aad)
			if subtle.ConstantTimeCompare(recomputed[len(pt):len(pt)+spec.TagLen], wantTag) != 1 {
				return nil, errors.New(core.Tr("AES-GCM-8 完整性校验失败", "AES-GCM-8 integrity check failed"))
			}
			return pt, nil
		}
		aead, err := cipher.NewGCMWithTagSize(blk, spec.TagLen)
		if err != nil {
			return nil, err
		}
		return aead.Open(nil, nonce, ciphertext, aad)
	case EncrNullAuthAESGMAC:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithTagSize(blk, 16)
		if err != nil {
			return nil, err
		}
		return aead.Open(nil, nonce, ciphertext, aad)
	case EncrChaCha20Poly:
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		return aead.Open(nil, nonce, ciphertext, aad)
	case EncrAESCCM8, EncrAESCCM12, EncrAESCCM16:
		return aesCCMOpen(key, nonce, ciphertext, aad, spec.TagLen)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 AEAD 算法: %s", "Unsupported AEAD algorithm: %s"), spec.Name)
	}
}

// --- RFC 3610 / RFC 4309 AES-CCM (L=4 / q=3, 11B nonce, M=8/12/16) ---

func aesCCMTag(blk cipher.Block, nonce11, aad, plaintext []byte, tagLen int) [16]byte {
	var b0 [16]byte
	// Flags: (Adata ? 0x40 : 0) | (((M-2)/2) << 3) | (L-1=3)
	flags := byte(((tagLen - 2) / 2) << 3) | 3
	if len(aad) > 0 {
		flags |= 0x40
	}
	b0[0] = flags
	copy(b0[1:12], nonce11)
	binary.BigEndian.PutUint32(b0[12:16], uint32(len(plaintext)))

	var x [16]byte
	blk.Encrypt(x[:], b0[:])

	if len(aad) > 0 {
		var hdr []byte
		if len(aad) < 0xFF00 {
			hdr = []byte{byte(len(aad) >> 8), byte(len(aad))}
		} else {
			hdr = make([]byte, 6)
			hdr[0], hdr[1] = 0xFF, 0xFE
			binary.BigEndian.PutUint32(hdr[2:6], uint32(len(aad)))
		}
		aadStream := make([]byte, 0, len(hdr)+len(aad)+16)
		aadStream = append(aadStream, hdr...)
		aadStream = append(aadStream, aad...)
		for len(aadStream)%16 != 0 {
			aadStream = append(aadStream, 0)
		}
		for i := 0; i < len(aadStream); i += 16 {
			xorBlock(x[:], aadStream[i:i+16])
			blk.Encrypt(x[:], x[:])
		}
	}
	for i := 0; i < len(plaintext); i += 16 {
		var blkBuf [16]byte
		copy(blkBuf[:], plaintext[i:])
		xorBlock(x[:], blkBuf[:])
		blk.Encrypt(x[:], x[:])
	}
	return x
}

func aesCCMSeal(key, nonce11, plaintext, aad []byte, tagLen int) ([]byte, error) {
	if len(nonce11) != 11 {
		return nil, errors.New(core.Tr("RFC 4309 AES-CCM nonce 必须为 11 字节", "RFC 4309 AES-CCM nonce must be 11 bytes"))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	t := aesCCMTag(blk, nonce11, aad, plaintext, tagLen)
	var a0 [16]byte
	a0[0] = 3 // q = L-1 = 3
	copy(a0[1:12], nonce11)
	var s0 [16]byte
	blk.Encrypt(s0[:], a0[:])

	out := make([]byte, len(plaintext)+tagLen)
	var ctr uint32 = 1
	for i := 0; i < len(plaintext); i += 16 {
		binary.BigEndian.PutUint32(a0[12:16], ctr)
		ctr++
		var si [16]byte
		blk.Encrypt(si[:], a0[:])
		end := i + 16
		if end > len(plaintext) {
			end = len(plaintext)
		}
		for j := i; j < end; j++ {
			out[j] = plaintext[j] ^ si[j-i]
		}
	}
	for i := 0; i < tagLen; i++ {
		out[len(plaintext)+i] = t[i] ^ s0[i]
	}
	return out, nil
}

func aesCCMOpen(key, nonce11, ciphertext, aad []byte, tagLen int) ([]byte, error) {
	if len(nonce11) != 11 {
		return nil, errors.New(core.Tr("RFC 4309 AES-CCM nonce 必须为 11 字节", "RFC 4309 AES-CCM nonce must be 11 bytes"))
	}
	if len(ciphertext) < tagLen {
		return nil, errors.New(core.Tr("AES-CCM 密文短于 Tag", "AES-CCM ciphertext shorter than tag"))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	ctLen := len(ciphertext) - tagLen
	pt := make([]byte, ctLen)
	var a0 [16]byte
	a0[0] = 3
	copy(a0[1:12], nonce11)
	var s0 [16]byte
	blk.Encrypt(s0[:], a0[:])
	var ctr uint32 = 1
	for i := 0; i < ctLen; i += 16 {
		binary.BigEndian.PutUint32(a0[12:16], ctr)
		ctr++
		var si [16]byte
		blk.Encrypt(si[:], a0[:])
		end := i + 16
		if end > ctLen {
			end = ctLen
		}
		for j := i; j < end; j++ {
			pt[j] = ciphertext[j] ^ si[j-i]
		}
	}
	t := aesCCMTag(blk, nonce11, aad, pt, tagLen)
	var diff byte
	for i := 0; i < tagLen; i++ {
		diff |= (t[i] ^ s0[i]) ^ ciphertext[ctLen+i]
	}
	if diff != 0 {
		return nil, errors.New(core.Tr("AES-CCM 完整性校验失败", "AES-CCM integrity check failed"))
	}
	return pt, nil
}

// ComputeAHGMAC computes the 16-byte AES-GMAC tag for AH (RFC 4543 §4).
func ComputeAHGMAC(ig IntegSpec, keyMat, iv8, aad []byte) ([]byte, error) {
	if len(keyMat) != ig.KeyLen || len(iv8) != 8 {
		return nil, errors.New(core.Tr("AH AES-GMAC 密钥/IV 长度非法", "Invalid AH AES-GMAC key/IV length"))
	}
	key := keyMat[:ig.KeyLen-4]
	salt := keyMat[ig.KeyLen-4:]
	nonce := make([]byte, 12)
	copy(nonce[0:4], salt)
	copy(nonce[4:12], iv8)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithTagSize(blk, 16)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, nil, aad), nil
}

func AllEncrNames() []string {
	out := make([]string, 0, len(encrRegistry))
	for _, s := range encrRegistry {
		out = append(out, s.Name)
	}
	return out
}

func AllPRFNames() []string {
	out := make([]string, 0, len(prfRegistry))
	for _, s := range prfRegistry {
		out = append(out, s.Name)
	}
	return out
}

func AllIntegNames() []string {
	out := make([]string, 0, len(integRegistry))
	for _, s := range integRegistry {
		out = append(out, s.Name)
	}
	return out
}
