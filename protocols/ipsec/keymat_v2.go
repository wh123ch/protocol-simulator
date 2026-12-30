package ipsec

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"net"

	"protosim/core"
)

// IKEv2Keys holds the 7 derived IKE SA keys (RFC 7296 §2.14).
type IKEv2Keys struct {
	SKEYSEED []byte
	SKd      []byte
	SKai     []byte
	SKar     []byte
	SKei     []byte // incl. AEAD/CTR salt
	SKer     []byte // incl. AEAD/CTR salt
	SKpi     []byte
	SKpr     []byte
}

// sKeySeedNonce applies the fixed-key PRF exception for AES-XCBC/CMAC-PRF-128 (RFC 4434 / strongSwan keymat_v2.c:315-333).
func sKeySeedNonce(prf PRFSpec, ni, nr []byte) []byte {
	if prf.FixedNonce {
		half := prf.KeyLen / 2
		ln := ni
		if len(ln) > half {
			ln = ln[:half]
		}
		rn := nr
		if len(rn) > half {
			rn = rn[:half]
		}
		out := make([]byte, 0, len(ln)+len(rn))
		out = append(out, ln...)
		out = append(out, rn...)
		return out
	}
	out := make([]byte, 0, len(ni)+len(nr))
	out = append(out, ni...)
	out = append(out, nr...)
	return out
}

func expandV2SK(prf PRFSpec, encr EncrSpec, integ IntegSpec, skeyseed, seed []byte) (*IKEv2Keys, error) {
	intLen := integ.KeyLen
	if encr.AEAD {
		intLen = 0
	}
	encLen := encr.KeyMatLen()
	total := 3*prf.KeyLen + 2*intLen + 2*encLen
	km, err := ComputePRFPlus(prf, skeyseed, seed, total)
	if err != nil {
		return nil, err
	}
	off := 0
	take := func(n int) []byte {
		b := append([]byte(nil), km[off:off+n]...)
		off += n
		return b
	}
	return &IKEv2Keys{
		SKEYSEED: append([]byte(nil), skeyseed...),
		SKd:      take(prf.KeyLen),
		SKai:     take(intLen),
		SKar:     take(intLen),
		SKei:     take(encLen),
		SKer:     take(encLen),
		SKpi:     take(prf.KeyLen),
		SKpr:     take(prf.KeyLen),
	}, nil
}

// DeriveIKEv2Keys computes initial IKE_SA_INIT SKEYSEED and SK_* (RFC 7296 §2.14).
func DeriveIKEv2Keys(prf PRFSpec, encr EncrSpec, integ IntegSpec, ni, nr, gir []byte, spii, spir [8]byte) (*IKEv2Keys, error) {
	key := sKeySeedNonce(prf, ni, nr)
	skeyseed, err := ComputePRF(prf, key, gir)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, 0, len(ni)+len(nr)+16)
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	seed = append(seed, spii[:]...)
	seed = append(seed, spir[:]...)
	return expandV2SK(prf, encr, integ, skeyseed, seed)
}

// AdvanceIKEv2IntermediateKeys updates SKEYSEED(n) and SK_* after an RFC 9370 IKE_INTERMEDIATE KE round.
func AdvanceIKEv2IntermediateKeys(prf PRFSpec, encr EncrSpec, integ IntegSpec, oldSKd, skN, ni, nr []byte, spii, spir [8]byte) (*IKEv2Keys, error) {
	in := make([]byte, 0, len(skN)+len(ni)+len(nr))
	in = append(in, skN...)
	in = append(in, ni...)
	in = append(in, nr...)
	skeyseed, err := ComputePRF(prf, oldSKd, in)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, 0, len(ni)+len(nr)+16)
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	seed = append(seed, spii[:]...)
	seed = append(seed, spir[:]...)
	return expandV2SK(prf, encr, integ, skeyseed, seed)
}

// RekeyIKEv2Keys computes new IKE SA keys during CREATE_CHILD_SA rekey (RFC 7296 §2.18).
// Set strongSwanCompat=true to match strongSwan keymat_v2.c:351-378 (uses oldPRF for prf+ too).
func RekeyIKEv2Keys(oldPRF, newPRF PRFSpec, newEncr EncrSpec, newInteg IntegSpec, oldSKd, girNew, ni, nr []byte, newSPIi, newSPIr [8]byte, strongSwanCompat bool) (*IKEv2Keys, error) {
	in := make([]byte, 0, len(girNew)+len(ni)+len(nr))
	in = append(in, girNew...)
	in = append(in, ni...)
	in = append(in, nr...)
	skeyseed, err := ComputePRF(oldPRF, oldSKd, in)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, 0, len(ni)+len(nr)+16)
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	seed = append(seed, newSPIi[:]...)
	seed = append(seed, newSPIr[:]...)
	prfPlus := newPRF
	if strongSwanCompat {
		prfPlus = oldPRF
	}
	return expandV2SK(prfPlus, newEncr, newInteg, skeyseed, seed)
}

// ApplyPPK mixes a post-quantum Preshared Key into SK_d, SK_pi, SK_pr (RFC 8784 §3).
func ApplyPPK(prf PRFSpec, keys *IKEv2Keys, ppk []byte) error {
	if len(ppk) == 0 {
		return errors.New(core.Tr("RFC 8784: PPK 不能为空", "RFC 8784: PPK must not be empty"))
	}
	var err error
	if keys.SKd, err = ComputePRFPlus(prf, ppk, keys.SKd, prf.KeyLen); err != nil {
		return err
	}
	if keys.SKpi, err = ComputePRFPlus(prf, ppk, keys.SKpi, prf.KeyLen); err != nil {
		return err
	}
	if keys.SKpr, err = ComputePRFPlus(prf, ppk, keys.SKpr, prf.KeyLen); err != nil {
		return err
	}
	return nil
}

// UpdateIntAuth chains RFC 9242 §3.3.2 IntAuth for one direction of IKE_INTERMEDIATE.
func UpdateIntAuth(prf PRFSpec, skP, prevIntAuth, plainHeaderAndPayloads []byte) ([]byte, error) {
	buf := make([]byte, 0, len(prevIntAuth)+len(plainHeaderAndPayloads))
	buf = append(buf, prevIntAuth...)
	buf = append(buf, plainHeaderAndPayloads...)
	return ComputePRF(prf, skP, buf)
}

// ComputeV2AuthPSK computes RFC 7296 §2.15 PSK AUTH data.
// intAuth may be nil when no IKE_INTERMEDIATE exchanges occurred.
func ComputeV2AuthPSK(prf PRFSpec, psk, realMsg, peerNonce, skP, idBody, intAuth []byte) ([]byte, error) {
	macID, err := ComputePRF(prf, skP, idBody)
	if err != nil {
		return nil, err
	}
	signed := make([]byte, 0, len(realMsg)+len(peerNonce)+len(macID)+len(intAuth))
	signed = append(signed, realMsg...)
	signed = append(signed, peerNonce...)
	signed = append(signed, macID...)
	signed = append(signed, intAuth...)

	innerKey, err := ComputePRF(prf, psk, []byte("Key Pad for IKEv2"))
	if err != nil {
		return nil, err
	}
	return ComputePRF(prf, innerKey, signed)
}

// DeriveV2ChildKeys derives ENCR_i | INTEG_i | ENCR_r | INTEG_r per RFC 7296 §2.17 (+ optional RFC 9370 extraKEs).
func DeriveV2ChildKeys(prf PRFSpec, skD, girPFS, ni, nr []byte, extraKEs [][]byte, encr EncrSpec, integ IntegSpec) (encI, intI, encR, intR []byte, err error) {
	seed := make([]byte, 0, len(girPFS)+len(ni)+len(nr)+64)
	seed = append(seed, girPFS...)
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	for _, s := range extraKEs {
		seed = append(seed, s...)
	}
	encLen := encr.KeyMatLen()
	intLen := integ.KeyLen
	if encr.AEAD {
		intLen = 0
	}
	km, err := ComputePRFPlus(prf, skD, seed, 2*(encLen+intLen))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	off := 0
	encI = append([]byte(nil), km[off:off+encLen]...)
	off += encLen
	intI = append([]byte(nil), km[off:off+intLen]...)
	off += intLen
	encR = append([]byte(nil), km[off:off+encLen]...)
	off += encLen
	intR = append([]byte(nil), km[off:off+intLen]...)
	return encI, intI, encR, intR, nil
}

// ComputeV2NATD computes SHA1(SPIi | SPIr | IP | Port) per RFC 7296 §2.23.
func ComputeV2NATD(spii, spir [8]byte, ip net.IP, port int) []byte {
	h := sha1.New()
	h.Write(spii[:])
	h.Write(spir[:])
	if v4 := ip.To4(); v4 != nil {
		h.Write(v4)
	} else {
		h.Write(ip.To16())
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	h.Write(pb[:])
	return h.Sum(nil)
}

// --- RFC 8019 §7 / §8 Puzzle Solving & Verification ---

func trailingZeroBits(b []byte) int {
	cnt := 0
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == 0 {
			cnt += 8
			continue
		}
		for bit := 0; bit < 8; bit++ {
			if (b[i] & (1 << uint(bit))) == 0 {
				cnt++
			} else {
				return cnt
			}
		}
	}
	return cnt
}

// SolvePuzzle finds 4 distinct equal-length keys K_1..K_4 such that PRF(K_i, challenge) ends in >= zbc zero bits.
func SolvePuzzle(prf PRFSpec, challenge []byte, zbc int) ([]byte, error) {
	if zbc <= 0 {
		zbc = 8
	}
	if zbc > 22 {
		return nil, errors.New(core.Tr("RFC 8019 Puzzle 难度超出模拟器上限 (22 bits)", "RFC 8019 puzzle difficulty exceeds simulator limit (22 bits)"))
	}
	kLen := prf.KeyLen
	if kLen <= 0 {
		kLen = 16
	}
	out := make([]byte, 0, 4*kLen)
	seen := make(map[string]bool)
	var counter uint64
	key := make([]byte, kLen)
	for len(out) < 4*kLen {
		binary.BigEndian.PutUint64(key[kLen-8:], counter)
		counter++
		tag, err := ComputePRF(prf, key, challenge)
		if err != nil {
			return nil, err
		}
		if trailingZeroBits(tag) >= zbc && !seen[string(key)] {
			seen[string(key)] = true
			out = append(out, key...)
		}
		if counter > 1<<26 {
			return nil, errors.New(core.Tr("RFC 8019 Puzzle 求解超时", "RFC 8019 puzzle solving timed out"))
		}
	}
	return out, nil
}

// VerifyPuzzle verifies an RFC 8019 PS payload (4 equal-length distinct keys).
func VerifyPuzzle(prf PRFSpec, challenge, psData []byte, zbc int) bool {
	if len(psData) == 0 || len(psData)%4 != 0 || zbc <= 0 {
		return false
	}
	kLen := len(psData) / 4
	seen := make(map[string]bool, 4)
	for i := 0; i < 4; i++ {
		k := psData[i*kLen : (i+1)*kLen]
		if seen[string(k)] {
			return false
		}
		seen[string(k)] = true
		tag, err := ComputePRF(prf, k, challenge)
		if err != nil || trailingZeroBits(tag) < zbc {
			return false
		}
	}
	return true
}
