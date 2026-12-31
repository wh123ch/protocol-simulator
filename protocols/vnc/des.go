package vnc

import (
	"crypto/des"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/bits"
)

const VNCAuthChallengeLen = 16

// VNCDESKey derives the 8-byte FIPS 46-3 DES key from a VNC password.
// Per rfbproto.rst (L484-487) and RealVNC/TigerVNC/noVNC interop standard:
//   - Truncate password to 8 bytes, or right-pad with 0x00 to 8 bytes.
//   - Reverse the bit order of every byte (LSB becomes first bit; original MSB
//     becomes bit 0 which crypto/des discards as the parity bit).
func VNCDESKey(password string) [8]byte {
	var key [8]byte
	copy(key[:], password)
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	return key
}

// EncryptVNCChallenge encrypts a 16-byte RFB challenge using DES-ECB (two
// independent 8-byte blocks) with the bit-reversed VNC password key.
func EncryptVNCChallenge(password string, challenge [VNCAuthChallengeLen]byte) ([VNCAuthChallengeLen]byte, error) {
	var resp [VNCAuthChallengeLen]byte
	key := VNCDESKey(password)
	block, err := des.NewCipher(key[:])
	if err != nil {
		return resp, fmt.Errorf("des cipher: %w", err)
	}
	block.Encrypt(resp[0:8], challenge[0:8])
	block.Encrypt(resp[8:16], challenge[8:16])
	return resp, nil
}

// GenerateVNCChallenge returns 16 cryptographically random bytes.
func GenerateVNCChallenge() ([VNCAuthChallengeLen]byte, error) {
	var ch [VNCAuthChallengeLen]byte
	_, err := rand.Read(ch[:])
	return ch, err
}

// VerifyVNCResponse checks resp against the expected DES-ECB encryption of
// challenge using constant-time comparison.
func VerifyVNCResponse(password string, challenge, resp [VNCAuthChallengeLen]byte) bool {
	expected, err := EncryptVNCChallenge(password, challenge)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(expected[:], resp[:]) == 1
}
