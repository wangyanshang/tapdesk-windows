package rfb

import (
	"crypto/des"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math/bits"
)

const (
	SecurityTypeInvalid uint8 = 0
	SecurityTypeNone    uint8 = 1 // NEVER offered by this server
	SecurityTypeVNCAuth uint8 = 2 // RFC 6143 VNC Authentication (DES with bit-reversed key)
)

// ReverseByteBits reverses the 8 bits of b as required by RFC 6143 VNC DES authentication.
func ReverseByteBits(b byte) byte {
	return bits.Reverse8(b)
}

// VNCAuthEncrypt encrypts a 16-byte challenge using DES-ECB with the bit-reversed 8-byte key
// derived from secret (truncated or zero-padded to 8 bytes).
func VNCAuthEncrypt(challenge []byte, secret string) ([]byte, error) {
	if len(challenge) != 16 {
		return nil, errors.New("rfb: VNC challenge must be exactly 16 bytes")
	}
	var key [8]byte
	for i := 0; i < len(secret) && i < 8; i++ {
		key[i] = ReverseByteBits(secret[i])
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()

	block, err := des.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out[0:8], challenge[0:8])
	block.Encrypt(out[8:16], challenge[8:16])
	return out, nil
}

// VerifyVNCAuth verifies a client's 16-byte DES response against challenge and secret in constant time.
func VerifyVNCAuth(challenge, response []byte, secret string) bool {
	if len(challenge) != 16 || len(response) != 16 {
		return false
	}
	expected, err := VNCAuthEncrypt(challenge, secret)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(expected, response) == 1
}

// NewVNCChallenge generates 16 cryptographically random challenge bytes.
func NewVNCChallenge() ([]byte, error) {
	ch := make([]byte, 16)
	if _, err := rand.Read(ch); err != nil {
		return nil, err
	}
	return ch, nil
}
