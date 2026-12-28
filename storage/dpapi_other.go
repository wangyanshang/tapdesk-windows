//go:build !windows

package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
)

// LocalAEADProtector is a non-Windows test/fallback protector using AES-256-GCM.
type LocalAEADProtector struct {
	key [32]byte
}

// NewPlatformProtector returns an AES-256-GCM protector derived from user/host context on non-Windows builds.
func NewPlatformProtector() Protector {
	host, _ := os.Hostname()
	seed := "MacTapWindows-LocalProtector-v1|" + host + "|" + os.Getenv("USER")
	return &LocalAEADProtector{
		key: sha256.Sum256([]byte(seed)),
	}
}

func (p *LocalAEADProtector) Protect(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(p.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (p *LocalAEADProtector) Unprotect(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(p.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}
