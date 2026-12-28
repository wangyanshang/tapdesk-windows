package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
)

const (
	MT3EHandshakeLength        = 84
	MT3EMaxPlaintextChunkBytes = 256 * 1024
	DefaultRelayBaseURL        = "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/"
	hostAuthDomain             = "MacTap-Relay-HostAuth-v3"
	codeSlotPrefix             = "MacTap-CodeSlot-v3:"
	mt3eHKDFInfoC2S            = "MacTap-Tunnel-v3-C2S"
	mt3eHKDFInfoS2C            = "MacTap-Tunnel-v3-S2C"
)

var (
	MT3EMagic          = [4]byte{'M', 'T', '3', 'E'}
	mt3eClientTagPfx   = []byte("MT3E-C")
	mt3eServerTagPfx   = []byte("MT3E-S")
	mt3eNoncePrefixC2S = [4]byte{'C', '2', 'S', 0x00}
	mt3eNoncePrefixS2C = [4]byte{'S', '2', 'C', 0x00}
)

var (
	ErrInvalidSharedKey        = errors.New("mt3e: sharedKey must be 32 bytes")
	ErrInvalidHandshakeLength  = errors.New("mt3e: handshake must be 84 bytes")
	ErrInvalidMagic            = errors.New("mt3e: invalid magic")
	ErrClientTagMismatch       = errors.New("mt3e: ClientHello HMAC mismatch")
	ErrServerTagMismatch       = errors.New("mt3e: ServerHello HMAC mismatch")
	ErrMalformedFrame          = errors.New("mt3e: malformed data frame")
	ErrSequenceMismatch        = errors.New("mt3e: sequence mismatch")
	ErrDecryptionFailed        = errors.New("mt3e: AES-256-GCM decryption failed")
)

// HostAuthToken computes Base64Std(SHA256(sharedKey || "MacTap-Relay-HostAuth-v3")).
func HostAuthToken(sharedKey []byte) string {
	h := sha256.New()
	h.Write(sharedKey)
	h.Write([]byte(hostAuthDomain))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// PairSlotHash computes Base64RawURL(SHA256("MacTap-CodeSlot-v3:" || sixDigitCode)).
func PairSlotHash(sixDigitCode string) string {
	sum := sha256.Sum256([]byte(codeSlotPrefix + sixDigitCode))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MT3ECipher implements full-duplex E2EE tunnel encryption: wire = [8B BE seq][ciphertext][16B GCM tag].
type MT3ECipher struct {
	isHost          bool
	sendGCM         cipher.AEAD
	recvGCM         cipher.AEAD
	sendNoncePrefix [4]byte
	recvNoncePrefix [4]byte

	sendMu          sync.Mutex
	recvMu          sync.Mutex
	nextSendSeq     uint64
	expectedRecvSeq uint64
}

func newMT3ECipher(isHost bool, c2sKey, s2cKey []byte) (*MT3ECipher, error) {
	c2sBlock, err := aes.NewCipher(c2sKey)
	if err != nil {
		return nil, err
	}
	c2sGCM, err := cipher.NewGCM(c2sBlock)
	if err != nil {
		return nil, err
	}
	s2cBlock, err := aes.NewCipher(s2cKey)
	if err != nil {
		return nil, err
	}
	s2cGCM, err := cipher.NewGCM(s2cBlock)
	if err != nil {
		return nil, err
	}
	if isHost {
		return &MT3ECipher{
			isHost:          true,
			sendGCM:         s2cGCM,
			recvGCM:         c2sGCM,
			sendNoncePrefix: mt3eNoncePrefixS2C,
			recvNoncePrefix: mt3eNoncePrefixC2S,
		}, nil
	}
	return &MT3ECipher{
		isHost:          false,
		sendGCM:         c2sGCM,
		recvGCM:         s2cGCM,
		sendNoncePrefix: mt3eNoncePrefixC2S,
		recvNoncePrefix: mt3eNoncePrefixS2C,
	}, nil
}

func deriveMT3EDirectionalKeys(priv *ecdh.PrivateKey, peerPub *ecdh.PublicKey, sharedKey, clientNonce, serverNonce []byte) (c2sKey, s2cKey []byte, err error) {
	ecdhRaw, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, nil, err
	}
	ikm := make([]byte, 0, len(ecdhRaw)+len(sharedKey))
	ikm = append(ikm, ecdhRaw...)
	ikm = append(ikm, sharedKey...)

	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	c2sKey, err = hkdf.Key(sha256.New, ikm, salt, mt3eHKDFInfoC2S, 32)
	if err != nil {
		return nil, nil, err
	}
	s2cKey, err = hkdf.Key(sha256.New, ikm, salt, mt3eHKDFInfoS2C, 32)
	if err != nil {
		return nil, nil, err
	}
	return c2sKey, s2cKey, nil
}

// AcceptHandshake validates an 84B MT3E ClientHello and returns (84B ServerHello, hostCipher).
func AcceptHandshake(clientHello, sharedKey []byte) ([]byte, *MT3ECipher, error) {
	if len(sharedKey) != 32 {
		return nil, nil, ErrInvalidSharedKey
	}
	if len(clientHello) != MT3EHandshakeLength {
		return nil, nil, ErrInvalidHandshakeLength
	}
	if [4]byte(clientHello[0:4]) != MT3EMagic {
		return nil, nil, ErrInvalidMagic
	}

	clientNonce := clientHello[4:20]
	clientPubRaw := clientHello[20:52]
	clientTag := clientHello[52:84]

	mac := hmac.New(sha256.New, sharedKey)
	mac.Write(mt3eClientTagPfx)
	mac.Write(clientNonce)
	mac.Write(clientPubRaw)
	if !hmac.Equal(clientTag, mac.Sum(nil)) {
		return nil, nil, ErrClientTagMismatch
	}
	clientPub, err := ecdh.X25519().NewPublicKey(clientPubRaw)
	if err != nil {
		return nil, nil, err
	}

	serverNonce := make([]byte, 16)
	if _, err := rand.Read(serverNonce); err != nil {
		return nil, nil, err
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serverPubRaw := serverPriv.PublicKey().Bytes()

	smac := hmac.New(sha256.New, sharedKey)
	smac.Write(mt3eServerTagPfx)
	smac.Write(serverNonce)
	smac.Write(serverPubRaw)
	smac.Write(clientNonce)
	smac.Write(clientPubRaw)
	serverTag := smac.Sum(nil)

	serverHello := make([]byte, MT3EHandshakeLength)
	copy(serverHello[0:4], MT3EMagic[:])
	copy(serverHello[4:20], serverNonce)
	copy(serverHello[20:52], serverPubRaw)
	copy(serverHello[52:84], serverTag)

	c2sKey, s2cKey, err := deriveMT3EDirectionalKeys(serverPriv, clientPub, sharedKey, clientNonce, serverNonce)
	if err != nil {
		return nil, nil, err
	}
	c, err := newMT3ECipher(true, c2sKey, s2cKey)
	if err != nil {
		return nil, nil, err
	}
	return serverHello, c, nil
}

// ClientHandshake is a client-side MT3E handshake helper for unit & live E2E tests.
type ClientHandshake struct {
	SharedKey   []byte
	ClientNonce []byte
	ClientPriv  *ecdh.PrivateKey
	ClientHello []byte
}

func NewClientHandshake(sharedKey []byte) (*ClientHandshake, error) {
	if len(sharedKey) != 32 {
		return nil, ErrInvalidSharedKey
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pubRaw := priv.PublicKey().Bytes()

	mac := hmac.New(sha256.New, sharedKey)
	mac.Write(mt3eClientTagPfx)
	mac.Write(nonce)
	mac.Write(pubRaw)
	tag := mac.Sum(nil)

	hello := make([]byte, MT3EHandshakeLength)
	copy(hello[0:4], MT3EMagic[:])
	copy(hello[4:20], nonce)
	copy(hello[20:52], pubRaw)
	copy(hello[52:84], tag)

	return &ClientHandshake{
		SharedKey:   append([]byte(nil), sharedKey...),
		ClientNonce: nonce,
		ClientPriv:  priv,
		ClientHello: hello,
	}, nil
}

func (h *ClientHandshake) Complete(serverHello []byte) (*MT3ECipher, error) {
	if len(serverHello) != MT3EHandshakeLength {
		return nil, ErrInvalidHandshakeLength
	}
	if [4]byte(serverHello[0:4]) != MT3EMagic {
		return nil, ErrInvalidMagic
	}
	serverNonce := serverHello[4:20]
	serverPubRaw := serverHello[20:52]
	serverTag := serverHello[52:84]
	clientPubRaw := h.ClientPriv.PublicKey().Bytes()

	mac := hmac.New(sha256.New, h.SharedKey)
	mac.Write(mt3eServerTagPfx)
	mac.Write(serverNonce)
	mac.Write(serverPubRaw)
	mac.Write(h.ClientNonce)
	mac.Write(clientPubRaw)
	if !hmac.Equal(serverTag, mac.Sum(nil)) {
		return nil, ErrServerTagMismatch
	}
	serverPub, err := ecdh.X25519().NewPublicKey(serverPubRaw)
	if err != nil {
		return nil, err
	}
	c2sKey, s2cKey, err := deriveMT3EDirectionalKeys(h.ClientPriv, serverPub, h.SharedKey, h.ClientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	return newMT3ECipher(false, c2sKey, s2cKey)
}

// Seal encrypts plaintext into [8B BE seq][ciphertext][16B GCM tag].
func (c *MT3ECipher) Seal(plaintext []byte) ([]byte, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.nextSendSeq == math.MaxUint64 {
		return nil, errors.New("mt3e: sequence exhausted")
	}
	seq := c.nextSendSeq
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)

	var nonce [12]byte
	copy(nonce[0:4], c.sendNoncePrefix[:])
	copy(nonce[4:12], seqBytes[:])

	sealed := c.sendGCM.Seal(nil, nonce[:], plaintext, seqBytes[:])
	c.nextSendSeq++

	wire := make([]byte, 8+len(sealed))
	copy(wire[0:8], seqBytes[:])
	copy(wire[8:], sealed)
	return wire, nil
}

// Open verifies monotonic seq + AEAD AAD and decrypts [8B BE seq][ciphertext][16B GCM tag].
func (c *MT3ECipher) Open(frame []byte) ([]byte, error) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if len(frame) < 24 {
		return nil, ErrMalformedFrame
	}
	seq := binary.BigEndian.Uint64(frame[0:8])
	if seq != c.expectedRecvSeq {
		return nil, fmt.Errorf("%w: expected %d got %d", ErrSequenceMismatch, c.expectedRecvSeq, seq)
	}
	var nonce [12]byte
	copy(nonce[0:4], c.recvNoncePrefix[:])
	copy(nonce[4:12], frame[0:8])

	pt, err := c.recvGCM.Open(nil, nonce[:], frame[8:], frame[0:8])
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	c.expectedRecvSeq++
	return pt, nil
}
