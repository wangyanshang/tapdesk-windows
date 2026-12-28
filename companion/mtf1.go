package companion

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
)

// MTF1 clean-room LAN streaming protocol constants matching TapDesk Mac Companion MTF1Protocol byte-for-byte.
const (
	MTF1HandshakeLength         = 84
	MTF1MinFrameBodyLength      = 25
	MTF1MaxFrameBodyLength      = 327_680
	MTF1MaxChunkSize            = 262_144
	MTF1ProgressAckIntervalByte = 1_048_576
	MTF1ProgressAckChunkCadence = 4

	MTF1TypeOffer       byte = 0x01
	MTF1TypeAccept      byte = 0x02
	MTF1TypeReject      byte = 0x03
	MTF1TypeChunk       byte = 0x04
	MTF1TypeProgressAck byte = 0x05
	MTF1TypeFinish      byte = 0x06
	MTF1TypeComplete    byte = 0x07
	MTF1TypeCancel      byte = 0x08

	mtf1HKDFInfoC2S = "MacTap-File-v1-C2S"
	mtf1HKDFInfoS2C = "MacTap-File-v1-S2C"
)

var (
	MTF1Magic          = [4]byte{'M', 'T', 'F', '1'}
	mtf1ClientTagPfx   = []byte("MTF1-C")
	mtf1ServerTagPfx   = []byte("MTF1-S")
	mtf1NoncePrefixC2S = [4]byte{'C', '2', 'S', 0x00}
	mtf1NoncePrefixS2C = [4]byte{'S', '2', 'C', 0x00}
)

var (
	ErrMTF1InvalidMagic        = errors.New("mtf1: invalid magic")
	ErrMTF1InvalidHandshakeLen = errors.New("mtf1: handshake must be 84 bytes")
	ErrMTF1ClientTagMismatch   = errors.New("mtf1: ClientHello HMAC mismatch")
	ErrMTF1ServerTagMismatch   = errors.New("mtf1: ServerHello HMAC mismatch")
	ErrMTF1BodyLenOutOfBounds  = errors.New("mtf1: frame body length out of bounds")
	ErrMTF1SequenceMismatch    = errors.New("mtf1: sequence mismatch")
	ErrMTF1DecryptionFailed    = errors.New("mtf1: AES-256-GCM decryption failed")
)

type MTF1OfferPayload struct {
	TransferID     string `json:"transferId"`
	Direction      string `json:"direction"`
	Purpose        string `json:"purpose"`
	FileName       string `json:"fileName,omitempty"`
	MimeType       string `json:"mimeType,omitempty"`
	TotalBytes     *int64 `json:"totalBytes,omitempty"`
	ChunkSize      *int   `json:"chunkSize,omitempty"`
	ClipHash       string `json:"clipHash,omitempty"`
	OriginDeviceID string `json:"originDeviceId,omitempty"`
}

type MTF1AcceptPayload struct {
	TransferID     string `json:"transferId"`
	MaxChunkSize   int    `json:"maxChunkSize"`
	FileName       string `json:"fileName,omitempty"`
	MimeType       string `json:"mimeType,omitempty"`
	TotalBytes     *int64 `json:"totalBytes,omitempty"`
	AvailableBytes *int64 `json:"availableBytes,omitempty"`
}

type MTF1RejectPayload struct {
	TransferID string `json:"transferId"`
	Code       string `json:"code"`
	Message    string `json:"message"`
}

type MTF1ProgressAckPayload struct {
	TransferID    string `json:"transferId"`
	ReceivedBytes int64  `json:"receivedBytes"`
}

type MTF1FinishPayload struct {
	TransferID string `json:"transferId"`
	SHA256     string `json:"sha256"`
}

type MTF1CompletePayload struct {
	TransferID string `json:"transferId"`
	SavedName  string `json:"savedName,omitempty"`
	ByteSize   int64  `json:"byteSize"`
}

type MTF1CancelPayload struct {
	TransferID string `json:"transferId"`
	Reason     string `json:"reason,omitempty"`
}

// MTF1StreamCipher is the full-duplex AES-256-GCM frame cipher for MTF1 streams.
type MTF1StreamCipher struct {
	isServer        bool
	sendGCM         cipher.AEAD
	recvGCM         cipher.AEAD
	sendNoncePrefix [4]byte
	recvNoncePrefix [4]byte

	sendMu          sync.Mutex
	recvMu          sync.Mutex
	nextSendSeq     uint64
	expectedRecvSeq uint64
}

func newMTF1StreamCipher(isServer bool, c2sKey, s2cKey []byte) (*MTF1StreamCipher, error) {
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
	if isServer {
		return &MTF1StreamCipher{
			isServer:        true,
			sendGCM:         s2cGCM,
			recvGCM:         c2sGCM,
			sendNoncePrefix: mtf1NoncePrefixS2C,
			recvNoncePrefix: mtf1NoncePrefixC2S,
		}, nil
	}
	return &MTF1StreamCipher{
		isServer:        false,
		sendGCM:         c2sGCM,
		recvGCM:         s2cGCM,
		sendNoncePrefix: mtf1NoncePrefixC2S,
		recvNoncePrefix: mtf1NoncePrefixS2C,
	}, nil
}

func deriveMTF1DirectionalKeys(priv *ecdh.PrivateKey, peerPub *ecdh.PublicKey, sharedKey, clientNonce, serverNonce []byte) (c2sKey, s2cKey []byte, err error) {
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

	c2sKey, err = hkdf.Key(sha256.New, ikm, salt, mtf1HKDFInfoC2S, 32)
	if err != nil {
		return nil, nil, err
	}
	s2cKey, err = hkdf.Key(sha256.New, ikm, salt, mtf1HKDFInfoS2C, 32)
	if err != nil {
		return nil, nil, err
	}
	return c2sKey, s2cKey, nil
}

// AcceptMTF1Handshake validates an 84B ClientHello and returns (84B ServerHello, serverCipher).
func AcceptMTF1Handshake(clientHello, sharedKey []byte) ([]byte, *MTF1StreamCipher, error) {
	if len(sharedKey) != KeyByteCount {
		return nil, nil, ErrInvalidKeyLength
	}
	if len(clientHello) != MTF1HandshakeLength {
		return nil, nil, ErrMTF1InvalidHandshakeLen
	}
	if [4]byte(clientHello[0:4]) != MTF1Magic {
		return nil, nil, ErrMTF1InvalidMagic
	}

	clientNonce := clientHello[4:20]
	clientPubRaw := clientHello[20:52]
	clientTag := clientHello[52:84]

	mac := hmac.New(sha256.New, sharedKey)
	mac.Write(mtf1ClientTagPfx)
	mac.Write(clientNonce)
	mac.Write(clientPubRaw)
	if !hmac.Equal(clientTag, mac.Sum(nil)) {
		return nil, nil, ErrMTF1ClientTagMismatch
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
	smac.Write(mtf1ServerTagPfx)
	smac.Write(serverNonce)
	smac.Write(serverPubRaw)
	smac.Write(clientNonce)
	smac.Write(clientPubRaw)
	serverTag := smac.Sum(nil)

	serverHello := make([]byte, MTF1HandshakeLength)
	copy(serverHello[0:4], MTF1Magic[:])
	copy(serverHello[4:20], serverNonce)
	copy(serverHello[20:52], serverPubRaw)
	copy(serverHello[52:84], serverTag)

	c2sKey, s2cKey, err := deriveMTF1DirectionalKeys(serverPriv, clientPub, sharedKey, clientNonce, serverNonce)
	if err != nil {
		return nil, nil, err
	}
	c, err := newMTF1StreamCipher(true, c2sKey, s2cKey)
	if err != nil {
		return nil, nil, err
	}
	return serverHello, c, nil
}

// MTF1ClientHandshake is a client-side handshake helper for tests & interop verification.
type MTF1ClientHandshake struct {
	SharedKey   []byte
	ClientNonce []byte
	ClientPriv  *ecdh.PrivateKey
	ClientHello []byte
}

func NewMTF1ClientHandshake(sharedKey []byte) (*MTF1ClientHandshake, error) {
	if len(sharedKey) != KeyByteCount {
		return nil, ErrInvalidKeyLength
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
	mac.Write(mtf1ClientTagPfx)
	mac.Write(nonce)
	mac.Write(pubRaw)
	tag := mac.Sum(nil)

	hello := make([]byte, MTF1HandshakeLength)
	copy(hello[0:4], MTF1Magic[:])
	copy(hello[4:20], nonce)
	copy(hello[20:52], pubRaw)
	copy(hello[52:84], tag)

	return &MTF1ClientHandshake{
		SharedKey:   append([]byte(nil), sharedKey...),
		ClientNonce: nonce,
		ClientPriv:  priv,
		ClientHello: hello,
	}, nil
}

func (h *MTF1ClientHandshake) Complete(serverHello []byte) (*MTF1StreamCipher, error) {
	if len(serverHello) != MTF1HandshakeLength {
		return nil, ErrMTF1InvalidHandshakeLen
	}
	if [4]byte(serverHello[0:4]) != MTF1Magic {
		return nil, ErrMTF1InvalidMagic
	}
	serverNonce := serverHello[4:20]
	serverPubRaw := serverHello[20:52]
	serverTag := serverHello[52:84]
	clientPubRaw := h.ClientPriv.PublicKey().Bytes()

	mac := hmac.New(sha256.New, h.SharedKey)
	mac.Write(mtf1ServerTagPfx)
	mac.Write(serverNonce)
	mac.Write(serverPubRaw)
	mac.Write(h.ClientNonce)
	mac.Write(clientPubRaw)
	if !hmac.Equal(serverTag, mac.Sum(nil)) {
		return nil, ErrMTF1ServerTagMismatch
	}
	serverPub, err := ecdh.X25519().NewPublicKey(serverPubRaw)
	if err != nil {
		return nil, err
	}
	c2sKey, s2cKey, err := deriveMTF1DirectionalKeys(h.ClientPriv, serverPub, h.SharedKey, h.ClientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	return newMTF1StreamCipher(false, c2sKey, s2cKey)
}

func ParseMTF1BodyLength(hdr4 []byte) (int, error) {
	if len(hdr4) != 4 {
		return 0, ErrMTF1BodyLenOutOfBounds
	}
	n := int(binary.BigEndian.Uint32(hdr4))
	if n < MTF1MinFrameBodyLength || n > MTF1MaxFrameBodyLength {
		return 0, ErrMTF1BodyLenOutOfBounds
	}
	return n, nil
}

func (c *MTF1StreamCipher) SealFrame(frameType byte, payload []byte) ([]byte, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.nextSendSeq == math.MaxUint64 {
		return nil, errors.New("mtf1: sequence exhausted")
	}
	bodyLen := 8 + 1 + len(payload) + 16
	if bodyLen < MTF1MinFrameBodyLength || bodyLen > MTF1MaxFrameBodyLength {
		return nil, ErrMTF1BodyLenOutOfBounds
	}

	seq := c.nextSendSeq
	var nonce [12]byte
	copy(nonce[0:4], c.sendNoncePrefix[:])
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	var aad [9]byte
	binary.BigEndian.PutUint64(aad[0:8], seq)
	aad[8] = frameType

	sealed := c.sendGCM.Seal(nil, nonce[:], payload, aad[:])
	c.nextSendSeq++

	wire := make([]byte, 4+bodyLen)
	binary.BigEndian.PutUint32(wire[0:4], uint32(bodyLen))
	copy(wire[4:12], aad[0:8])
	wire[12] = frameType
	copy(wire[13:], sealed)
	return wire, nil
}

func (c *MTF1StreamCipher) SealJSONFrame(frameType byte, v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return c.SealFrame(frameType, raw)
}

func (c *MTF1StreamCipher) OpenBody(body []byte) (byte, []byte, error) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if len(body) < MTF1MinFrameBodyLength || len(body) > MTF1MaxFrameBodyLength {
		return 0, nil, ErrMTF1BodyLenOutOfBounds
	}
	seq := binary.BigEndian.Uint64(body[0:8])
	if seq != c.expectedRecvSeq {
		return 0, nil, fmt.Errorf("%w: expected %d got %d", ErrMTF1SequenceMismatch, c.expectedRecvSeq, seq)
	}
	frameType := body[8]
	if frameType < MTF1TypeOffer || frameType > MTF1TypeCancel {
		return 0, nil, fmt.Errorf("mtf1: unknown frame type 0x%02X", frameType)
	}
	var nonce [12]byte
	copy(nonce[0:4], c.recvNoncePrefix[:])
	copy(nonce[4:12], body[0:8])

	pt, err := c.recvGCM.Open(nil, nonce[:], body[9:], body[0:9])
	if err != nil {
		return 0, nil, ErrMTF1DecryptionFailed
	}
	c.expectedRecvSeq++
	return frameType, pt, nil
}

func LowerHexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
