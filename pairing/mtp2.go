package pairing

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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"time"
)

const (
	ProtocolVersionV2       = 2
	PlatformWindows         = "windows"
	MaxMTP2PayloadLength    = 65536
	CodeValidityDuration    = 60 * time.Second
	CodeGraceDuration       = 10 * time.Second
	RateLimitMaxFailures    = 5
	RateLimitWindow         = 60 * time.Second
	RateLimitCooldown       = 60 * time.Second
	SharedKeyByteCount      = 32
	codeSlotPrefix          = "MacTap-CodeSlot-v3:"
	mtp2HKDFInfo            = "MacTap-Pair-v2"
)

var MTP2Magic = [4]byte{'M', 'T', 'P', '2'}

var (
	ErrInvalidMagic           = errors.New("mtp2: invalid magic header")
	ErrPayloadLengthOutOfBounds = errors.New("mtp2: payload length out of range")
	ErrMalformedFrame         = errors.New("mtp2: malformed frame")
	ErrServerProofMismatch    = errors.New("mtp2: server proof mismatch")
	ErrDecryptionFailed       = errors.New("mtp2: decryption failed")
	ErrInvalidBundleKey       = errors.New("mtp2: invalid sharedKey length")
)

// PairingCodeRequest matches COMPANION_PROTOCOL_V2 §2.3 byte-for-byte.
type PairingCodeRequest struct {
	V            int    `json:"v"`
	ClientID     string `json:"clientId"`
	DeviceName   string `json:"deviceName"`
	ClientPubKey string `json:"clientPubKey"`
	ClientNonce  string `json:"clientNonce"`
	ProofTag     string `json:"proofTag"`
}

// PairingCodeResponse matches COMPANION_PROTOCOL_V2 §2.3 byte-for-byte.
type PairingCodeResponse struct {
	V                 int    `json:"v"`
	OK                bool   `json:"ok"`
	Status            string `json:"status"`
	RemainingAttempts *int   `json:"remainingAttempts,omitempty"`
	RetryAfterSeconds *int   `json:"retryAfterSeconds,omitempty"`
	ServerPubKey      string `json:"serverPubKey,omitempty"`
	ServerProof       string `json:"serverProof,omitempty"`
	EncryptedBundle   string `json:"encryptedBundle,omitempty"`
}

// PairingBundle is sealed inside MTP2 ECDH+HKDF+AES-256-GCM.
// Pinned Shared Wire Contract:
// - Includes "platform": "windows"
// - Includes "rfbSecret" (8-char VNC Auth secret) and "rfbPort" (5900 or fallback 5901)
type PairingBundle struct {
	V             int      `json:"v"`
	Platform      string   `json:"platform"`
	HostID        string   `json:"hostId"`
	HostName      string   `json:"hostName"`
	SharedKey     string   `json:"sharedKey"`
	LANHosts      []string `json:"lanHosts"`
	TailscaleIP   string   `json:"tailscaleIP,omitempty"`
	IPv6Hosts     []string `json:"ipv6Hosts,omitempty"`
	RelayURL      string   `json:"relayUrl,omitempty"`
	CompanionPort uint16   `json:"companionPort"`
	RFBPort       uint16   `json:"rfbPort"`
	RFBSecret     string   `json:"rfbSecret"`
	MacUser       string   `json:"macUser"`
}

// SlotHashes carries salted one-way SHA-256 Base64URL hashes for /ws/host registration.
type SlotHashes struct {
	PairSlotHash     string
	PrevPairSlotHash string
}

// CodeSnapshot represents the current pairing code UI state.
type CodeSnapshot struct {
	Code                     string
	RemainingSeconds         int
	TotalValiditySeconds     int
	IsPairingEnabled         bool
	IsRateLimited            bool
	CooldownRemainingSeconds int
	FailedAttemptsInWindow   int
}

// FormattedCode returns "123 456" for UI display (never log this).
func (s CodeSnapshot) FormattedCode() string {
	if len(s.Code) != 6 {
		return "——— ———"
	}
	return s.Code[:3] + " " + s.Code[3:]
}

// PairSlotHash computes Base64URL_NoPad(SHA256("MacTap-CodeSlot-v3:" || sixDigitCode)).
func PairSlotHash(sixDigitCode string) string {
	sum := sha256.Sum256([]byte(codeSlotPrefix + sixDigitCode))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// DeriveProofKey computes SHA256(UTF8(code) || clientNonceRaw).
func DeriveProofKey(code string, clientNonceRaw []byte) []byte {
	h := sha256.New()
	h.Write([]byte(code))
	h.Write(clientNonceRaw)
	return h.Sum(nil)
}

// EncodeMTP2Frame serializes v into b"MTP2" + [4B BE len] + UTF-8 JSON.
func EncodeMTP2Frame(v any) ([]byte, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(payload) < 2 || len(payload) > MaxMTP2PayloadLength {
		return nil, ErrPayloadLengthOutOfBounds
	}
	frame := make([]byte, 8+len(payload))
	copy(frame[0:4], MTP2Magic[:])
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame, nil
}

// ParseMTP2Length validates the 4-byte BE JSON payload length.
func ParseMTP2Length(lengthBytes []byte) (int, error) {
	if len(lengthBytes) != 4 {
		return 0, ErrMalformedFrame
	}
	n := int(binary.BigEndian.Uint32(lengthBytes))
	if n < 2 || n > MaxMTP2PayloadLength {
		return 0, ErrPayloadLengthOutOfBounds
	}
	return n, nil
}

// DecodeMTP2Frame validates magic + length and decodes JSON into dst.
func DecodeMTP2Frame(frame []byte, dst any) error {
	if len(frame) < 10 {
		return ErrMalformedFrame
	}
	if frame[0] != MTP2Magic[0] || frame[1] != MTP2Magic[1] || frame[2] != MTP2Magic[2] || frame[3] != MTP2Magic[3] {
		return ErrInvalidMagic
	}
	n, err := ParseMTP2Length(frame[4:8])
	if err != nil {
		return err
	}
	if len(frame) != 8+n {
		return ErrMalformedFrame
	}
	return json.Unmarshal(frame[8:], dst)
}

// GenerateSixDigitCode produces a uniformly distributed CSPRNG 6-digit code "000000"-"999999".
func GenerateSixDigitCode() string {
	max := big.NewInt(1_000_000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return fmt.Sprintf("%06d", n.Int64())
}

type activeCode struct {
	code      string
	createdAt time.Time
	expiresAt time.Time
}

type graceCode struct {
	code       string
	graceUntil time.Time
}

// Manager implements the thread-safe MTP2 6-digit pairing state machine.
type Manager struct {
	mu                     sync.Mutex
	nowFn                  func() time.Time
	codeGenFn              func() string
	autoRotateOnExpiry     bool
	autoRotateAfterSuccess bool

	isPairingEnabled bool
	active           *activeCode
	grace            *graceCode
	failures         []time.Time
	cooldownUntil    *time.Time

	OnSnapshotChanged  func(CodeSnapshot)
	OnPairingSucceeded func(deviceName, clientID string)
}

// ManagerOption configures Manager (primarily for deterministic tests).
type ManagerOption func(*Manager)

func WithNowFunc(fn func() time.Time) ManagerOption {
	return func(m *Manager) { m.nowFn = fn }
}

func WithCodeGenFunc(fn func() string) ManagerOption {
	return func(m *Manager) { m.codeGenFn = fn }
}

func WithAutoRotate(onExpiry, afterSuccess bool) ManagerOption {
	return func(m *Manager) {
		m.autoRotateOnExpiry = onExpiry
		m.autoRotateAfterSuccess = afterSuccess
	}
}

func NewManager(opts ...ManagerOption) *Manager {
	m := &Manager{
		nowFn:                  time.Now,
		codeGenFn:              GenerateSixDigitCode,
		autoRotateOnExpiry:     true,
		autoRotateAfterSuccess: true,
		isPairingEnabled:       true,
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.isPairingEnabled {
		now := m.nowFn()
		code := m.codeGenFn()
		m.active = &activeCode{
			code:      code,
			createdAt: now,
			expiresAt: now.Add(CodeValidityDuration),
		}
	}
	return m
}

func (m *Manager) CurrentSnapshot() CodeSnapshot {
	m.mu.Lock()
	now := m.nowFn()
	m.advanceStateLocked(now)
	snap := m.buildSnapshotLocked(now)
	m.mu.Unlock()
	return snap
}

func (m *Manager) CurrentSlotHashes() SlotHashes {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.advanceStateLocked(now)
	if !m.isPairingEnabled || (m.cooldownUntil != nil && now.Before(*m.cooldownUntil)) {
		return SlotHashes{}
	}
	var out SlotHashes
	if m.active != nil && now.Before(m.active.expiresAt) {
		out.PairSlotHash = PairSlotHash(m.active.code)
	}
	if m.grace != nil && now.Before(m.grace.graceUntil) {
		out.PrevPairSlotHash = PairSlotHash(m.grace.code)
	}
	return out
}

func (m *Manager) Tick(notify bool) CodeSnapshot {
	m.mu.Lock()
	now := m.nowFn()
	m.advanceStateLocked(now)
	snap := m.buildSnapshotLocked(now)
	cb := m.OnSnapshotChanged
	m.mu.Unlock()
	if notify && cb != nil {
		cb(snap)
	}
	return snap
}

func (m *Manager) RefreshCode(preserveGrace bool) CodeSnapshot {
	m.mu.Lock()
	now := m.nowFn()
	var prev string
	if m.active != nil {
		prev = m.active.code
	}
	if preserveGrace && prev != "" {
		m.grace = &graceCode{
			code:       prev,
			graceUntil: now.Add(CodeGraceDuration),
		}
	} else {
		m.grace = nil
	}
	if m.isPairingEnabled {
		fresh := m.generateDistinctLocked(prev)
		m.active = &activeCode{
			code:      fresh,
			createdAt: now,
			expiresAt: now.Add(CodeValidityDuration),
		}
	} else {
		m.active = nil
	}
	snap := m.buildSnapshotLocked(now)
	cb := m.OnSnapshotChanged
	m.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
	return snap
}

func (m *Manager) SetPairingEnabled(enabled bool) CodeSnapshot {
	m.mu.Lock()
	now := m.nowFn()
	m.isPairingEnabled = enabled
	if enabled {
		if m.active == nil || !now.Before(m.active.expiresAt) {
			var prev string
			if m.active != nil {
				prev = m.active.code
			}
			fresh := m.generateDistinctLocked(prev)
			m.active = &activeCode{
				code:      fresh,
				createdAt: now,
				expiresAt: now.Add(CodeValidityDuration),
			}
		}
	} else {
		m.active = nil
		m.grace = nil
	}
	snap := m.buildSnapshotLocked(now)
	cb := m.OnSnapshotChanged
	m.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
	return snap
}

// HandlePairingRequest processes an MTP2 PairingCodeRequest and returns a PairingCodeResponse.
func (m *Manager) HandlePairingRequest(req PairingCodeRequest, bundleProvider func() PairingBundle) PairingCodeResponse {
	m.mu.Lock()
	now := m.nowFn()
	m.advanceStateLocked(now)

	if m.cooldownUntil != nil && now.Before(*m.cooldownUntil) {
		retry := maxInt(1, int(math.Ceil(m.cooldownUntil.Sub(now).Seconds())))
		zero := 0
		snap := m.buildSnapshotLocked(now)
		cb := m.OnSnapshotChanged
		m.mu.Unlock()
		if cb != nil {
			cb(snap)
		}
		return PairingCodeResponse{
			V:                 ProtocolVersionV2,
			OK:                false,
			Status:            "rate_limited",
			RemainingAttempts: &zero,
			RetryAfterSeconds: &retry,
		}
	}

	clientPubRaw, err1 := base64.StdEncoding.DecodeString(req.ClientPubKey)
	clientNonceRaw, err2 := base64.StdEncoding.DecodeString(req.ClientNonce)
	proofTagRaw, err3 := base64.StdEncoding.DecodeString(req.ProofTag)
	var clientPubObj *ecdh.PublicKey
	if err1 == nil && len(clientPubRaw) == 32 {
		clientPubObj, err1 = ecdh.X25519().NewPublicKey(clientPubRaw)
	}
	if req.V != ProtocolVersionV2 || err1 != nil || clientPubObj == nil ||
		err2 != nil || len(clientNonceRaw) != 16 || err3 != nil || len(proofTagRaw) != 32 {
		rem := m.remainingAttemptsLocked(now)
		zero := 0
		m.mu.Unlock()
		return PairingCodeResponse{
			V:                 ProtocolVersionV2,
			OK:                false,
			Status:            "invalid_request",
			RemainingAttempts: &rem,
			RetryAfterSeconds: &zero,
		}
	}

	var candidates []string
	if m.isPairingEnabled && m.active != nil && now.Before(m.active.expiresAt) {
		candidates = append(candidates, m.active.code)
	}
	if m.isPairingEnabled && m.grace != nil && now.Before(m.grace.graceUntil) {
		candidates = append(candidates, m.grace.code)
	}
	if len(candidates) == 0 {
		rem := m.remainingAttemptsLocked(now)
		zero := 0
		m.mu.Unlock()
		return PairingCodeResponse{
			V:                 ProtocolVersionV2,
			OK:                false,
			Status:            "expired",
			RemainingAttempts: &rem,
			RetryAfterSeconds: &zero,
		}
	}

	var matchedProofKey []byte
	var matchedCode string
	for _, cand := range candidates {
		pk := DeriveProofKey(cand, clientNonceRaw)
		mac := hmac.New(sha256.New, pk)
		mac.Write(clientPubRaw)
		expected := mac.Sum(nil)
		if hmac.Equal(proofTagRaw, expected) && matchedProofKey == nil {
			matchedProofKey = pk
			matchedCode = cand
		}
	}

	if matchedProofKey == nil {
		m.failures = append(m.failures, now)
		m.pruneFailuresLocked(now)
		if len(m.failures) >= RateLimitMaxFailures {
			until := now.Add(RateLimitCooldown)
			m.cooldownUntil = &until
			m.failures = nil
			zero := 0
			retry := int(RateLimitCooldown.Seconds())
			snap := m.buildSnapshotLocked(now)
			cb := m.OnSnapshotChanged
			m.mu.Unlock()
			if cb != nil {
				cb(snap)
			}
			return PairingCodeResponse{
				V:                 ProtocolVersionV2,
				OK:                false,
				Status:            "rate_limited",
				RemainingAttempts: &zero,
				RetryAfterSeconds: &retry,
			}
		}
		rem := maxInt(0, RateLimitMaxFailures-len(m.failures))
		zero := 0
		snap := m.buildSnapshotLocked(now)
		cb := m.OnSnapshotChanged
		m.mu.Unlock()
		if cb != nil {
			cb(snap)
		}
		return PairingCodeResponse{
			V:                 ProtocolVersionV2,
			OK:                false,
			Status:            "invalid_code",
			RemainingAttempts: &rem,
			RetryAfterSeconds: &zero,
		}
	}

	// Single-use consumption: invalidate active + grace immediately and reset failure counter.
	m.active = nil
	m.grace = nil
	m.failures = nil
	m.cooldownUntil = nil

	if m.autoRotateAfterSuccess && m.isPairingEnabled {
		fresh := m.generateDistinctLocked(matchedCode)
		m.active = &activeCode{
			code:      fresh,
			createdAt: now,
			expiresAt: now.Add(CodeValidityDuration),
		}
	}

	snap := m.buildSnapshotLocked(now)
	snapCB := m.OnSnapshotChanged
	pairedCB := m.OnPairingSucceeded
	m.mu.Unlock()

	// ECDH + HKDF-SHA256 + Mutual ServerProof + AES-256-GCM seal
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}
	serverPubRaw := serverPriv.PublicKey().Bytes()

	sharedSecret, err := serverPriv.ECDH(clientPubObj)
	if err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}
	wrapKey, err := hkdf.Key(sha256.New, sharedSecret, clientNonceRaw, mtp2HKDFInfo, 32)
	if err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}

	smac := hmac.New(sha256.New, matchedProofKey)
	smac.Write(serverPubRaw)
	smac.Write(clientPubRaw)
	serverProof := smac.Sum(nil)

	bundle := bundleProvider()
	if bundle.V == 0 {
		bundle.V = ProtocolVersionV2
	}
	bundle.Platform = PlatformWindows

	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}
	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		if snapCB != nil {
			snapCB(snap)
		}
		return PairingCodeResponse{V: ProtocolVersionV2, OK: false, Status: "internal_error"}
	}
	combined := gcm.Seal(nonce, nonce, bundleJSON, nil)

	if snapCB != nil {
		snapCB(snap)
	}
	if pairedCB != nil {
		pairedCB(req.DeviceName, req.ClientID)
	}

	return PairingCodeResponse{
		V:               ProtocolVersionV2,
		OK:              true,
		Status:          "paired",
		ServerPubKey:    base64.StdEncoding.EncodeToString(serverPubRaw),
		ServerProof:     base64.StdEncoding.EncodeToString(serverProof),
		EncryptedBundle: base64.StdEncoding.EncodeToString(combined),
	}
}

func (m *Manager) advanceStateLocked(now time.Time) {
	if m.cooldownUntil != nil && !now.Before(*m.cooldownUntil) {
		m.cooldownUntil = nil
	}
	m.pruneFailuresLocked(now)
	if m.grace != nil && !now.Before(m.grace.graceUntil) {
		m.grace = nil
	}
	if m.active != nil && !now.Before(m.active.expiresAt) {
		expired := m.active.code
		graceDeadline := m.active.expiresAt.Add(CodeGraceDuration)
		if now.Before(graceDeadline) {
			m.grace = &graceCode{code: expired, graceUntil: graceDeadline}
		} else {
			m.grace = nil
		}
		if m.autoRotateOnExpiry && m.isPairingEnabled {
			fresh := m.generateDistinctLocked(expired)
			m.active = &activeCode{
				code:      fresh,
				createdAt: now,
				expiresAt: now.Add(CodeValidityDuration),
			}
		} else {
			m.active = nil
		}
	}
}

func (m *Manager) pruneFailuresLocked(now time.Time) {
	cutoff := now.Add(-RateLimitWindow)
	dst := m.failures[:0]
	for _, ts := range m.failures {
		if !ts.Before(cutoff) {
			dst = append(dst, ts)
		}
	}
	m.failures = dst
}

func (m *Manager) remainingAttemptsLocked(now time.Time) int {
	if m.cooldownUntil != nil && now.Before(*m.cooldownUntil) {
		return 0
	}
	m.pruneFailuresLocked(now)
	return maxInt(0, RateLimitMaxFailures-len(m.failures))
}

func (m *Manager) generateDistinctLocked(exclude string) string {
	for i := 0; i < 8; i++ {
		c := m.codeGenFn()
		if c != exclude {
			return c
		}
	}
	return m.codeGenFn()
}

func (m *Manager) buildSnapshotLocked(now time.Time) CodeSnapshot {
	snap := CodeSnapshot{
		TotalValiditySeconds:   int(CodeValidityDuration.Seconds()),
		IsPairingEnabled:       m.isPairingEnabled,
		FailedAttemptsInWindow: len(m.failures),
	}
	if m.cooldownUntil != nil && now.Before(*m.cooldownUntil) {
		snap.IsRateLimited = true
		snap.CooldownRemainingSeconds = maxInt(1, int(math.Ceil(m.cooldownUntil.Sub(now).Seconds())))
	}
	if m.isPairingEnabled && m.active != nil && now.Before(m.active.expiresAt) {
		snap.Code = m.active.code
		snap.RemainingSeconds = maxInt(1, int(math.Ceil(m.active.expiresAt.Sub(now).Seconds())))
	}
	return snap
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ClientHandshake is a client-side MTP2 helper used by unit & live E2E tests.
type ClientHandshake struct {
	ClientPriv  *ecdh.PrivateKey
	ClientNonce []byte
	ProofKey    []byte
	Request     PairingCodeRequest
}

// NewClientHandshake constructs an MTP2 PairingCodeRequest for the given 6-digit code.
func NewClientHandshake(sixDigitCode, clientID, deviceName string) (*ClientHandshake, error) {
	if len(sixDigitCode) != 6 {
		return nil, ErrMalformedFrame
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pubRaw := priv.PublicKey().Bytes()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	proofKey := DeriveProofKey(sixDigitCode, nonce)
	mac := hmac.New(sha256.New, proofKey)
	mac.Write(pubRaw)
	proofTag := mac.Sum(nil)

	return &ClientHandshake{
		ClientPriv:  priv,
		ClientNonce: nonce,
		ProofKey:    proofKey,
		Request: PairingCodeRequest{
			V:            ProtocolVersionV2,
			ClientID:     clientID,
			DeviceName:   deviceName,
			ClientPubKey: base64.StdEncoding.EncodeToString(pubRaw),
			ClientNonce:  base64.StdEncoding.EncodeToString(nonce),
			ProofTag:     base64.StdEncoding.EncodeToString(proofTag),
		},
	}, nil
}

// VerifyAndUnseal checks serverProof, derives ECDH+HKDF wrapKey, and decrypts PairingBundle.
func (c *ClientHandshake) VerifyAndUnseal(resp PairingCodeResponse) (PairingBundle, error) {
	if !resp.OK || resp.Status != "paired" {
		return PairingBundle{}, fmt.Errorf("mtp2: pairing failed (%s)", resp.Status)
	}
	serverPubRaw, err1 := base64.StdEncoding.DecodeString(resp.ServerPubKey)
	serverProofRaw, err2 := base64.StdEncoding.DecodeString(resp.ServerProof)
	combined, err3 := base64.StdEncoding.DecodeString(resp.EncryptedBundle)
	if err1 != nil || len(serverPubRaw) != 32 || err2 != nil || len(serverProofRaw) != 32 || err3 != nil || len(combined) < 28 {
		return PairingBundle{}, ErrMalformedFrame
	}

	clientPubRaw := c.ClientPriv.PublicKey().Bytes()
	mac := hmac.New(sha256.New, c.ProofKey)
	mac.Write(serverPubRaw)
	mac.Write(clientPubRaw)
	if !hmac.Equal(serverProofRaw, mac.Sum(nil)) {
		return PairingBundle{}, ErrServerProofMismatch
	}

	serverPubObj, err := ecdh.X25519().NewPublicKey(serverPubRaw)
	if err != nil {
		return PairingBundle{}, ErrMalformedFrame
	}
	sharedSecret, err := c.ClientPriv.ECDH(serverPubObj)
	if err != nil {
		return PairingBundle{}, ErrDecryptionFailed
	}
	wrapKey, err := hkdf.Key(sha256.New, sharedSecret, c.ClientNonce, mtp2HKDFInfo, 32)
	if err != nil {
		return PairingBundle{}, ErrDecryptionFailed
	}

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return PairingBundle{}, ErrDecryptionFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return PairingBundle{}, ErrDecryptionFailed
	}
	plaintext, err := gcm.Open(nil, combined[:12], combined[12:], nil)
	if err != nil {
		return PairingBundle{}, ErrDecryptionFailed
	}

	var bundle PairingBundle
	if err := json.Unmarshal(plaintext, &bundle); err != nil {
		return PairingBundle{}, err
	}
	rawKey, err := base64.StdEncoding.DecodeString(bundle.SharedKey)
	if err != nil || len(rawKey) != SharedKeyByteCount {
		return PairingBundle{}, ErrInvalidBundleKey
	}
	return bundle, nil
}
