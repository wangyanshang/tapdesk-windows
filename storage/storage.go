package storage

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultRFBPort       uint16 = 5900
	FallbackRFBPort      uint16 = 5901
	DefaultCompanionPort uint16 = 5910
	DefaultRelayURL             = "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/"
	EnvRelayURL                 = "TAPDESK_RELAY_URL"
	RFBSecretLength             = 8
	SharedKeyLength             = 32
)

// NormalizeRelayURL validates and canonicalizes a custom TapDesk Relay base URL.
// Accepts http(s):// or ws(s):// URLs and normalizes them to http(s)://.../.
func NormalizeRelayURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("relay URL cannot be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid relay URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "https"
	case "http", "ws":
		u.Scheme = "http"
	default:
		return "", fmt.Errorf("unsupported relay URL scheme %q (expected https or http)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", errors.New("relay URL must include a hostname")
	}
	if u.User != nil {
		return "", errors.New("relay URL must not embed credentials")
	}
	u.RawQuery = ""
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	} else if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String(), nil
}

// ResolveEffectiveRelayURL resolves the active relay URL, honoring TAPDESK_RELAY_URL env override first,
// then the persisted state URL, then DefaultRelayURL.
func ResolveEffectiveRelayURL(stateURL string) (resolved string, fromEnv bool) {
	if envRaw := strings.TrimSpace(os.Getenv(EnvRelayURL)); envRaw != "" {
		if norm, err := NormalizeRelayURL(envRaw); err == nil {
			return norm, true
		}
	}
	if norm, err := NormalizeRelayURL(stateURL); err == nil {
		return norm, false
	}
	return DefaultRelayURL, false
}

// Unambiguous printable ASCII alphabet (56 chars) for the 8-char VNC Auth secret.
const rfbSecretAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// Protector encrypts/decrypts persisted host state blobs (Windows DPAPI in production).
type Protector interface {
	Protect(plaintext []byte) ([]byte, error)
	Unprotect(ciphertext []byte) ([]byte, error)
}

// HostState stores persistent companion identity & secrets.
// NEVER log SharedKey or RFBSecret.
type HostState struct {
	Version       int    `json:"version"`
	HostID        string `json:"hostId"`
	SharedKeyB64  string `json:"sharedKey"`
	RFBSecret     string `json:"rfbSecret"`
	RFBPort       uint16 `json:"rfbPort"`
	CompanionPort uint16 `json:"companionPort"`
	RelayURL      string `json:"relayUrl"`
	PreventSleep  bool   `json:"preventSleep"`
}

// SharedKey returns the decoded 32-byte shared key.
func (s *HostState) SharedKey() ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s.SharedKeyB64)
	if err != nil {
		return nil, err
	}
	if len(b) != SharedKeyLength {
		return nil, fmt.Errorf("invalid sharedKey length %d", len(b))
	}
	return b, nil
}

// SetSharedKey encodes and stores a 32-byte shared key.
func (s *HostState) SetSharedKey(key []byte) error {
	if len(key) != SharedKeyLength {
		return fmt.Errorf("sharedKey must be %d bytes", SharedKeyLength)
	}
	s.SharedKeyB64 = base64.StdEncoding.EncodeToString(key)
	return nil
}

// Store manages loading and saving HostState at Path using Protector.
type Store struct {
	Path      string
	Protector Protector
}

// DefaultStatePath returns `%APPDATA%\MacTapWindows\state.dat` on Windows
// (or os.UserConfigDir()/MacTapWindows/state.dat elsewhere).
func DefaultStatePath() (string, error) {
	base := os.Getenv("APPDATA")
	if base == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		base = dir
	}
	return filepath.Join(base, "MacTapWindows", "state.dat"), nil
}

// NewDefaultStore creates a Store backed by the platform Protector and default path.
func NewDefaultStore() (*Store, error) {
	p, err := DefaultStatePath()
	if err != nil {
		return nil, err
	}
	return &Store{
		Path:      p,
		Protector: NewPlatformProtector(),
	}, nil
}

// LoadOrCreate reads the persisted state or creates and saves a fresh identity on first launch.
func (st *Store) LoadOrCreate() (*HostState, bool, error) {
	if st.Protector == nil {
		return nil, false, errors.New("nil protector")
	}
	raw, err := os.ReadFile(st.Path)
	if err == nil && len(raw) > 0 {
		plain, uerr := st.Protector.Unprotect(raw)
		if uerr == nil {
			var hs HostState
			if jerr := json.Unmarshal(plain, &hs); jerr == nil {
				origHostID := hs.HostID
				if hs.validate() == nil {
					if hs.HostID != origHostID {
						// Persist normalized uppercase HostID seamlessly without altering SharedKey or RFBSecret.
						_ = st.Save(&hs)
					}
					return &hs, false, nil
				}
			}
		}
	}

	hs, err := GenerateInitialState()
	if err != nil {
		return nil, false, err
	}
	if err := st.Save(hs); err != nil {
		return nil, false, err
	}
	return hs, true, nil
}

// Save encrypts and atomically writes HostState to disk with 0600 permissions.
func (st *Store) Save(hs *HostState) error {
	if st.Protector == nil {
		return errors.New("nil protector")
	}
	if err := hs.validate(); err != nil {
		return err
	}
	plain, err := json.Marshal(hs)
	if err != nil {
		return err
	}
	protected, err := st.Protector.Protect(plain)
	if err != nil {
		return err
	}
	dir := filepath.Dir(st.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := st.Path + ".tmp"
	if err := os.WriteFile(tmp, protected, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, st.Path); err != nil {
		// On Windows os.Rename may fail if destination exists on older filesystems; remove and retry.
		_ = os.Remove(st.Path)
		if err2 := os.Rename(tmp, st.Path); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func (s *HostState) validate() error {
	s.HostID = strings.ToUpper(strings.TrimSpace(s.HostID))
	if s.HostID == "" {
		return errors.New("empty hostId")
	}
	if _, err := s.SharedKey(); err != nil {
		return err
	}
	if len(s.RFBSecret) != RFBSecretLength {
		return errors.New("invalid rfbSecret length")
	}
	for i := 0; i < len(s.RFBSecret); i++ {
		if s.RFBSecret[i] < 0x21 || s.RFBSecret[i] > 0x7E {
			return errors.New("rfbSecret must be printable ASCII")
		}
	}
	if s.RFBPort == 0 {
		s.RFBPort = DefaultRFBPort
	}
	if s.CompanionPort == 0 {
		s.CompanionPort = DefaultCompanionPort
	}
	if s.RelayURL == "" {
		s.RelayURL = DefaultRelayURL
	}
	return nil
}

// GenerateInitialState creates a new random host identity, 32-byte sharedKey, and 8-char rfbSecret.
func GenerateInitialState() (*HostState, error) {
	hostID, err := NewUUIDv4()
	if err != nil {
		return nil, err
	}
	key := make([]byte, SharedKeyLength)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	secret, err := GenerateRFBSecret()
	if err != nil {
		return nil, err
	}
	hs := &HostState{
		Version:       1,
		HostID:        hostID,
		RFBSecret:     secret,
		RFBPort:       DefaultRFBPort,
		CompanionPort: DefaultCompanionPort,
		RelayURL:      DefaultRelayURL,
	}
	if err := hs.SetSharedKey(key); err != nil {
		return nil, err
	}
	return hs, nil
}

// GenerateRFBSecret generates a strong 8-character printable ASCII secret via crypto/rand.
func GenerateRFBSecret() (string, error) {
	out := make([]byte, RFBSecretLength)
	max := big.NewInt(int64(len(rfbSecretAlphabet)))
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = rfbSecretAlphabet[n.Int64()]
	}
	return string(out), nil
}

// NewUUIDv4 returns a random RFC 4122 uppercase UUIDv4 string.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
