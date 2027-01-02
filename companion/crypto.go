package companion

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	ProtocolVersionV1             = 1
	ProtocolVersionV2             = 2
	DefaultCompanionPort   uint16 = 5910
	KeyByteCount                  = 32
	MinFramePayloadLength         = 28
	MaxFramePayloadLength         = 2 * 1024 * 1024
	MaxTimestampSkewSec           = 120
	ReplayWindowSec               = 300
	MaxLANClipboardText           = 1_048_576
	MaxRelayClipboardText         = 65_536
	MaxClipboardImageBytes        = 10 * 1024 * 1024
	MaxLANFileBytes               = 500 * 1024 * 1024
	MinFreeDiskHeadroom           = 256 * 1024 * 1024
	RelayClipboardMaxReqs         = 10
	RelayClipboardWindow          = 60 * time.Second
)

// CompanionVersion is injectable at build time via -ldflags "-X mactap-windows/companion.CompanionVersion=1.1.3".
var CompanionVersion = "1.1.3"

var (
	DefaultCapabilities    = []string{"rfb", "companion.v2", "clipboard.v2", "file.lan.v1", "ade.v1", "windows.focus.v1"}
	CapabilitiesWithoutADE = []string{"rfb", "companion.v2", "clipboard.v2", "file.lan.v1", "windows.focus.v1"}
)

// Capabilities returns the advertised capability list reflecting whether embedded ade.v1 is enabled.
func Capabilities(adeEnabled bool) []string {
	if adeEnabled {
		out := make([]string, len(DefaultCapabilities))
		copy(out, DefaultCapabilities)
		return out
	}
	out := make([]string, len(CapabilitiesWithoutADE))
	copy(out, CapabilitiesWithoutADE)
	return out
}

var (
	ErrInvalidKeyLength       = errors.New("companion: invalid AES-256 key length")
	ErrPayloadLengthOutBounds = errors.New("companion: frame payload length out of bounds")
	ErrMalformedFrame         = errors.New("companion: malformed frame")
	ErrAuthFailed             = errors.New("companion: AES-256-GCM authentication failed")
	ErrEmptyRequestID         = errors.New("companion: empty request id")
	ErrTimestampSkew          = errors.New("companion: request timestamp skew exceeds 120s")
	ErrDuplicateRequestID     = errors.New("companion: duplicate request id (replay rejected)")
)

// EncodeFrame seals plaintext with AES-256-GCM into [4B BE len][12B nonce || ct || 16B tag].
func EncodeFrame(plaintext, key []byte) ([]byte, error) {
	if len(key) != KeyByteCount {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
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
	combined := gcm.Seal(nonce, nonce, plaintext, nil)
	if len(combined) < MinFramePayloadLength || len(combined) > MaxFramePayloadLength {
		return nil, ErrPayloadLengthOutBounds
	}
	frame := make([]byte, 4+len(combined))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(combined)))
	copy(frame[4:], combined)
	return frame, nil
}

// ParseFrameLength validates a 4-byte BE control frame length header.
func ParseFrameLength(header []byte) (int, error) {
	if len(header) != 4 {
		return 0, ErrMalformedFrame
	}
	n := int(binary.BigEndian.Uint32(header))
	if n < MinFramePayloadLength || n > MaxFramePayloadLength {
		return 0, ErrPayloadLengthOutBounds
	}
	return n, nil
}

// OpenPayload decrypts a [12B nonce || ct || 16B tag] payload with key.
func OpenPayload(combined, key []byte) ([]byte, error) {
	if len(key) != KeyByteCount {
		return nil, ErrInvalidKeyLength
	}
	if len(combined) < MinFramePayloadLength || len(combined) > MaxFramePayloadLength {
		return nil, ErrPayloadLengthOutBounds
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, combined[:12], combined[12:], nil)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return pt, nil
}

// DecodeFrame decodes a complete [4B BE len][combined] wire frame.
func DecodeFrame(frame, key []byte) ([]byte, error) {
	if len(frame) < 4+MinFramePayloadLength {
		return nil, ErrMalformedFrame
	}
	n, err := ParseFrameLength(frame[0:4])
	if err != nil {
		return nil, err
	}
	if len(frame) != 4+n {
		return nil, ErrMalformedFrame
	}
	return OpenPayload(frame[4:], key)
}

// ReplayGuard enforces 120s timestamp skew and 300s request ID deduplication.
type ReplayGuard struct {
	mu      sync.Mutex
	seen    map[string]int64
	maxSkew int64
	window  int64
	nowFn   func() int64
}

func NewReplayGuard() *ReplayGuard {
	return &ReplayGuard{
		seen:    make(map[string]int64),
		maxSkew: MaxTimestampSkewSec,
		window:  ReplayWindowSec,
		nowFn:   func() int64 { return time.Now().Unix() },
	}
}

func (g *ReplayGuard) ValidateAndRecord(id string, ts int64) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return ErrEmptyRequestID
	}
	now := g.nowFn()
	skew := now - ts
	if skew < 0 {
		skew = -skew
	}
	if skew > g.maxSkew {
		return ErrTimestampSkew
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cutoff := now - g.window
	for k, v := range g.seen {
		if v < cutoff {
			delete(g.seen, k)
		}
	}
	if _, exists := g.seen[trimmed]; exists {
		return ErrDuplicateRequestID
	}
	g.seen[trimmed] = now
	return nil
}

func (g *ReplayGuard) Reset() {
	g.mu.Lock()
	clear(g.seen)
	g.mu.Unlock()
}

// RelayClipboardRateLimiter enforces 10 req / 60s sliding window for loopback/relay clipboard calls.
type RelayClipboardRateLimiter struct {
	mu      sync.Mutex
	maxReqs int
	window  time.Duration
	stamps  []time.Time
	nowFn   func() time.Time
}

func NewRelayClipboardRateLimiter() *RelayClipboardRateLimiter {
	return &RelayClipboardRateLimiter{
		maxReqs: RelayClipboardMaxReqs,
		window:  RelayClipboardWindow,
		nowFn:   time.Now,
	}
}

func (r *RelayClipboardRateLimiter) TryConsume() bool {
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	dst := r.stamps[:0]
	for _, ts := range r.stamps {
		if now.Sub(ts) < r.window {
			dst = append(dst, ts)
		}
	}
	r.stamps = dst
	if len(r.stamps) >= r.maxReqs {
		return false
	}
	r.stamps = append(r.stamps, now)
	return true
}

// IPWhitelist helpers matching TapDesk Mac Companion IPWhitelist byte-for-byte.

func IsAllowedPeerAddr(addr net.Addr) bool {
	ip, ok := extractAddrIP(addr)
	if !ok {
		return false
	}
	return IsAllowedIP(ip)
}

func IsLoopbackPeerAddr(addr net.Addr) bool {
	ip, ok := extractAddrIP(addr)
	if !ok {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func DisplayPeerIP(addr net.Addr) string {
	ip, ok := extractAddrIP(addr)
	if !ok {
		return "unknown"
	}
	return ip.Unmap().String()
}

func extractAddrIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap(), true
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap(), true
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
		if idx := strings.IndexByte(host, '%'); idx >= 0 {
			host = host[:idx]
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// IsAllowedIP allows RFC1918 LAN, Tailscale CGNAT (100.64.0.0/10), Link-Local, Loopback, IPv6 ULA/Link-Local.
func IsAllowedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		// 100.64.0.0/10 (Tailscale CGNAT)
		if b[0] == 100 && (b[1]&0xC0) == 64 {
			return true
		}
		// 169.254.0.0/16
		if b[0] == 169 && b[1] == 254 {
			return true
		}
	}
	return false
}

// IsTailscaleCGNAT reports whether ip is in 100.64.0.0/10.
func IsTailscaleCGNAT(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 100 && (b[1]&0xC0) == 64
}

// IsGlobalUnicastIPv6 reports whether ip is a globally routable IPv6 unicast address in 2000::/3
// (excluding 2001:db8::/32 documentation prefix).
func IsGlobalUnicastIPv6(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() {
		return false
	}
	b := ip.As16()
	if (b[0] & 0xE0) != 0x20 {
		return false
	}
	if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8 {
		return false
	}
	return true
}
