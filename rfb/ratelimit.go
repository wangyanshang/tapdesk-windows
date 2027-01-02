package rfb

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxAuthFailures  = 5
	DefaultFailureWindow    = 5 * time.Minute
	DefaultLockoutDuration  = 15 * time.Minute
	DefaultMaxPreAuthPerKey = 3
	DefaultMaxPreAuthGlobal = 16
	DefaultPreAuthDeadline  = 10 * time.Second
	DefaultMaxTrackedKeys   = 4096
)

// IsGlobalUnicastIPv6Prefix reports whether ip is a native IPv6 address inside 2000::/3.
func IsGlobalUnicastIPv6Prefix(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is6() {
		return false
	}
	b := ip.As16()
	return (b[0] & 0xE0) == 0x20
}

// IsAllowedRFBIP reports whether ip is permitted to connect to the RFB (:5900/:5901) listener.
// Allows Loopback, Link-Local, RFC 1918 private IPv4, IPv6 ULA (fc00::/7), Tailscale CGNAT
// (100.64.0.0/10), and global unicast IPv6 (2000::/3).
// Rejects unspecified (0.0.0.0/::), multicast, and public IPv4 addresses.
func IsAllowedRFBIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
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
		// 169.254.0.0/16 (Link-Local)
		if b[0] == 169 && b[1] == 254 {
			return true
		}
		return false
	}
	return IsGlobalUnicastIPv6Prefix(ip)
}

// IsAllowedRFBPeerAddr reports whether addr is permitted on the RFB listener.
func IsAllowedRFBPeerAddr(addr net.Addr) bool {
	ip, ok := extractPeerIP(addr)
	if !ok {
		return false
	}
	return IsAllowedRFBIP(ip)
}

// RateLimitKey extracts the rate-limit bucket key for addr.
// Global unicast IPv6 (2000::/3) peers are bucketed by /64 network prefix to prevent
// /128 privacy-address rotation bypasses; all other peers are bucketed by normalized IP.
func RateLimitKey(addr net.Addr) string {
	ip, ok := extractPeerIP(addr)
	if !ok {
		return "unknown"
	}
	ip = ip.Unmap().WithZone("")
	if IsGlobalUnicastIPv6Prefix(ip) {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

func displayPeerIP(addr net.Addr) string {
	ip, ok := extractPeerIP(addr)
	if !ok {
		return "unknown"
	}
	return ip.Unmap().WithZone("").String()
}

func extractPeerIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap().WithZone(""), true
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap().WithZone(""), true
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
			return ip.Unmap().WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// RateLimitConfig configures VNC Auth brute-force lockout and pre-auth DoS limits.
type RateLimitConfig struct {
	MaxAuthFailures  int
	FailureWindow    time.Duration
	LockoutDuration  time.Duration
	MaxPreAuthPerKey int
	MaxPreAuthGlobal int
	PreAuthDeadline  time.Duration
	MaxTrackedKeys   int
	Now              func() time.Time
}

// DefaultRateLimitConfig returns the hardened production defaults for RFB (:5900/:5901).
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		MaxAuthFailures:  DefaultMaxAuthFailures,
		FailureWindow:    DefaultFailureWindow,
		LockoutDuration:  DefaultLockoutDuration,
		MaxPreAuthPerKey: DefaultMaxPreAuthPerKey,
		MaxPreAuthGlobal: DefaultMaxPreAuthGlobal,
		PreAuthDeadline:  DefaultPreAuthDeadline,
		MaxTrackedKeys:   DefaultMaxTrackedKeys,
		Now:              time.Now,
	}
}

type rateEntry struct {
	failures    []time.Time
	lockedUntil time.Time
	preAuth     int
	lastSeen    time.Time
}

// AuthRateLimiter provides memory-bounded per-key (/64 for global IPv6) brute-force
// lockout and pre-authentication concurrency limits for the RFB server.
type AuthRateLimiter struct {
	cfg           RateLimitConfig
	mu            sync.Mutex
	entries       map[string]*rateEntry
	globalPreAuth int
}

// NewAuthRateLimiter creates an AuthRateLimiter applying production defaults for zero fields.
func NewAuthRateLimiter(cfg RateLimitConfig) *AuthRateLimiter {
	def := DefaultRateLimitConfig()
	if cfg.MaxAuthFailures <= 0 {
		cfg.MaxAuthFailures = def.MaxAuthFailures
	}
	if cfg.FailureWindow <= 0 {
		cfg.FailureWindow = def.FailureWindow
	}
	if cfg.LockoutDuration <= 0 {
		cfg.LockoutDuration = def.LockoutDuration
	}
	if cfg.MaxPreAuthPerKey <= 0 {
		cfg.MaxPreAuthPerKey = def.MaxPreAuthPerKey
	}
	if cfg.MaxPreAuthGlobal <= 0 {
		cfg.MaxPreAuthGlobal = def.MaxPreAuthGlobal
	}
	if cfg.PreAuthDeadline <= 0 {
		cfg.PreAuthDeadline = def.PreAuthDeadline
	}
	if cfg.MaxTrackedKeys <= 0 {
		cfg.MaxTrackedKeys = def.MaxTrackedKeys
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &AuthRateLimiter{
		cfg:     cfg,
		entries: make(map[string]*rateEntry),
	}
}

// PreAuthDeadline returns the maximum duration permitted for pre-authentication handshake I/O.
func (l *AuthRateLimiter) PreAuthDeadline() time.Duration {
	return l.cfg.PreAuthDeadline
}

// AcquirePreAuth checks lockout status and reserves a pre-auth handshake slot for addr.
// Callers MUST invoke ReleasePreAuth(key) once when AcquirePreAuth returns ok=true.
func (l *AuthRateLimiter) AcquirePreAuth(addr net.Addr) (key string, ok bool, reason string) {
	now := l.cfg.Now()
	key = RateLimitKey(addr)

	l.mu.Lock()
	defer l.mu.Unlock()

	e := l.entries[key]
	if e != nil {
		if !e.lockedUntil.IsZero() {
			if now.Before(e.lockedUntil) {
				return key, false, "locked_out"
			}
			// Lockout expired: clear lockout and stale failures.
			e.lockedUntil = time.Time{}
			e.failures = pruneWindow(e.failures, now, l.cfg.FailureWindow)
		}
		if e.preAuth >= l.cfg.MaxPreAuthPerKey {
			return key, false, "per_key_preauth_limit"
		}
	}
	if l.globalPreAuth >= l.cfg.MaxPreAuthGlobal {
		return key, false, "global_preauth_limit"
	}
	if e == nil {
		if len(l.entries) >= l.cfg.MaxTrackedKeys {
			l.evictLocked(now)
		}
		e = &rateEntry{}
		l.entries[key] = e
	}
	e.preAuth++
	e.lastSeen = now
	l.globalPreAuth++
	return key, true, ""
}

// ReleasePreAuth releases a previously acquired pre-auth slot.
func (l *AuthRateLimiter) ReleasePreAuth(key string) {
	now := l.cfg.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.globalPreAuth > 0 {
		l.globalPreAuth--
	}
	e, ok := l.entries[key]
	if !ok {
		return
	}
	if e.preAuth > 0 {
		e.preAuth--
	}
	if e.preAuth == 0 && len(e.failures) == 0 && (e.lockedUntil.IsZero() || !now.Before(e.lockedUntil)) {
		delete(l.entries, key)
	}
}

// RecordAuthFailure records a failed VNC Auth attempt for key and triggers lockout
// when failures reach MaxAuthFailures within FailureWindow.
func (l *AuthRateLimiter) RecordAuthFailure(key string) (locked bool, count int) {
	now := l.cfg.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	e := l.entries[key]
	if e == nil {
		if len(l.entries) >= l.cfg.MaxTrackedKeys {
			l.evictLocked(now)
		}
		e = &rateEntry{}
		l.entries[key] = e
	}
	e.failures = pruneWindow(e.failures, now, l.cfg.FailureWindow)
	e.failures = append(e.failures, now)
	e.lastSeen = now
	count = len(e.failures)
	if count >= l.cfg.MaxAuthFailures {
		e.lockedUntil = now.Add(l.cfg.LockoutDuration)
		return true, count
	}
	return false, count
}

// RecordAuthSuccess clears any accumulated failure history for key after a valid VNC Auth.
func (l *AuthRateLimiter) RecordAuthSuccess(key string) {
	now := l.cfg.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.entries[key]
	if !ok {
		return
	}
	e.failures = nil
	e.lockedUntil = time.Time{}
	e.lastSeen = now
	if e.preAuth == 0 {
		delete(l.entries, key)
	}
}

// IsLocked reports whether addr's bucket is currently locked out.
func (l *AuthRateLimiter) IsLocked(addr net.Addr) bool {
	return l.LockoutRemaining(addr) > 0
}

// LockoutRemaining returns the remaining lockout duration for addr's bucket, or 0 if not locked.
func (l *AuthRateLimiter) LockoutRemaining(addr net.Addr) time.Duration {
	now := l.cfg.Now()
	key := RateLimitKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.entries[key]
	if !ok || e.lockedUntil.IsZero() || !now.Before(e.lockedUntil) {
		return 0
	}
	return e.lockedUntil.Sub(now)
}

// EntryCount returns the current number of tracked buckets (always <= MaxTrackedKeys).
func (l *AuthRateLimiter) EntryCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// GlobalPreAuthCount returns the current number of active unauthenticated handshakes.
func (l *AuthRateLimiter) GlobalPreAuthCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.globalPreAuth
}

func (l *AuthRateLimiter) evictLocked(now time.Time) {
	// Pass 1: sweep all expired/idle entries first.
	for k, e := range l.entries {
		if e.preAuth > 0 {
			continue
		}
		if !e.lockedUntil.IsZero() && now.Before(e.lockedUntil) {
			continue
		}
		e.lockedUntil = time.Time{}
		e.failures = pruneWindow(e.failures, now, l.cfg.FailureWindow)
		if len(e.failures) == 0 {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.cfg.MaxTrackedKeys {
		return
	}

	// Pass 2: evict oldest idle non-locked entry; if all are locked, evict oldest idle locked entry.
	var victimKey string
	var victimTime time.Time
	var victimLocked bool
	hasVictim := false

	for k, e := range l.entries {
		if e.preAuth > 0 {
			continue
		}
		isLocked := !e.lockedUntil.IsZero() && now.Before(e.lockedUntil)
		if !hasVictim ||
			(victimLocked && !isLocked) ||
			(victimLocked == isLocked && e.lastSeen.Before(victimTime)) {
			victimKey = k
			victimTime = e.lastSeen
			victimLocked = isLocked
			hasVictim = true
		}
	}
	if hasVictim {
		delete(l.entries, victimKey)
		return
	}

	// Fallback (defensive): evict oldest entry overall if every slot is somehow in-flight.
	var fallbackKey string
	var fallbackTime time.Time
	first := true
	for k, e := range l.entries {
		if first || e.lastSeen.Before(fallbackTime) {
			fallbackKey = k
			fallbackTime = e.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.entries, fallbackKey)
	}
}

func pruneWindow(stamps []time.Time, now time.Time, window time.Duration) []time.Time {
	if len(stamps) == 0 {
		return nil
	}
	cutoff := now.Add(-window)
	dst := stamps[:0]
	for _, ts := range stamps {
		if ts.After(cutoff) {
			dst = append(dst, ts)
		}
	}
	if len(dst) == 0 {
		return nil
	}
	return dst
}
