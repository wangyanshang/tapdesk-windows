package rfb

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func tcpAddr(ip string, port int) *net.TCPAddr {
	return &net.TCPAddr{IP: net.ParseIP(ip), Port: port}
}

func TestIsAllowedRFBPeerAddr(t *testing.T) {
	allowed := []struct {
		name string
		addr net.Addr
	}{
		{"loopback_v4", tcpAddr("127.0.0.1", 50000)},
		{"loopback_v6", tcpAddr("::1", 50000)},
		{"ipv4_mapped_loopback", tcpAddr("::ffff:127.0.0.1", 50000)},
		{"rfc1918_192", tcpAddr("192.168.1.42", 50000)},
		{"rfc1918_10", tcpAddr("10.0.0.5", 50000)},
		{"rfc1918_172", tcpAddr("172.16.8.1", 50000)},
		{"ipv4_mapped_rfc1918", tcpAddr("::ffff:192.168.1.42", 50000)},
		{"tailscale_cgnat", tcpAddr("100.64.0.7", 50000)},
		{"link_local_v4", tcpAddr("169.254.1.2", 50000)},
		{"link_local_v6", tcpAddr("fe80::1", 50000)},
		{"ula_v6", tcpAddr("fd12:3456:789a::1", 50000)},
		{"global_v6_rfc3849", tcpAddr("2001:db8::1", 50000)},
		{"global_v6_2000_slash3", tcpAddr("2606:4700::1", 50000)},
		{"global_v6_upper_bound", tcpAddr("3fff:ffff::1", 50000)},
	}
	for _, tc := range allowed {
		if !IsAllowedRFBPeerAddr(tc.addr) {
			t.Errorf("IsAllowedRFBPeerAddr(%s = %v) = false, want true", tc.name, tc.addr)
		}
	}

	rejected := []struct {
		name string
		addr net.Addr
	}{
		{"nil", nil},
		{"unspecified_v4", tcpAddr("0.0.0.0", 50000)},
		{"unspecified_v6", tcpAddr("::", 50000)},
		{"multicast_v4", tcpAddr("224.0.0.251", 50000)},
		{"multicast_v6", tcpAddr("ff02::1", 50000)},
		{"public_v4_doc", tcpAddr("198.51.100.1", 50000)},
		{"public_v4_dns", tcpAddr("8.8.8.8", 50000)},
		{"ipv4_mapped_public_v4", tcpAddr("::ffff:198.51.100.1", 50000)},
		{"non_2000_v6", tcpAddr("4000::1", 50000)},
	}
	for _, tc := range rejected {
		if IsAllowedRFBPeerAddr(tc.addr) {
			t.Errorf("IsAllowedRFBPeerAddr(%s = %v) = true, want false", tc.name, tc.addr)
		}
	}
}

func TestRateLimitKeyBucketing(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want string
	}{
		{tcpAddr("2001:db8:abcd:0001::1", 1234), "2001:db8:abcd:1::/64"},
		{tcpAddr("2001:db8:abcd:0001:ffff:eeee:dddd:cccc", 5678), "2001:db8:abcd:1::/64"},
		{tcpAddr("2001:db8:abcd:0002::1", 1234), "2001:db8:abcd:2::/64"},
		{tcpAddr("192.168.1.55", 1234), "192.168.1.55"},
		{tcpAddr("::ffff:192.168.1.55", 1234), "192.168.1.55"},
		{tcpAddr("fd00::1234", 1234), "fd00::1234"},
		{tcpAddr("fe80::1", 1234), "fe80::1"},
		{tcpAddr("::1", 1234), "::1"},
		{nil, "unknown"},
	}
	for _, tc := range cases {
		if got := RateLimitKey(tc.addr); got != tc.want {
			t.Errorf("RateLimitKey(%v) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestAuthRateLimiterIPv6Slash64RotationLockoutAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	lim := NewAuthRateLimiter(cfg)

	// 5 failed attempts from 5 distinct /128 addresses within the SAME /64 prefix.
	for i := 1; i <= 5; i++ {
		addr := tcpAddr(fmt.Sprintf("2001:db8:1111:2222::%x", i), 40000+i)
		key, ok, reason := lim.AcquirePreAuth(addr)
		if !ok {
			t.Fatalf("attempt %d unexpectedly blocked: reason=%s", i, reason)
		}
		if key != "2001:db8:1111:2222::/64" {
			t.Fatalf("expected /64 bucket key, got %q", key)
		}
		locked, count := lim.RecordAuthFailure(key)
		lim.ReleasePreAuth(key)
		if count != i {
			t.Fatalf("attempt %d failure count = %d, want %d", i, count, i)
		}
		if i < 5 && locked {
			t.Fatalf("attempt %d locked prematurely", i)
		}
		if i == 5 && !locked {
			t.Fatalf("5th failure must trigger 15-minute lockout")
		}
		now = now.Add(10 * time.Second)
	}

	// 6th attempt from yet another /128 in the same /64 MUST be rejected immediately.
	rotatedAddr := tcpAddr("2001:db8:1111:2222:dead:beef:cafe:1234", 55555)
	if _, ok, reason := lim.AcquirePreAuth(rotatedAddr); ok || reason != "locked_out" {
		t.Fatalf("expected locked_out for rotated /128 in same /64, got ok=%v reason=%q", ok, reason)
	}
	if !lim.IsLocked(rotatedAddr) {
		t.Fatalf("expected IsLocked=true during 15-minute window")
	}

	// A different /64 prefix MUST remain unaffected.
	otherPrefix := tcpAddr("2001:db8:1111:3333::1", 55556)
	otherKey, ok, reason := lim.AcquirePreAuth(otherPrefix)
	if !ok {
		t.Fatalf("unrelated /64 blocked: %s", reason)
	}
	lim.ReleasePreAuth(otherKey)

	// 14 minutes later: still locked out.
	now = now.Add(14 * time.Minute)
	if _, ok, reason := lim.AcquirePreAuth(rotatedAddr); ok || reason != "locked_out" {
		t.Fatalf("expected still locked_out at 14m, got ok=%v reason=%q", ok, reason)
	}

	// After 15 minutes total: lockout expires cleanly.
	now = now.Add(2 * time.Minute)
	if lim.IsLocked(rotatedAddr) {
		t.Fatalf("expected IsLocked=false after 15m lockout expiry")
	}
	key, ok, reason := lim.AcquirePreAuth(rotatedAddr)
	if !ok {
		t.Fatalf("expected AcquirePreAuth to succeed after lockout expiry, got reason=%q", reason)
	}
	lim.ReleasePreAuth(key)
}

func TestAuthRateLimiterSuccessResetsCounterAndSlidingWindow(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	lim := NewAuthRateLimiter(cfg)

	peer := tcpAddr("192.168.1.90", 51000)
	// 4 failures, then 1 success -> resets failure count to 0.
	for i := 0; i < 4; i++ {
		k, ok, _ := lim.AcquirePreAuth(peer)
		if !ok {
			t.Fatalf("attempt %d blocked", i)
		}
		lim.RecordAuthFailure(k)
		lim.ReleasePreAuth(k)
	}
	k, ok, _ := lim.AcquirePreAuth(peer)
	if !ok {
		t.Fatalf("5th attempt should still be allowed before lockout")
	}
	lim.RecordAuthSuccess(k)
	lim.ReleasePreAuth(k)

	// 4 more failures after reset must NOT trigger lockout.
	for i := 1; i <= 4; i++ {
		k, ok, _ := lim.AcquirePreAuth(peer)
		if !ok {
			t.Fatalf("post-reset attempt %d blocked", i)
		}
		locked, cnt := lim.RecordAuthFailure(k)
		lim.ReleasePreAuth(k)
		if locked || cnt != i {
			t.Fatalf("post-reset attempt %d: locked=%v cnt=%d", i, locked, cnt)
		}
	}

	// Advance 5m+1s so sliding window clears the 4 failures.
	now = now.Add(5*time.Minute + time.Second)
	k, ok, _ = lim.AcquirePreAuth(peer)
	if !ok {
		t.Fatalf("expected allowed after 5m window slide")
	}
	locked, cnt := lim.RecordAuthFailure(k)
	lim.ReleasePreAuth(k)
	if locked || cnt != 1 {
		t.Fatalf("expected sliding window reset to cnt=1 locked=false, got cnt=%d locked=%v", cnt, locked)
	}
}

func TestAuthRateLimiterPreAuthConcurrencyCaps(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	lim := NewAuthRateLimiter(cfg)

	// Per-key cap = 3.
	peer := tcpAddr("2001:db8:aaaa:bbbb::1", 50001)
	var held []string
	for i := 0; i < 3; i++ {
		k, ok, reason := lim.AcquirePreAuth(peer)
		if !ok {
			t.Fatalf("per-key slot %d failed: %s", i, reason)
		}
		held = append(held, k)
	}
	// 4th concurrent handshake from a different /128 in the same /64 must hit per_key_preauth_limit.
	if _, ok, reason := lim.AcquirePreAuth(tcpAddr("2001:db8:aaaa:bbbb::9", 50004)); ok || reason != "per_key_preauth_limit" {
		t.Fatalf("expected per_key_preauth_limit, got ok=%v reason=%q", ok, reason)
	}
	for _, k := range held {
		lim.ReleasePreAuth(k)
	}
	held = nil

	// Global cap = 16 across distinct keys.
	for i := 0; i < 16; i++ {
		addr := tcpAddr(fmt.Sprintf("2001:db8:cccc:%x::1", i+1), 50100+i)
		k, ok, reason := lim.AcquirePreAuth(addr)
		if !ok {
			t.Fatalf("global slot %d failed: %s", i, reason)
		}
		held = append(held, k)
	}
	if lim.GlobalPreAuthCount() != 16 {
		t.Fatalf("GlobalPreAuthCount = %d, want 16", lim.GlobalPreAuthCount())
	}
	if _, ok, reason := lim.AcquirePreAuth(tcpAddr("2001:db8:cccc:999::1", 50999)); ok || reason != "global_preauth_limit" {
		t.Fatalf("expected global_preauth_limit, got ok=%v reason=%q", ok, reason)
	}

	// Release one -> next succeeds.
	lim.ReleasePreAuth(held[0])
	kNew, ok, reason := lim.AcquirePreAuth(tcpAddr("2001:db8:cccc:999::1", 50999))
	if !ok {
		t.Fatalf("expected global slot after release, got reason=%q", reason)
	}
	lim.ReleasePreAuth(kNew)
	for _, k := range held[1:] {
		lim.ReleasePreAuth(k)
	}
	if lim.GlobalPreAuthCount() != 0 {
		t.Fatalf("GlobalPreAuthCount after full release = %d, want 0", lim.GlobalPreAuthCount())
	}
}

func TestAuthRateLimiterBoundedCapacityEviction(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	lim := NewAuthRateLimiter(cfg)

	// Flood 5,000 distinct /64 prefixes with auth failures to verify hard 4,096 cap.
	for i := 0; i < 5000; i++ {
		now = now.Add(10 * time.Millisecond)
		hi := (i >> 16) & 0xffff
		lo := i & 0xffff
		addr := tcpAddr(fmt.Sprintf("2001:db8:%x:%x::1", hi+1, lo+1), 40000)
		k, ok, reason := lim.AcquirePreAuth(addr)
		if !ok {
			t.Fatalf("flood entry %d unexpectedly blocked: %s", i, reason)
		}
		lim.RecordAuthFailure(k)
		lim.ReleasePreAuth(k)
		if n := lim.EntryCount(); n > DefaultMaxTrackedKeys {
			t.Fatalf("EntryCount exceeded cap %d: got %d at i=%d", DefaultMaxTrackedKeys, n, i)
		}
	}
	if got := lim.EntryCount(); got != DefaultMaxTrackedKeys {
		t.Fatalf("EntryCount after 5000 fresh keys = %d, want %d", got, DefaultMaxTrackedKeys)
	}

	// Advance past FailureWindow (5m+1s) and insert 1 new key -> expired-first eviction sweeps all 4,096 stale entries!
	now = now.Add(6 * time.Minute)
	fresh := tcpAddr("2001:db8:ffff:eeee::1", 40000)
	k, ok, _ := lim.AcquirePreAuth(fresh)
	if !ok {
		t.Fatalf("fresh key after window expiry blocked")
	}
	lim.RecordAuthFailure(k)
	lim.ReleasePreAuth(k)
	if got := lim.EntryCount(); got != 1 {
		t.Fatalf("expected expired-first sweep to leave 1 entry, got %d", got)
	}
}

func TestAuthRateLimiterConcurrentRace(t *testing.T) {
	lim := NewAuthRateLimiter(DefaultRateLimitConfig())
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				addr := tcpAddr(fmt.Sprintf("2001:db8:%x:%x::%x", id+1, i%4, i+1), 50000+i)
				k, ok, _ := lim.AcquirePreAuth(addr)
				if ok {
					if i%3 == 0 {
						lim.RecordAuthFailure(k)
					} else {
						lim.RecordAuthSuccess(k)
					}
					lim.ReleasePreAuth(k)
				}
				_ = lim.IsLocked(addr)
				_ = lim.EntryCount()
			}
		}(g)
	}
	wg.Wait()
	if got := lim.GlobalPreAuthCount(); got != 0 {
		t.Fatalf("leaked GlobalPreAuthCount=%d", got)
	}
	_ = netip.Addr{}
}
