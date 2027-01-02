package input

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultBlockedInputRecentWindow is how long a zero-sent SendInput failure keeps uipiBlocked active.
	DefaultBlockedInputRecentWindow = 10 * time.Second
	// DefaultBlockedLogInterval rate-limits redacted SendInput failure logs to at most 1 per 10 seconds.
	DefaultBlockedLogInterval = 10 * time.Second
)

// SendInputTelemetry tracks SendInput rejections (e.g. ERROR_ACCESS_DENIED under Windows UIPI)
// with atomic timestamps/error codes and rate-limited redacted logging.
type SendInputTelemetry struct {
	lastBlockedAtUnixNano atomic.Int64
	lastErrorCode         atomic.Uint32

	logMu       sync.Mutex
	lastLogAt   time.Time
	suppressed  int
	logInterval time.Duration
	nowFn       func() time.Time
	logf        func(format string, args ...any)
}

func (t *SendInputTelemetry) now() time.Time {
	t.logMu.Lock()
	fn := t.nowFn
	t.logMu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// RecordFailure records a SendInput call that returned 0 events sent and emits a rate-limited,
// strictly redacted diagnostic line containing only the static op name, Win32 error code, and suppressed count.
func (t *SendInputTelemetry) RecordFailure(op string, errCode uint32) {
	now := t.now()
	t.lastBlockedAtUnixNano.Store(now.UnixNano())
	t.lastErrorCode.Store(errCode)

	t.logMu.Lock()
	interval := t.logInterval
	if interval <= 0 {
		interval = DefaultBlockedLogInterval
	}
	if !t.lastLogAt.IsZero() && now.Sub(t.lastLogAt) < interval {
		t.suppressed++
		t.logMu.Unlock()
		return
	}
	suppressed := t.suppressed
	t.suppressed = 0
	t.lastLogAt = now
	logFn := t.logf
	t.logMu.Unlock()

	if logFn == nil {
		logFn = log.Printf
	}
	if suppressed > 0 {
		logFn("input: SendInput blocked op=%s win32Err=%d suppressed=%d", op, errCode, suppressed)
		return
	}
	logFn("input: SendInput blocked op=%s win32Err=%d", op, errCode)
}

// RecentBlocked reports whether a SendInput failure was recorded within window.
func (t *SendInputTelemetry) RecentBlocked(window time.Duration) bool {
	if window <= 0 {
		window = DefaultBlockedInputRecentWindow
	}
	ts := t.lastBlockedAtUnixNano.Load()
	if ts <= 0 {
		return false
	}
	age := t.now().Sub(time.Unix(0, ts))
	return age <= window
}

// LastBlock returns the timestamp and Win32 error code of the most recent SendInput failure.
func (t *SendInputTelemetry) LastBlock() (time.Time, uint32) {
	ts := t.lastBlockedAtUnixNano.Load()
	code := t.lastErrorCode.Load()
	if ts <= 0 {
		return time.Time{}, code
	}
	return time.Unix(0, ts), code
}

// RecentInputBlocked reports whether b has recorded a blocked SendInput event within window.
func RecentInputBlocked(b Backend, window time.Duration) bool {
	if b == nil {
		return false
	}
	if tb, ok := b.(interface{ RecentInputBlocked(time.Duration) bool }); ok {
		return tb.RecentInputBlocked(window)
	}
	return false
}
