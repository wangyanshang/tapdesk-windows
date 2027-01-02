package input

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSendInputTelemetryRateLimitAndRecency(t *testing.T) {
	now := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var logs []string
	tel := &SendInputTelemetry{
		logInterval: 10 * time.Second,
		nowFn: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		logf: func(format string, args ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		},
	}

	if tel.RecentBlocked(10 * time.Second) {
		t.Fatal("fresh telemetry must not report recent block")
	}

	// First failure logs immediately.
	tel.RecordFailure("mouse_button", 5)
	if !tel.RecentBlocked(10 * time.Second) {
		t.Fatal("expected RecentBlocked=true right after failure")
	}
	at, code := tel.LastBlock()
	if !at.Equal(now) || code != 5 {
		t.Fatalf("LastBlock = (%v, %d), want (%v, 5)", at, code, now)
	}

	// Next 3 failures inside 10s are suppressed.
	mu.Lock()
	now = now.Add(3 * time.Second)
	mu.Unlock()
	tel.RecordFailure("mouse_move", 5)
	tel.RecordFailure("key_vk", 5)
	tel.RecordFailure("mouse_wheel", 5)

	mu.Lock()
	if len(logs) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 log inside rate-limit window, got %d: %v", len(logs), logs)
	}
	mu.Unlock()

	// After 10s elapses, next failure logs with suppressed=3.
	mu.Lock()
	now = now.Add(8 * time.Second) // total +11s from first log
	mu.Unlock()
	tel.RecordFailure("mouse_button", 5)

	mu.Lock()
	if len(logs) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 logs after window elapsed, got %d: %v", len(logs), logs)
	}
	second := logs[1]
	mu.Unlock()
	if !strings.Contains(second, "suppressed=3") || !strings.Contains(second, "win32Err=5") {
		t.Fatalf("unexpected second log line: %q", second)
	}

	// Window expires after 11s without further failures.
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()
	if tel.RecentBlocked(10 * time.Second) {
		t.Fatal("expected RecentBlocked=false after window elapsed")
	}
}
