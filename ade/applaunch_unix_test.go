//go:build !windows

package ade

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestAppLauncherDefaultExecProcessSurvivesContextCancel verifies that
// defaultLaunchExec does NOT bind the launched desktop app to the short-lived RPC context.
func TestAppLauncherDefaultExecProcessSurvivesContextCancel(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := defaultLaunchExec(cctx, "/bin/sh", "-c", "echo $$ > "+pidFile+"; exec /bin/sleep 15"); err != nil {
		cancel()
		t.Fatalf("defaultLaunchExec failed: %v", err)
	}
	// Immediately cancel the RPC context just like Launch() returning would have done.
	cancel()

	var pid int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(pidFile)
		if err == nil && strings.TrimSpace(string(raw)) != "" {
			if parsed, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && parsed > 0 {
				pid = parsed
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid <= 0 {
		t.Fatalf("launched child never wrote pidFile %s (likely killed prematurely)", pidFile)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})

	// Wait past context cancellation to prove the detached process stays alive.
	time.Sleep(250 * time.Millisecond)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("launched child pid %d died after RPC context cancelled: %v", pid, err)
	}
}
