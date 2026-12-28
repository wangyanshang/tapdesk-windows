package companion

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingLogWriterRotationAndRedaction(t *testing.T) {
	if DefaultDiagnosticLogMaxBytes != 1024*1024 {
		t.Fatalf("DefaultDiagnosticLogMaxBytes = %d, want 1 MiB", DefaultDiagnosticLogMaxBytes)
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "tapdesk.log")
	var stderrBuf bytes.Buffer

	// Use a 256-byte limit to exercise rotation deterministically without writing 2 MiB in tests.
	w := NewRotatingLogWriter(logPath, 256, &stderrBuf)
	defer w.Close()

	// Write sensitive key=value fields and verify strict redaction in BOTH log file and stderr tee.
	secretLine := "startup hostId=ABCD rfbSecret=Xk92Pm4Q sharedKey=TOPSECRETKEY password=hunter2 token=tok123\r\x00\n"
	if _, err := w.Write([]byte(secretLine)); err != nil {
		t.Fatalf("Write secretLine: %v", err)
	}
	for _, leaked := range []string{"Xk92Pm4Q", "TOPSECRETKEY", "hunter2", "tok123", "\x00", "\r"} {
		if strings.Contains(stderrBuf.String(), leaked) {
			t.Fatalf("stderr leaked forbidden token %q: %q", leaked, stderrBuf.String())
		}
	}
	if !strings.Contains(stderrBuf.String(), "rfbSecret=[REDACTED]") || !strings.Contains(stderrBuf.String(), "sharedKey=[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers in sanitized output, got %q", stderrBuf.String())
	}

	// Trigger multiple rotations past maxBytes -> active file stays bounded and only a single .old file exists.
	chunk := strings.Repeat("A", 120) + "\n"
	for i := 0; i < 6; i++ {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatalf("Write chunk %d: %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	curInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat active log: %v", err)
	}
	oldInfo, err := os.Stat(logPath + ".old")
	if err != nil {
		t.Fatalf("stat rotated .old log: %v", err)
	}
	if curInfo.Size() == 0 || curInfo.Size() > 256 {
		t.Fatalf("active log size = %d, expected in (0, 256]", curInfo.Size())
	}
	if oldInfo.Size() == 0 || oldInfo.Size() > 256 {
		t.Fatalf("rotated .old log size = %d, expected in (0, 256]", oldInfo.Size())
	}

	// Verify rotated .old and current files contain zero leaked secret values.
	for _, p := range []string{logPath, logPath + ".old"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, leaked := range []string{"Xk92Pm4Q", "TOPSECRETKEY", "hunter2", "tok123"} {
			if strings.Contains(string(raw), leaked) {
				t.Fatalf("%s leaked secret %q", p, leaked)
			}
		}
	}

	// Verify only tapdesk.log and tapdesk.log.old exist (strictly single .old rotation).
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected exactly 2 files (tapdesk.log + tapdesk.log.old), got %d", len(entries))
	}
}

func TestRotatingLogWriterUnwritableFallbackToStderr(t *testing.T) {
	// Point path directly to an existing directory so OpenFile fails -> must silently fall back to stderr.
	dir := t.TempDir()
	var stderrBuf bytes.Buffer
	w := NewRotatingLogWriter(dir, 1024, &stderrBuf)
	defer w.Close()

	if _, err := w.Write([]byte("rfb: accepted peer=192.168.1.10\n")); err != nil {
		t.Fatalf("Write with unwritable path returned error: %v", err)
	}
	if !strings.Contains(stderrBuf.String(), "rfb: accepted peer=192.168.1.10") {
		t.Fatalf("expected fallback write to stderr, got %q", stderrBuf.String())
	}
}
