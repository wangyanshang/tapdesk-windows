package companion

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const (
	// DefaultDiagnosticLogMaxBytes caps tapdesk.log at 1 MiB before rotating to tapdesk.log.old.
	DefaultDiagnosticLogMaxBytes int64 = 1024 * 1024
	// DiagnosticLogFileName is the sanitized diagnostic log file name inside the user config directory.
	DiagnosticLogFileName = "tapdesk.log"
)

// DefaultDiagnosticLogPath returns <os.UserConfigDir()>/MacTapWindows/tapdesk.log
// (matching %APPDATA%\MacTapWindows\tapdesk.log on Windows).
func DefaultDiagnosticLogPath() (string, error) {
	if base := strings.TrimSpace(os.Getenv("APPDATA")); base != "" {
		return filepath.Join(base, "MacTapWindows", DiagnosticLogFileName), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return "", err
	}
	return filepath.Join(dir, "MacTapWindows", DiagnosticLogFileName), nil
}

// secretKVRe provides defense-in-depth redaction for any accidental secret key=value pairs in logs.
var secretKVRe = regexp.MustCompile(`(?i)\b(rfbsecret|sharedkey|password|passcode|pairingcode|hostauthtoken|auth_token|authtoken|token|secret|challenge|response)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;&]+)`)

// SanitizeLogBytes strips NUL/CR control bytes and redacts any secret key-value fields.
func SanitizeLogBytes(in []byte) []byte {
	s := string(in)
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\r", "")
	s = secretKVRe.ReplaceAllString(s, "${1}${2}[REDACTED]")
	return []byte(s)
}

// RotatingLogWriter tees sanitized diagnostic logs to a bounded file (single .old rotation)
// and an optional secondary writer (typically os.Stderr), falling back silently if the file
// cannot be opened or written.
type RotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	size     int64
	stderr   io.Writer
}

// NewRotatingLogWriter opens path for bounded diagnostic logging.
// If path is empty or unwritable, writes fall back silently to stderr without returning an error.
func NewRotatingLogWriter(path string, maxBytes int64, stderr io.Writer) *RotatingLogWriter {
	if maxBytes <= 0 {
		maxBytes = DefaultDiagnosticLogMaxBytes
	}
	w := &RotatingLogWriter{
		path:     strings.TrimSpace(path),
		maxBytes: maxBytes,
		stderr:   stderr,
	}
	w.openInitial()
	return w
}

func (w *RotatingLogWriter) openInitial() {
	if w.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(w.path), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_ = os.Chmod(w.path, 0o600)
	var sz int64
	if st, err := f.Stat(); err == nil {
		sz = st.Size()
	}
	w.file = f
	w.size = sz
}

// Write sanitizes p, rotates the log file at maxBytes into <path>.old, and writes to both
// the log file (when writable) and stderr (best-effort, ignoring invalid handles in GUI mode).
func (w *RotatingLogWriter) Write(p []byte) (int, error) {
	sanitized := SanitizeLogBytes(p)

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stderr != nil {
		_, _ = w.stderr.Write(sanitized)
	}
	if w.file == nil {
		return len(p), nil
	}
	if w.size > 0 && w.size+int64(len(sanitized)) > w.maxBytes {
		w.rotateLocked()
	}
	if w.file == nil {
		return len(p), nil
	}
	n, err := w.file.Write(sanitized)
	if err != nil {
		_ = w.file.Close()
		w.file = nil
		return len(p), nil
	}
	w.size += int64(n)
	return len(p), nil
}

func (w *RotatingLogWriter) rotateLocked() {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	oldPath := w.path + ".old"
	_ = os.Remove(oldPath)
	_ = os.Rename(w.path, oldPath)

	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		w.size = 0
		return
	}
	_ = os.Chmod(w.path, 0o600)
	w.file = f
	w.size = 0
}

// Close closes the underlying log file if open.
func (w *RotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// SetupDefaultDiagnosticLog configures the standard library logger to tee sanitized diagnostic
// output into <UserConfigDir>/MacTapWindows/tapdesk.log (max 1 MiB, single .old rotation),
// silently falling back to os.Stderr if the path is unwritable.
func SetupDefaultDiagnosticLog() *RotatingLogWriter {
	path, _ := DefaultDiagnosticLogPath()
	w := NewRotatingLogWriter(path, DefaultDiagnosticLogMaxBytes, os.Stderr)
	log.SetOutput(w)
	log.SetFlags(log.LstdFlags | log.LUTC)
	return w
}
