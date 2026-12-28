package ade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry represents one sanitized audit log event written to agent-audit.jsonl.
// Never records raw prompts, command bodies, diff contents, credentials, or PII.
type AuditEntry struct {
	Timestamp   string         `json:"ts"`
	Action      string         `json:"action"`
	ClientID    string         `json:"clientId,omitempty"`
	Driver      string         `json:"driver,omitempty"`
	SessionID   string         `json:"sessionId,omitempty"`
	RiskRule    string         `json:"riskRule,omitempty"`
	ChallengeID string         `json:"challengeId,omitempty"`
	Outcome     string         `json:"outcome"`
	Detail      string         `json:"detail,omitempty"`
	Meta        map[string]any `json:"meta,omitempty"`
}

// AuditLogger appends sanitized JSONL entries inside a 0700 user config directory with 0600 permissions on Unix.
// On Windows, the file resides under %APPDATA%\MacTapWindows which inherits per-user profile ACLs.
type AuditLogger struct {
	path string
	mu   sync.Mutex
}

// NewAuditLogger creates an audit logger targeting path.
func NewAuditLogger(path string) (*AuditLogger, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o600)
	_ = f.Close()
	return &AuditLogger{path: path}, nil
}

// Path returns the backing audit file path.
func (l *AuditLogger) Path() string {
	return l.path
}

// Record writes one sanitized JSON line atomically under lock.
func (l *AuditLogger) Record(e AuditEntry) error {
	if l == nil {
		return nil
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Chmod(0o600)
	_, err = f.Write(line)
	return err
}
