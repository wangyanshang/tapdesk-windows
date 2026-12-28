package ade

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	validIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
	ansiEscapeRe      = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07`)
	approvalPromptRe  = regexp.MustCompile(`(?i)(\[y/n\]|\(y/n\)|\[yes/no\]|\(yes/no\)|do you want to\s+(?:proceed|allow|run|continue|execute|approve)|allow\s+[^\n]{1,120}\?|approve\s+[^\n]{1,120}\?|confirm\s+[^\n]{1,120}\?|continue\?|proceed\?|press enter to|是否允许|是否继续|确认执行|等待批准|批准执行)`)
	autoApprovedRe    = regexp.MustCompile(`(?i)auto[- ]?approved`)
)

// ValidateIdentifier ensures IDs (ResumeID, TemplateID, Orca handle) cannot inject CLI flags.
func ValidateIdentifier(id string) error {
	s := strings.TrimSpace(id)
	if s == "" {
		return errors.New("identifier is empty")
	}
	if strings.HasPrefix(s, "-") || len(s) > 160 || !validIdentifierRe.MatchString(s) {
		return errors.New("invalid identifier: must match ^[A-Za-z0-9_.:-]+$ and not start with '-'")
	}
	return nil
}

// MatchesApprovalPrompt returns true only for genuine interactive confirmation prompts.
func MatchesApprovalPrompt(raw string) bool {
	clean := strings.TrimSpace(stripANSI(raw))
	if clean == "" {
		return false
	}
	var filtered []string
	for _, line := range strings.Split(clean, "\n") {
		if autoApprovedRe.MatchString(line) {
			continue
		}
		filtered = append(filtered, line)
	}
	joined := strings.TrimSpace(strings.Join(filtered, "\n"))
	if joined == "" {
		return false
	}
	return approvalPromptRe.MatchString(joined)
}

// ResolveCLIPath searches PATH and common developer bin directories on Windows/Unix
// (strictly using os.UserHomeDir() / env vars, zero hardcoded usernames).
func ResolveCLIPath(binaryName string, extraCandidates ...string) string {
	trimmed := strings.TrimSpace(binaryName)
	if trimmed == "" {
		return ""
	}
	if filepath.IsAbs(trimmed) {
		if st, err := os.Stat(trimmed); err == nil && !st.IsDir() {
			return trimmed
		}
		return ""
	}
	if p, err := exec.LookPath(trimmed); err == nil && p != "" {
		return p
	}
	if runtime.GOOS == "windows" && filepath.Ext(trimmed) == "" {
		for _, ext := range []string{".exe", ".cmd", ".bat"} {
			if p, err := exec.LookPath(trimmed + ext); err == nil && p != "" {
				return p
			}
		}
	}

	candidates := append([]string{}, extraCandidates...)
	names := []string{trimmed}
	if runtime.GOOS == "windows" && filepath.Ext(trimmed) == "" {
		names = []string{trimmed + ".exe", trimmed + ".cmd", trimmed + ".bat", trimmed}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, n := range names {
			candidates = append(candidates,
				filepath.Join(home, ".local", "bin", n),
				filepath.Join(home, ".opencode", "bin", n),
				filepath.Join(home, ".npm-global", "bin", n),
				filepath.Join(home, ".bun", "bin", n),
				filepath.Join(home, ".cargo", "bin", n),
				filepath.Join(home, "scoop", "shims", n),
			)
		}
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		for _, n := range names {
			candidates = append(candidates, filepath.Join(appData, "npm", n))
		}
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		for _, n := range names {
			candidates = append(candidates,
				filepath.Join(localApp, "Programs", trimmed, n),
				filepath.Join(localApp, "Microsoft", "WinGet", "Links", n),
				filepath.Join(localApp, "pnpm", n),
			)
		}
	}
	if runtime.GOOS != "windows" {
		candidates = append(candidates,
			filepath.Join("/opt/homebrew/bin", trimmed),
			filepath.Join("/usr/local/bin", trimmed),
			filepath.Join("/usr/bin", trimmed),
		)
	}

	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// EnrichedPATH returns an augmented PATH so child CLIs launched from GUI mode locate npm/cargo/local bins.
func EnrichedPATH() string {
	existing := os.Getenv("PATH")
	parts := strings.Split(existing, string(os.PathListSeparator))
	seen := make(map[string]struct{}, len(parts))
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		key := canonicalPathKey(p)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	for _, p := range parts {
		add(p)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(filepath.Join(home, ".local", "bin"))
		add(filepath.Join(home, ".opencode", "bin"))
		add(filepath.Join(home, ".npm-global", "bin"))
		add(filepath.Join(home, ".bun", "bin"))
		add(filepath.Join(home, ".cargo", "bin"))
		add(filepath.Join(home, "scoop", "shims"))
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		add(filepath.Join(appData, "npm"))
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		add(filepath.Join(localApp, "Microsoft", "WinGet", "Links"))
		add(filepath.Join(localApp, "pnpm"))
	}
	if runtime.GOOS != "windows" {
		add("/opt/homebrew/bin")
		add("/usr/local/bin")
		add("/usr/bin")
		add("/bin")
	}
	return strings.Join(out, string(os.PathListSeparator))
}

// LineEditResult captures simulated terminal line-editing state for high-risk command inspection.
type LineEditResult struct {
	EffectiveLine   string
	HasCursorEscape bool
	HasNewline      bool
	HasControlClear bool
}

// SimulateLineEdit applies terminal line-editing semantics and detects cursor-movement escapes.
func SimulateLineEdit(prev string, prevCursorEsc bool, chunk []byte) LineEditResult {
	runes := []rune(prev)
	hasCursor := prevCursorEsc
	hasNewline := false
	hasClear := false

	i := 0
	for i < len(chunk) {
		b := chunk[i]
		switch b {
		case '\x7f', '\x08':
			if len(runes) > 0 {
				runes = runes[:len(runes)-1]
			}
			i++
		case '\x15', '\x03':
			runes = runes[:0]
			hasCursor = false
			hasClear = true
			i++
		case '\x17':
			for len(runes) > 0 && (runes[len(runes)-1] == ' ' || runes[len(runes)-1] == '\t') {
				runes = runes[:len(runes)-1]
			}
			for len(runes) > 0 && runes[len(runes)-1] != ' ' && runes[len(runes)-1] != '\t' {
				runes = runes[:len(runes)-1]
			}
			i++
		case '\r', '\n':
			hasNewline = true
			i++
		case '\x1b':
			if i+1 < len(chunk) && (chunk[i+1] == '[' || chunk[i+1] == 'O') {
				j := i + 2
				for j < len(chunk) && chunk[j] >= 0x20 && chunk[j] <= 0x3f {
					j++
				}
				if j < len(chunk) {
					finalByte := chunk[j]
					if finalByte == 'D' || finalByte == 'C' || finalByte == 'H' || finalByte == 'F' || finalByte == '~' || finalByte == 'A' || finalByte == 'B' {
						hasCursor = true
					}
					j++
				}
				i = j
			} else {
				i++
			}
		default:
			if b < 0x20 && b != '\t' {
				if b == 0x01 || b == 0x02 || b == 0x05 || b == 0x06 || b == 0x0b {
					hasCursor = true
				}
				i++
				continue
			}
			r, sz := utf8.DecodeRune(chunk[i:])
			if sz <= 0 {
				i++
				continue
			}
			runes = append(runes, r)
			i += sz
		}
	}

	if len(runes) > 1024 {
		runes = runes[len(runes)-1024:]
	}
	return LineEditResult{
		EffectiveLine:   string(runes),
		HasCursorEscape: hasCursor,
		HasNewline:      hasNewline,
		HasControlClear: hasClear,
	}
}

// DriverHealth describes availability and platform notes for one AgentDriver (byte-exact Mac 2.5.2 schema).
type DriverHealth struct {
	Driver      string `json:"driver"`
	DisplayName string `json:"displayName"`
	Available   bool   `json:"available"`
	Optional    bool   `json:"optional,omitempty"`
	Mode        string `json:"mode"` // "cli", "pty", "rescue_only", "template"
	BinaryPath  string `json:"binaryPath,omitempty"`
	Version     string `json:"version,omitempty"`
	ArchNote    string `json:"archNote,omitempty"`
	StatusText  string `json:"statusText"`
}

// ApprovalItem represents a pending human decision / approval card (byte-exact Mac 2.5.2 schema).
type ApprovalItem struct {
	ID            string   `json:"id"`
	Driver        string   `json:"driver"`
	SessionID     string   `json:"sessionId"`
	Title         string   `json:"title"`
	Prompt        string   `json:"prompt"`
	Options       []string `json:"options,omitempty"`
	Severity      string   `json:"severity"` // "info", "approval", "warning"
	CreatedAt     string   `json:"createdAt"`
	Kind          string   `json:"kind,omitempty"`          // e.g. "orca_item", "terminal_prompt"
	ItemNumber    int      `json:"itemNumber,omitempty"`    // Orca item number when Kind == "orca_item"
	BotName       string   `json:"botName,omitempty"`       // Orca bot display name
	Question      string   `json:"question,omitempty"`      // Structured decision question text
	WindowAppName string   `json:"windowAppName,omitempty"` // App name for Scheme C focus
}

// SessionCapabilities declares the real interactive operations supported by a session.
type SessionCapabilities struct {
	CanReply       bool `json:"canReply"`
	CanInterrupt   bool `json:"canInterrupt"`
	CanGitDiff     bool `json:"canGitDiff"`
	CanApprove     bool `json:"canApprove"`
	CanFocusWindow bool `json:"canFocusWindow"`
}

// Session is the unified model across all supported drivers (byte-exact Mac 2.5.2 schema).
type Session struct {
	ID            string               `json:"id"`
	Driver        string               `json:"driver"`
	Title         string               `json:"title"`
	Workdir       string               `json:"workdir"`
	Branch        string               `json:"branch,omitempty"`
	State         string               `json:"state"` // "running", "waiting_approval", "idle", "done", "error"
	Subtitle      string               `json:"subtitle,omitempty"`
	LastMessage   string               `json:"lastMessage,omitempty"`
	SummaryLine   string               `json:"summaryLine,omitempty"`
	WindowAppName string               `json:"windowAppName,omitempty"`
	Capabilities  *SessionCapabilities `json:"capabilities,omitempty"`
	SupportsPTY   bool                 `json:"supportsPty"`
	NeedsApproval bool                 `json:"needsApproval"`
	Approval      *ApprovalItem        `json:"approval,omitempty"`
	UpdatedAt     string               `json:"updatedAt"`
	Meta          map[string]any       `json:"meta,omitempty"`
}

// SessionAndApprovalLister is optionally implemented by drivers surfacing standalone approval items.
type SessionAndApprovalLister interface {
	ListSessionsAndApprovals(ctx context.Context) ([]Session, []ApprovalItem, error)
}

// DriverEvent is emitted asynchronously by drivers when logs, approvals, completion, or errors occur.
type DriverEvent struct {
	Type      string        `json:"type"` // "log_append", "approval_required", "task_completed", "error_alert", "session_updated"
	Driver    string        `json:"driver"`
	SessionID string        `json:"sessionId"`
	Data      string        `json:"data,omitempty"`
	Approval  *ApprovalItem `json:"approval,omitempty"`
	State     string        `json:"state,omitempty"`
	Timestamp string        `json:"ts"`
}

// StartRequest creates a new managed session.
type StartRequest struct {
	Driver     string `json:"driver"`
	Workdir    string `json:"workdir"`
	Prompt     string `json:"prompt"`
	ResumeID   string `json:"resumeId,omitempty"`
	Title      string `json:"title,omitempty"`
	Command    string `json:"command,omitempty"`
	CustomCmd  string `json:"customCmd,omitempty"`
	TemplateID string `json:"templateId,omitempty"`
	Cols       uint16 `json:"cols,omitempty"`
	Rows       uint16 `json:"rows,omitempty"`
}

func (r StartRequest) EffectiveCommand() string {
	if strings.TrimSpace(r.CustomCmd) != "" {
		return strings.TrimSpace(r.CustomCmd)
	}
	return strings.TrimSpace(r.Command)
}

// PTYLineTracker is implemented by interactive drivers so line editing state persists across chunks.
type PTYLineTracker interface {
	PreviewPTYEdit(sessionID string, chunk []byte) (LineEditResult, error)
	CommitPTYEdit(sessionID string, res LineEditResult, resetAfterSubmit bool)
	ScrubPTYLine(sessionID string) error
	GetApprovalContext(ctx context.Context, sessionID string, maxLogBytes int) string
}

// PipeBufferedPTY is implemented by pipe-backed (non-ConPTY) drivers whose ade.pty.write input
// must be line-buffered in memory and flushed only as sanitized complete lines on \r/\n.
type PipeBufferedPTY interface {
	IsPipeBuffered() bool
}

// ActiveCounter reports the number of currently active interactive sessions for on-demand keepalive.
type ActiveCounter interface {
	ActiveCount() int
}

// AgentDriver is the pluggable interface implemented by all CLI/agent drivers.
type AgentDriver interface {
	Name() string
	Health(ctx context.Context) DriverHealth
	ListSessions(ctx context.Context) ([]Session, error)
	StartSession(ctx context.Context, req StartRequest) (*Session, error)
	SendPrompt(ctx context.Context, sessionID, text string) error
	ResolveApproval(ctx context.Context, sessionID, decision string) error
	InterruptSession(ctx context.Context, sessionID string) error
	ReadLogs(ctx context.Context, sessionID string) (string, error)
	WritePTY(ctx context.Context, sessionID string, data []byte) error
	ResizePTY(ctx context.Context, sessionID string, cols, rows uint16) error
	Close() error
}

// RingBuffer stores bounded byte log history to prevent OOM during long sessions.
type RingBuffer struct {
	mu   sync.Mutex
	max  int
	data []byte
}

func NewRingBuffer(maxBytes int) *RingBuffer {
	if maxBytes <= 0 {
		maxBytes = 128 * 1024
	}
	return &RingBuffer{max: maxBytes}
}

func (r *RingBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(p) >= r.max {
		r.data = append(r.data[:0], p[len(p)-r.max:]...)
		return len(p), nil
	}
	r.data = append(r.data, p...)
	if len(r.data) > r.max {
		excess := len(r.data) - r.max
		copy(r.data, r.data[excess:])
		r.data = r.data[:r.max]
	}
	return len(p), nil
}

func (r *RingBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.data)
}

func (r *RingBuffer) TailString(maxBytes int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if maxBytes <= 0 || len(r.data) <= maxBytes {
		return string(r.data)
	}
	return string(r.data[len(r.data)-maxBytes:])
}

func (r *RingBuffer) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.data)
}

func nowISO() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func stripANSI(s string) string {
	return ansiEscapeRe.ReplaceAllString(s, "")
}

func truncateText(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

func conciseSingleLine(s string, max int) string {
	clean := stripANSI(s)
	fields := strings.Fields(clean)
	if len(fields) == 0 {
		return ""
	}
	return truncateText(strings.Join(fields, " "), max)
}

func randID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
