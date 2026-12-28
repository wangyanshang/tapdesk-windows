package ade

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ProcessSession wraps an interactive child CLI process with pure-Go pipes (CGO_ENABLED=0),
// bounded 192 KiB ring buffer, real approval prompt detection, and persistent line-edit tracking.
type ProcessSession struct {
	ID      string
	Driver  string
	Title   string
	Workdir string
	CmdLine string

	mu          sync.Mutex
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	buf         *RingBuffer
	state       string
	lastMessage string
	approval    *ApprovalItem
	updatedAt   time.Time
	closed      bool
	emit        func(DriverEvent)
	lastAlertAt time.Time
	cols        uint16
	rows        uint16

	lineBuf      string
	hasCursorEsc bool
	readWG       sync.WaitGroup
}

// StartProcessSession spawns command+args directly (ZERO shell invocation) with bounded ring buffer.
func StartProcessSession(id, driverName, title, workdir string, extraEnv []string, cols, rows uint16, emit func(DriverEvent), command string, args ...string) (*ProcessSession, error) {
	if cols == 0 {
		cols = 100
	}
	if rows == 0 {
		rows = 32
	}

	cmd := exec.Command(command, args...)
	cmd.Dir = workdir
	configureSessionCmd(cmd)

	env := make([]string, 0, len(os.Environ())+len(extraEnv)+4)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH="+EnrichedPATH(),
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
	)
	env = append(env, extraEnv...)
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start session %s: %w", command, err)
	}

	s := &ProcessSession{
		ID:        id,
		Driver:    driverName,
		Title:     title,
		Workdir:   workdir,
		CmdLine:   strings.TrimSpace(command + " " + strings.Join(args, " ")),
		cmd:       cmd,
		stdin:     stdin,
		buf:       NewRingBuffer(192 * 1024),
		state:     "running",
		updatedAt: time.Now().UTC(),
		emit:      emit,
		cols:      cols,
		rows:      rows,
	}

	s.readWG.Add(2)
	go s.readPipe(stdout)
	go s.readPipe(stderr)
	go s.waitLoop()

	return s, nil
}

func (s *ProcessSession) readPipe(r io.Reader) {
	defer s.readWG.Done()
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, tmp[:n])
			_, _ = s.buf.Write(chunk)
			clean := strings.TrimSpace(stripANSI(string(chunk)))

			var approvalEvent *DriverEvent
			s.mu.Lock()
			s.updatedAt = time.Now().UTC()
			if clean != "" {
				lines := strings.Split(clean, "\n")
				lastLine := strings.TrimSpace(lines[len(lines)-1])
				if len(lastLine) > 180 {
					lastLine = lastLine[:180] + "..."
				}
				if lastLine != "" {
					s.lastMessage = lastLine
				}
				if MatchesApprovalPrompt(clean) && time.Since(s.lastAlertAt) > 2*time.Second {
					s.state = "waiting_approval"
					s.lastAlertAt = time.Now()
					recentCtx := strings.TrimSpace(stripANSI(s.buf.TailString(2048)))
					if recentCtx == "" {
						recentCtx = clean
					}
					item := &ApprovalItem{
						ID:        fmt.Sprintf("apr_%s_%d", s.ID, time.Now().UnixMilli()),
						Driver:    s.Driver,
						SessionID: s.ID,
						Title:     fmt.Sprintf("%s Approval Required", strings.ToUpper(s.Driver)),
						Prompt:    truncateText(recentCtx, 1024),
						Options:   []string{"Approve (y)", "Deny (n)", "Interrupt (^C)"},
						Severity:  "approval",
						CreatedAt: nowISO(),
						Kind:      "terminal_prompt",
						Question:  conciseSingleLine(clean, 180),
					}
					s.approval = item
					ev := DriverEvent{
						Type:      "approval_required",
						Driver:    s.Driver,
						SessionID: s.ID,
						Data:      clean,
						Approval:  item,
						State:     s.state,
						Timestamp: nowISO(),
					}
					approvalEvent = &ev
				}
			}
			emit := s.emit
			s.mu.Unlock()

			if emit != nil {
				emit(DriverEvent{
					Type:      "log_append",
					Driver:    s.Driver,
					SessionID: s.ID,
					Data:      string(chunk),
					Timestamp: nowISO(),
				})
				if approvalEvent != nil {
					emit(*approvalEvent)
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *ProcessSession) waitLoop() {
	s.readWG.Wait()
	err := s.cmd.Wait()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.updatedAt = time.Now().UTC()
	s.approval = nil
	s.lineBuf = ""
	s.hasCursorEsc = false
	evType := "task_completed"
	if err != nil {
		s.state = "error"
		s.lastMessage = fmt.Sprintf("Process exited: %v", err)
		evType = "error_alert"
	} else {
		s.state = "done"
		if s.lastMessage == "" {
			s.lastMessage = "Session completed"
		}
	}
	emit := s.emit
	state := s.state
	msg := s.lastMessage
	stdin := s.stdin
	s.stdin = nil
	s.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	if emit != nil {
		emit(DriverEvent{
			Type:      evType,
			Driver:    s.Driver,
			SessionID: s.ID,
			State:     state,
			Data:      msg,
			Timestamp: nowISO(),
		})
	}
}

func (s *ProcessSession) PreviewEdit(chunk []byte) LineEditResult {
	s.mu.Lock()
	prev := s.lineBuf
	prevEsc := s.hasCursorEsc
	s.mu.Unlock()
	return SimulateLineEdit(prev, prevEsc, chunk)
}

func (s *ProcessSession) CommitEdit(res LineEditResult, reset bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if reset || res.HasNewline || res.HasControlClear {
		s.lineBuf = ""
		s.hasCursorEsc = false
		return
	}
	s.lineBuf = res.EffectiveLine
	s.hasCursorEsc = res.HasCursorEscape
}

// ScrubLine clears the in-memory line buffer without writing raw control bytes (0x15)
// into a non-TTY OS pipe, preventing pipe/buffer desync or garbage contamination.
func (s *ProcessSession) ScrubLine() error {
	s.mu.Lock()
	s.lineBuf = ""
	s.hasCursorEsc = false
	s.mu.Unlock()
	return nil
}

func (s *ProcessSession) RecentContext(maxLogBytes int) string {
	if maxLogBytes <= 0 {
		maxLogBytes = 2048
	}
	s.mu.Lock()
	var aprPrompt string
	if s.approval != nil {
		aprPrompt = s.approval.Prompt
	}
	s.mu.Unlock()
	tail := strings.TrimSpace(stripANSI(s.buf.TailString(maxLogBytes)))
	if aprPrompt != "" && tail != "" && !strings.Contains(tail, aprPrompt) {
		return aprPrompt + "\n" + tail
	}
	if tail != "" {
		return tail
	}
	return aprPrompt
}

func (s *ProcessSession) Write(data []byte) error {
	s.mu.Lock()
	if s.closed || s.stdin == nil {
		s.mu.Unlock()
		return errors.New("session is closed")
	}
	stdin := s.stdin
	if s.state == "waiting_approval" {
		s.state = "running"
		s.approval = nil
	}
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()

	// Normalize bare CR to LF for piped stdin readline compatibility.
	normalized := normalizePipeLineEndings(data)
	_, err := stdin.Write(normalized)
	return err
}

func normalizePipeLineEndings(data []byte) []byte {
	if !bytes.ContainsRune(data, '\r') {
		return data
	}
	// Replace CRLF -> LF, then lone CR -> LF
	out := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(out, []byte("\r"), []byte("\n"))
}

func (s *ProcessSession) Interrupt() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("session is closed")
	}
	stdin := s.stdin
	cmd := s.cmd
	if s.state == "waiting_approval" {
		s.state = "running"
		s.approval = nil
	}
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()

	if stdin != nil {
		_, _ = stdin.Write([]byte{0x03})
	}
	interruptProcess(cmd)
	return nil
}

func (s *ProcessSession) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("session is closed")
	}
	s.cols = cols
	s.rows = rows
	return nil
}

func (s *ProcessSession) Logs() string {
	return s.buf.String()
}

func (s *ProcessSession) TailLogs(maxBytes int) string {
	return s.buf.TailString(maxBytes)
}

func (s *ProcessSession) Snapshot() Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var apr *ApprovalItem
	if s.approval != nil {
		cp := *s.approval
		apr = &cp
	}
	active := !s.closed
	summary := conciseSingleLine(s.lastMessage, 140)
	if summary == "" {
		summary = conciseSingleLine(s.Title, 140)
	}
	return Session{
		ID:          s.ID,
		Driver:      s.Driver,
		Title:       s.Title,
		Workdir:     s.Workdir,
		State:       s.state,
		Subtitle:    s.CmdLine,
		LastMessage: s.lastMessage,
		SummaryLine: summary,
		Capabilities: &SessionCapabilities{
			CanReply:       active,
			CanInterrupt:   active,
			CanGitDiff:     strings.TrimSpace(s.Workdir) != "",
			CanApprove:     active && apr != nil,
			CanFocusWindow: false,
		},
		SupportsPTY:   active,
		NeedsApproval: apr != nil,
		Approval:      apr,
		UpdatedAt:     s.updatedAt.Format(time.RFC3339),
	}
}

func (s *ProcessSession) IsActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && (s.state == "running" || s.state == "waiting_approval")
}

func (s *ProcessSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cmd := s.cmd
	stdin := s.stdin
	s.stdin = nil
	s.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	killProcessTree(cmd)
	return nil
}
