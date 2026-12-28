package ade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// managedProcessDriver implements common session management for PTY/pipe-backed CLI drivers.
type managedProcessDriver struct {
	driverName  string
	displayName string
	binaryName  string
	binPath     string
	emit        func(DriverEvent)
	mu          sync.RWMutex
	sessions    map[string]*ProcessSession
}

func newManagedProcessDriver(driverName, displayName, binaryName, binPath string, emit func(DriverEvent)) managedProcessDriver {
	return managedProcessDriver{
		driverName:  driverName,
		displayName: displayName,
		binaryName:  binaryName,
		binPath:     binPath,
		emit:        emit,
		sessions:    make(map[string]*ProcessSession),
	}
}

func (d *managedProcessDriver) Name() string { return d.driverName }

func (d *managedProcessDriver) resolveBin() string {
	if d.binPath != "" {
		if st, err := os.Stat(d.binPath); err == nil && !st.IsDir() {
			return d.binPath
		}
		return ""
	}
	return ResolveCLIPath(d.binaryName)
}

func (d *managedProcessDriver) Health(ctx context.Context) DriverHealth {
	bin := d.resolveBin()
	h := DriverHealth{
		Driver:      d.driverName,
		DisplayName: d.displayName,
		Mode:        "pty",
		BinaryPath:  bin,
	}
	if bin == "" {
		h.Available = false
		h.StatusText = "Not installed"
		return h
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "--version")
	configureHiddenCmd(cmd)
	out, err := cmd.CombinedOutput()
	h.Available = true
	if err == nil {
		ver := conciseSingleLine(string(out), 80)
		h.Version = ver
		if ver != "" {
			h.StatusText = "Ready · " + ver
		} else {
			h.StatusText = "Ready"
		}
	} else {
		h.StatusText = "Installed"
	}
	return h
}

func (d *managedProcessDriver) ListSessions(_ context.Context) ([]Session, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Session, 0, len(d.sessions))
	for _, s := range d.sessions {
		out = append(out, s.Snapshot())
	}
	return out, nil
}

func (d *managedProcessDriver) ActiveCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := 0
	for _, s := range d.sessions {
		if s.IsActive() {
			n++
		}
	}
	return n
}

func (d *managedProcessDriver) registerSession(ps *ProcessSession) *Session {
	d.mu.Lock()
	d.sessions[ps.ID] = ps
	d.mu.Unlock()
	snap := ps.Snapshot()
	return &snap
}

func (d *managedProcessDriver) get(id string) (*ProcessSession, error) {
	d.mu.RLock()
	ps, ok := d.sessions[id]
	d.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%s session not found", d.driverName)
	}
	return ps, nil
}

func (d *managedProcessDriver) SendPrompt(_ context.Context, sessionID, text string) error {
	ps, err := d.get(sessionID)
	if err != nil {
		return err
	}
	return ps.Write([]byte(text + "\n"))
}

func (d *managedProcessDriver) ResolveApproval(_ context.Context, sessionID, decision string) error {
	ps, err := d.get(sessionID)
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(decision)) {
	case "deny", "reject", "n":
		return ps.Write([]byte("n\n"))
	case "interrupt", "ctrl+c", "cancel":
		return ps.Interrupt()
	default:
		return ps.Write([]byte("y\n"))
	}
}

func (d *managedProcessDriver) InterruptSession(_ context.Context, sessionID string) error {
	ps, err := d.get(sessionID)
	if err != nil {
		return err
	}
	return ps.Interrupt()
}

func (d *managedProcessDriver) ReadLogs(_ context.Context, sessionID string) (string, error) {
	ps, err := d.get(sessionID)
	if err != nil {
		return "", err
	}
	return ps.Logs(), nil
}

func (d *managedProcessDriver) WritePTY(_ context.Context, sessionID string, data []byte) error {
	ps, err := d.get(sessionID)
	if err != nil {
		return err
	}
	return ps.Write(data)
}

func (d *managedProcessDriver) ResizePTY(_ context.Context, sessionID string, cols, rows uint16) error {
	ps, err := d.get(sessionID)
	if err != nil {
		return err
	}
	return ps.Resize(cols, rows)
}

func (d *managedProcessDriver) Close() error {
	d.mu.Lock()
	list := make([]*ProcessSession, 0, len(d.sessions))
	for _, s := range d.sessions {
		list = append(list, s)
	}
	d.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
	return nil
}

func (d *managedProcessDriver) PreviewPTYEdit(sessionID string, chunk []byte) (LineEditResult, error) {
	ps, err := d.get(sessionID)
	if err != nil {
		return LineEditResult{}, err
	}
	return ps.PreviewEdit(chunk), nil
}

func (d *managedProcessDriver) CommitPTYEdit(sessionID string, res LineEditResult, reset bool) {
	if ps, err := d.get(sessionID); err == nil {
		ps.CommitEdit(res, reset)
	}
}

func (d *managedProcessDriver) ScrubPTYLine(sessionID string) error {
	ps, err := d.get(sessionID)
	if err != nil {
		return err
	}
	return ps.ScrubLine()
}

func (d *managedProcessDriver) GetApprovalContext(_ context.Context, sessionID string, maxLogBytes int) string {
	ps, err := d.get(sessionID)
	if err != nil {
		return ""
	}
	return ps.RecentContext(maxLogBytes)
}

func (d *managedProcessDriver) IsPipeBuffered() bool { return true }

// --- Claude Code Driver ---

type ClaudeDriver struct {
	managedProcessDriver
}

func NewClaudeDriver(binPath string, emit func(DriverEvent)) *ClaudeDriver {
	return &ClaudeDriver{
		managedProcessDriver: newManagedProcessDriver("claude", "Claude Code", "claude", binPath, emit),
	}
}

func (d *ClaudeDriver) StartSession(_ context.Context, req StartRequest) (*Session, error) {
	bin := d.resolveBin()
	if bin == "" {
		return nil, errors.New("claude binary not found in PATH or standard Windows locations")
	}
	var args []string
	if req.ResumeID != "" {
		if err := ValidateIdentifier(req.ResumeID); err != nil {
			return nil, fmt.Errorf("invalid resumeId: %w", err)
		}
		args = append(args, "--resume", req.ResumeID)
	}
	if req.Prompt != "" {
		args = append(args, "--", req.Prompt)
	}

	id := "claude:" + randID()
	title := strings.TrimSpace(req.Title)
	if title == "" {
		if req.ResumeID != "" {
			title = "Claude Resume " + truncateText(req.ResumeID, 12)
		} else if req.Prompt != "" {
			title = "Claude · " + truncateText(req.Prompt, 24)
		} else {
			title = "Claude " + id[len(id)-4:]
		}
	}
	extraEnv := []string{
		"TAPDESK_AGENT_MANAGED=1",
		"TAPDESK_AGENT_DRIVER=claude",
		"TAPDESK_AGENT_SESSION_ID=" + id,
	}
	ps, err := StartProcessSession(id, "claude", title, req.Workdir, extraEnv, req.Cols, req.Rows, d.emit, bin, args...)
	if err != nil {
		return nil, err
	}
	return d.registerSession(ps), nil
}

// --- Codex CLI Driver ---

type CodexDriver struct {
	managedProcessDriver
}

func NewCodexDriver(binPath string, emit func(DriverEvent)) *CodexDriver {
	return &CodexDriver{
		managedProcessDriver: newManagedProcessDriver("codex", "Codex CLI", "codex", binPath, emit),
	}
}

func (d *CodexDriver) StartSession(_ context.Context, req StartRequest) (*Session, error) {
	bin := d.resolveBin()
	if bin == "" {
		return nil, errors.New("codex binary not found in PATH or standard Windows locations")
	}
	var args []string
	if req.ResumeID != "" {
		if err := ValidateIdentifier(req.ResumeID); err != nil {
			return nil, fmt.Errorf("invalid resumeId: %w", err)
		}
		if req.ResumeID == "last" {
			args = append(args, "resume", "--last")
		} else {
			args = append(args, "resume", req.ResumeID)
		}
		if req.Prompt != "" {
			args = append(args, "--", req.Prompt)
		}
	} else if req.Prompt != "" {
		args = append(args, "--", req.Prompt)
	}

	id := "codex:" + randID()
	title := strings.TrimSpace(req.Title)
	if title == "" {
		if req.ResumeID != "" {
			title = "Codex Resume " + truncateText(req.ResumeID, 12)
		} else if req.Prompt != "" {
			title = "Codex · " + truncateText(req.Prompt, 24)
		} else {
			title = "Codex " + id[len(id)-4:]
		}
	}
	extraEnv := []string{
		"TAPDESK_AGENT_MANAGED=1",
		"TAPDESK_AGENT_DRIVER=codex",
		"TAPDESK_AGENT_SESSION_ID=" + id,
	}
	ps, err := StartProcessSession(id, "codex", title, req.Workdir, extraEnv, req.Cols, req.Rows, d.emit, bin, args...)
	if err != nil {
		return nil, err
	}
	return d.registerSession(ps), nil
}

// --- OpenCode CLI Driver ---

type OpenCodeDriver struct {
	managedProcessDriver
}

func NewOpenCodeDriver(binPath string, emit func(DriverEvent)) *OpenCodeDriver {
	return &OpenCodeDriver{
		managedProcessDriver: newManagedProcessDriver("opencode", "OpenCode", "opencode", binPath, emit),
	}
}

func (d *OpenCodeDriver) StartSession(_ context.Context, req StartRequest) (*Session, error) {
	bin := d.resolveBin()
	if bin == "" {
		return nil, errors.New("opencode binary not found in PATH or standard Windows locations")
	}
	var args []string
	if req.ResumeID != "" {
		if err := ValidateIdentifier(req.ResumeID); err != nil {
			return nil, fmt.Errorf("invalid resumeId: %w", err)
		}
		args = append(args, "--session", req.ResumeID)
	}
	if req.Prompt != "" {
		args = append(args, "run", "--", req.Prompt)
	}

	id := "opencode:" + randID()
	title := strings.TrimSpace(req.Title)
	if title == "" {
		if req.Prompt != "" {
			title = "OpenCode · " + truncateText(req.Prompt, 24)
		} else {
			title = "OpenCode " + id[len(id)-4:]
		}
	}
	extraEnv := []string{
		"TAPDESK_AGENT_MANAGED=1",
		"TAPDESK_AGENT_DRIVER=opencode",
		"TAPDESK_AGENT_SESSION_ID=" + id,
	}
	ps, err := StartProcessSession(id, "opencode", title, req.Workdir, extraEnv, req.Cols, req.Rows, d.emit, bin, args...)
	if err != nil {
		return nil, err
	}
	return d.registerSession(ps), nil
}

// --- Custom CLI Driver (Direct Argv, ZERO Shell Invocation) ---

type CustomDriver struct {
	managedProcessDriver
	templatesProvider func() []CustomCLITemplate
}

func NewCustomDriver(templatesProvider func() []CustomCLITemplate, emit func(DriverEvent)) *CustomDriver {
	return &CustomDriver{
		managedProcessDriver: newManagedProcessDriver("custom", "Custom CLI", "", "", emit),
		templatesProvider:    templatesProvider,
	}
}

func (d *CustomDriver) Health(_ context.Context) DriverHealth {
	var templates []CustomCLITemplate
	if d.templatesProvider != nil {
		templates = d.templatesProvider()
	}
	status := "Ready · Enter any CLI command or configure templates"
	if len(templates) > 0 {
		status = fmt.Sprintf("Ready · %d custom template(s)", len(templates))
	}
	return DriverHealth{
		Driver:      "custom",
		DisplayName: "Custom CLI",
		Available:   true,
		Mode:        "pty",
		StatusText:  status,
	}
}

func (d *CustomDriver) StartSession(_ context.Context, req StartRequest) (*Session, error) {
	var binary string
	var args []string
	var titlePrefix string

	if tid := strings.TrimSpace(req.TemplateID); tid != "" {
		if err := ValidateIdentifier(tid); err != nil {
			return nil, fmt.Errorf("invalid templateId: %w", err)
		}
		var tmpl *CustomCLITemplate
		if d.templatesProvider != nil {
			for _, candidate := range d.templatesProvider() {
				if candidate.ID == tid {
					cp := candidate
					tmpl = &cp
					break
				}
			}
		}
		if tmpl == nil {
			return nil, fmt.Errorf("custom CLI template %q not found", tid)
		}
		binary = ResolveCLIPath(tmpl.Binary)
		if binary == "" {
			return nil, fmt.Errorf("binary %q for template %q not found", tmpl.Binary, tmpl.Name)
		}
		args = append(args, tmpl.Args...)
		if req.Prompt != "" {
			if tmpl.PromptFlag != "" {
				args = append(args, tmpl.PromptFlag, req.Prompt)
			} else {
				args = append(args, "--", req.Prompt)
			}
		}
		titlePrefix = tmpl.Name
	} else {
		cmdLine := req.EffectiveCommand()
		if cmdLine == "" {
			return nil, errors.New("custom driver requires customCmd/command or templateId")
		}
		parts, err := splitCommandArgv(cmdLine)
		if err != nil || len(parts) == 0 {
			return nil, errors.New("invalid customCmd syntax")
		}
		binary = ResolveCLIPath(parts[0])
		if binary == "" {
			return nil, fmt.Errorf("custom CLI binary %q not found in PATH", parts[0])
		}
		args = append(args, parts[1:]...)
		if req.Prompt != "" {
			args = append(args, "--", req.Prompt)
		}
		titlePrefix = parts[0]
	}

	id := "custom:" + randID()
	title := strings.TrimSpace(req.Title)
	if title == "" {
		if req.Prompt != "" {
			title = titlePrefix + " · " + truncateText(req.Prompt, 24)
		} else {
			title = titlePrefix + " " + id[len(id)-4:]
		}
	}
	extraEnv := []string{
		"TAPDESK_AGENT_MANAGED=1",
		"TAPDESK_AGENT_DRIVER=custom",
		"TAPDESK_AGENT_SESSION_ID=" + id,
	}
	ps, err := StartProcessSession(id, "custom", title, req.Workdir, extraEnv, req.Cols, req.Rows, d.emit, binary, args...)
	if err != nil {
		return nil, err
	}
	return d.registerSession(ps), nil
}

// splitCommandArgv parses a direct argv command string without invoking a shell.
func splitCommandArgv(input string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	for i := 0; i < len(input); i++ {
		ch := input[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
				hasToken = true
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			} else if ch == '\\' && i+1 < len(input) && (input[i+1] == '"' || input[i+1] == '\\') {
				i++
				cur.WriteByte(input[i])
				hasToken = true
			} else {
				cur.WriteByte(ch)
				hasToken = true
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in customCmd")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

// --- Orca Driver (Honest PATH Probing, Zero Fake Sessions/Approvals) ---

// CommandRunner abstracts CLI execution for deterministic testing.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultCommandRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	configureHiddenCmd(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), fmt.Errorf("%s: %s", err.Error(), msg)
	}
	return stdout.Bytes(), nil
}

// OrcaDriver honestly probes PATH for official `orca` CLI on Windows.
// When not installed, it reports available=false and returns empty sessions/approvals (zero fake rows).
type OrcaDriver struct {
	binPath string
	runner  CommandRunner
}

func NewOrcaDriver(binPath string, runner CommandRunner) *OrcaDriver {
	if runner == nil {
		runner = defaultCommandRunner
	}
	return &OrcaDriver{binPath: binPath, runner: runner}
}

func (d *OrcaDriver) Name() string { return "orca" }

func (d *OrcaDriver) resolveBin() string {
	if d.binPath != "" {
		if st, err := os.Stat(d.binPath); err == nil && !st.IsDir() {
			return d.binPath
		}
		return ""
	}
	return ResolveCLIPath("orca")
}

func (d *OrcaDriver) Health(ctx context.Context) DriverHealth {
	bin := d.resolveBin()
	h := DriverHealth{
		Driver:      "orca",
		DisplayName: "Orca",
		Optional:    true,
		Mode:        "cli",
		BinaryPath:  bin,
	}
	if bin == "" {
		h.Available = false
		h.StatusText = "Not installed"
		return h
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := d.runner(cctx, bin, "status", "--json")
	if err != nil {
		h.Available = true
		h.StatusText = "Installed (runtime standby)"
		return h
	}
	var env struct {
		OK     bool `json:"ok"`
		Result struct {
			RuntimeState string `json:"runtimeState"`
		} `json:"result"`
	}
	_ = json.Unmarshal(out, &env)
	h.Available = true
	if env.Result.RuntimeState != "" {
		h.Version = env.Result.RuntimeState
		h.StatusText = "Ready · " + env.Result.RuntimeState
	} else {
		h.StatusText = "Ready"
	}
	return h
}

func (d *OrcaDriver) ListSessions(ctx context.Context) ([]Session, error) {
	sessions, _, err := d.ListSessionsAndApprovals(ctx)
	return sessions, err
}

func (d *OrcaDriver) ListSessionsAndApprovals(ctx context.Context) ([]Session, []ApprovalItem, error) {
	bin := d.resolveBin()
	if bin == "" {
		return make([]Session, 0), make([]ApprovalItem, 0), nil
	}
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	sessions := make([]Session, 0)
	approvals := make([]ApprovalItem, 0)

	if out, err := d.runner(cctx, bin, "terminal", "list", "--limit", "20", "--json"); err == nil {
		var tr struct {
			OK     bool `json:"ok"`
			Result struct {
				Terminals []struct {
					Handle       string `json:"handle"`
					Title        string `json:"title"`
					WorktreeID   string `json:"worktreeId"`
					WorktreePath string `json:"worktreePath"`
					Branch       string `json:"branch"`
					Connected    bool   `json:"connected"`
					Writable     bool   `json:"writable"`
					Preview      string `json:"preview"`
					AgentID      string `json:"agentIdentity"`
				} `json:"terminals"`
			} `json:"result"`
		}
		if json.Unmarshal(out, &tr) == nil && tr.OK {
			for _, t := range tr.Result.Terminals {
				if t.Handle == "" {
					continue
				}
				state := "idle"
				if t.Connected {
					state = "running"
				}
				needsApr := MatchesApprovalPrompt(t.Preview)
				var apr *ApprovalItem
				if needsApr {
					state = "waiting_approval"
					item := ApprovalItem{
						ID:        "orca_" + t.Handle,
						Driver:    "orca",
						SessionID: "orca:term:" + t.Handle,
						Title:     "Orca Terminal Approval",
						Prompt:    truncateText(strings.TrimSpace(t.Preview), 512),
						Options:   []string{"Approve (y)", "Deny (n)", "Interrupt (^C)"},
						Severity:  "approval",
						CreatedAt: nowISO(),
						Kind:      "terminal_prompt",
						Question:  conciseSingleLine(t.Preview, 180),
					}
					apr = &item
					approvals = append(approvals, item)
				}
				title := strings.TrimSpace(t.Title)
				if title == "" {
					title = t.Handle
				}
				summary := conciseSingleLine(t.Preview, 140)
				if summary == "" {
					summary = title
				}
				sessions = append(sessions, Session{
					ID:          "orca:term:" + t.Handle,
					Driver:      "orca",
					Title:       title,
					Workdir:     t.WorktreePath,
					Branch:      t.Branch,
					State:       state,
					Subtitle:    fmt.Sprintf("Orca Terminal · %s", t.AgentID),
					LastMessage: truncateText(strings.TrimSpace(t.Preview), 180),
					SummaryLine: summary,
					Capabilities: &SessionCapabilities{
						CanReply:       t.Writable,
						CanInterrupt:   t.Writable,
						CanGitDiff:     strings.TrimSpace(t.WorktreePath) != "",
						CanApprove:     t.Writable && needsApr,
						CanFocusWindow: false,
					},
					SupportsPTY:   t.Writable,
					NeedsApproval: needsApr,
					Approval:      apr,
					UpdatedAt:     nowISO(),
				})
			}
		}
	}
	return sessions, approvals, nil
}

func (d *OrcaDriver) StartSession(ctx context.Context, req StartRequest) (*Session, error) {
	bin := d.resolveBin()
	if bin == "" {
		return nil, errors.New("orca CLI is not installed on this Windows host")
	}
	if strings.TrimSpace(req.Workdir) == "" {
		return nil, errors.New("orca start requires workdir")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	args := []string{"terminal", "create", "--worktree", "path:" + req.Workdir, "--json"}
	if req.Title != "" {
		args = append(args, "--title", req.Title)
	}
	if cmdStr := req.EffectiveCommand(); cmdStr != "" {
		args = append(args, "--command", cmdStr)
	}
	out, err := d.runner(cctx, bin, args...)
	if err != nil {
		return nil, fmt.Errorf("orca terminal create: %w", err)
	}
	var resp struct {
		OK     bool `json:"ok"`
		Result struct {
			Handle string `json:"handle"`
			Title  string `json:"title"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !resp.OK || resp.Result.Handle == "" {
		return nil, errors.New("orca terminal create did not return terminal handle")
	}
	if err := ValidateIdentifier(resp.Result.Handle); err != nil {
		return nil, err
	}
	if req.Prompt != "" && req.EffectiveCommand() == "" {
		_, _ = d.runner(cctx, bin, "terminal", "send", "--terminal", resp.Result.Handle, "--text", req.Prompt, "--enter", "--json")
	}
	title := resp.Result.Title
	if title == "" {
		title = "Orca Terminal " + resp.Result.Handle
	}
	return &Session{
		ID:          "orca:term:" + resp.Result.Handle,
		Driver:      "orca",
		Title:       title,
		Workdir:     req.Workdir,
		State:       "running",
		Subtitle:    "Orca Terminal",
		SummaryLine: title,
		Capabilities: &SessionCapabilities{
			CanReply:       true,
			CanInterrupt:   true,
			CanGitDiff:     true,
			CanApprove:     false,
			CanFocusWindow: false,
		},
		SupportsPTY: true,
		UpdatedAt:   nowISO(),
	}, nil
}

func (d *OrcaDriver) SendPrompt(ctx context.Context, sessionID, text string) error {
	bin := d.resolveBin()
	if bin == "" {
		return errors.New("orca CLI is not installed on this Windows host")
	}
	handle, err := extractOrcaHandle(sessionID)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, err = d.runner(cctx, bin, "terminal", "send", "--terminal", handle, "--text", text, "--enter", "--json")
	return err
}

func (d *OrcaDriver) ResolveApproval(ctx context.Context, sessionID, decision string) error {
	bin := d.resolveBin()
	if bin == "" {
		return errors.New("orca CLI is not installed on this Windows host")
	}
	handle, err := extractOrcaHandle(sessionID)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	switch strings.ToLower(strings.TrimSpace(decision)) {
	case "interrupt", "ctrl+c", "cancel":
		_, err := d.runner(cctx, bin, "terminal", "send", "--terminal", handle, "--interrupt", "--json")
		return err
	case "deny", "reject", "n":
		_, err := d.runner(cctx, bin, "terminal", "send", "--terminal", handle, "--text", "n", "--enter", "--json")
		return err
	default:
		_, err := d.runner(cctx, bin, "terminal", "send", "--terminal", handle, "--text", "y", "--enter", "--json")
		return err
	}
}

func (d *OrcaDriver) InterruptSession(ctx context.Context, sessionID string) error {
	bin := d.resolveBin()
	if bin == "" {
		return errors.New("orca CLI is not installed on this Windows host")
	}
	handle, err := extractOrcaHandle(sessionID)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, err = d.runner(cctx, bin, "terminal", "send", "--terminal", handle, "--interrupt", "--json")
	return err
}

func (d *OrcaDriver) ReadLogs(ctx context.Context, sessionID string) (string, error) {
	bin := d.resolveBin()
	if bin == "" {
		return "", errors.New("orca CLI is not installed on this Windows host")
	}
	handle, err := extractOrcaHandle(sessionID)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := d.runner(cctx, bin, "terminal", "read", "--terminal", handle, "--lines", "120", "--json")
	if err != nil {
		return "", err
	}
	var resp struct {
		OK     bool `json:"ok"`
		Result struct {
			Content string `json:"content"`
			Text    string `json:"text"`
		} `json:"result"`
	}
	if json.Unmarshal(out, &resp) == nil && resp.OK {
		if resp.Result.Content != "" {
			return resp.Result.Content, nil
		}
		return resp.Result.Text, nil
	}
	return string(out), nil
}

func (d *OrcaDriver) WritePTY(ctx context.Context, sessionID string, data []byte) error {
	bin := d.resolveBin()
	if bin == "" {
		return errors.New("orca CLI is not installed on this Windows host")
	}
	handle, err := extractOrcaHandle(sessionID)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if len(data) == 1 && data[0] == 0x03 {
		_, err = d.runner(cctx, bin, "terminal", "send", "--terminal", handle, "--interrupt", "--json")
		return err
	}
	text := string(data)
	hasEnter := strings.HasSuffix(text, "\r") || strings.HasSuffix(text, "\n")
	trimmed := strings.TrimRight(text, "\r\n")
	args := []string{"terminal", "send", "--terminal", handle, "--text", trimmed}
	if hasEnter {
		args = append(args, "--enter")
	}
	args = append(args, "--json")
	_, err = d.runner(cctx, bin, args...)
	return err
}

func (d *OrcaDriver) ResizePTY(_ context.Context, _ string, _, _ uint16) error { return nil }
func (d *OrcaDriver) Close() error                                            { return nil }

func extractOrcaHandle(sessionID string) (string, error) {
	if !strings.HasPrefix(sessionID, "orca:term:") {
		return "", errors.New("invalid orca terminal sessionId")
	}
	handle := strings.TrimPrefix(sessionID, "orca:term:")
	if err := ValidateIdentifier(handle); err != nil {
		return "", err
	}
	return handle, nil
}
