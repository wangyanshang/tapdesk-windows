package ade

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const DefaultClientID = "tapdesk-paired-client"

// Request represents one in-process ade.v1 RPC dispatched from CompanionServer (:5910 / MT3E).
type Request struct {
	ID          string
	ClientID    string
	Method      string
	Params      json.RawMessage
	ChallengeID string
}

// Response represents the structured ade.v1 response mapped onto CompanionResponse fields.
type Response struct {
	OK        bool
	Code      string
	Error     string
	Challenge *Challenge
	Data      any
}

// EventPayload matches ADEEventPayload wire schema byte-for-byte on Mac 2.5.2 / iOS 2.9.x / Android 2.0.0 / Harmony 2.0.0.
type EventPayload struct {
	Event     string `json:"event"`
	Driver    string `json:"driver,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	State     string `json:"state,omitempty"`
	Payload   any    `json:"payload,omitempty"`
	TS        string `json:"ts"`
}

// EngineOptions configures the embedded in-process ade.v1 engine (zero child helper binary, zero extra TCP port).
type EngineOptions struct {
	Store          *Store
	Audit          *AuditLogger
	Guard          *Guard
	Keepalive      *KeepaliveManager
	Launcher       *AppLauncher
	OnEvent        func(EventPayload)
	ClaudeDriver   AgentDriver
	CodexDriver    AgentDriver
	OrcaDriver     AgentDriver
	OpenCodeDriver AgentDriver
	CustomDriver   AgentDriver
}

type fallbackLineState struct {
	line      string
	cursorEsc bool
}

// Engine runs the embedded Go ade.v1 AI Agent Cockpit directly inside TapDesk Windows Companion.
type Engine struct {
	store     *Store
	audit     *AuditLogger
	guard     *Guard
	keepalive *KeepaliveManager
	launcher  *AppLauncher

	drivers     map[string]AgentDriver
	driverOrder []string

	eventMu sync.RWMutex
	onEvent func(EventPayload)

	fallbackLinesMu sync.Mutex
	fallbackLines   map[string]*fallbackLineState

	startTime time.Time
	stopCh    chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

// NewEngine initializes the embedded ade.v1 engine with secure defaults and honest CLI probing.
func NewEngine(opts EngineOptions) (*Engine, error) {
	store := opts.Store
	if store == nil {
		var err error
		store, err = LoadOrInitStore("")
		if err != nil {
			return nil, err
		}
	}
	aud := opts.Audit
	if aud == nil {
		var err error
		aud, err = NewAuditLogger(store.AuditPath())
		if err != nil {
			return nil, err
		}
	}
	grd := opts.Guard
	if grd == nil {
		grd = NewGuard(DefaultChallengeTTL, nil)
	}
	ka := opts.Keepalive
	if ka == nil {
		ka = NewKeepaliveManager(nil)
	}
	launcher := opts.Launcher
	if launcher == nil {
		launcher = NewAppLauncher(nil, nil)
	}

	e := &Engine{
		store:         store,
		audit:         aud,
		guard:         grd,
		keepalive:     ka,
		launcher:      launcher,
		drivers:       make(map[string]AgentDriver),
		driverOrder:   []string{"claude", "codex", "orca", "opencode", "custom"},
		onEvent:       opts.OnEvent,
		fallbackLines: make(map[string]*fallbackLineState),
		startTime:     time.Now(),
		stopCh:        make(chan struct{}),
	}

	emit := e.onDriverEvent
	claudeDrv := opts.ClaudeDriver
	if claudeDrv == nil {
		claudeDrv = NewClaudeDriver("", emit)
	}
	codexDrv := opts.CodexDriver
	if codexDrv == nil {
		codexDrv = NewCodexDriver("", emit)
	}
	orcaDrv := opts.OrcaDriver
	if orcaDrv == nil {
		orcaDrv = NewOrcaDriver("", nil)
	}
	openCodeDrv := opts.OpenCodeDriver
	if openCodeDrv == nil {
		openCodeDrv = NewOpenCodeDriver("", emit)
	}
	customDrv := opts.CustomDriver
	if customDrv == nil {
		customDrv = NewCustomDriver(func() []CustomCLITemplate {
			return store.Config().CustomCLIs
		}, emit)
	}

	e.drivers["claude"] = claudeDrv
	e.drivers["codex"] = codexDrv
	e.drivers["orca"] = orcaDrv
	e.drivers["opencode"] = openCodeDrv
	e.drivers["custom"] = customDrv

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-e.stopCh:
				return
			case <-t.C:
				e.syncKeepaliveSessions()
			}
		}
	}()

	return e, nil
}

// SetEventSink attaches or replaces the server-push event callback (e.g. CompanionServer.BroadcastADEEvent).
func (e *Engine) SetEventSink(fn func(EventPayload)) {
	e.eventMu.Lock()
	e.onEvent = fn
	e.eventMu.Unlock()
}

// Store returns the backing config store.
func (e *Engine) Store() *Store { return e.store }

// Close terminates all managed sessions and cleanly disengages Win32 SetThreadExecutionState keepalive.
func (e *Engine) Close() error {
	e.stopOnce.Do(func() {
		close(e.stopCh)
		for _, drv := range e.drivers {
			_ = drv.Close()
		}
		_ = e.keepalive.Close()
		e.wg.Wait()
	})
	return nil
}

// SummarySnapshot returns lightweight readiness & detected CLI info for the native Windows tray UI.
func (e *Engine) SummarySnapshot(ctx context.Context) (ready bool, detectedCount int, detectedNames []string) {
	healths := e.collectHealth(ctx)
	names := make([]string, 0, len(healths))
	for _, h := range healths {
		if h.Available && h.Driver != "custom" {
			names = append(names, h.DisplayName)
		}
	}
	return true, len(names), names
}

// SafeDispatch executes a single ade.v1 RPC with panic recovery so a malformed request never crashes TapDesk.
func (e *Engine) SafeDispatch(ctx context.Context, req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			_ = e.audit.Record(AuditEntry{
				Action:   req.Method,
				ClientID: req.ClientID,
				Outcome:  "panic_recovered",
				Detail:   "handler_panic",
			})
			resp = errResp("INTERNAL_ERROR", "request handler recovered from panic")
		}
	}()
	return e.dispatch(ctx, req)
}

func (e *Engine) dispatch(ctx context.Context, req Request) Response {
	if strings.TrimSpace(req.ClientID) == "" {
		req.ClientID = DefaultClientID
	}
	switch req.Method {
	case "ade.health", "ade.status":
		return e.handleHealth(ctx)
	case "ade.overview":
		return Response{OK: true, Data: e.buildOverview(ctx)}
	case "ade.workdirs.list":
		cfg := e.store.Config()
		allowed := cfg.AllowedWorkdirs
		if allowed == nil {
			allowed = make([]string, 0)
		}
		return Response{OK: true, Data: map[string]any{
			"allowedWorkdirs": allowed,
			"workdirs":        e.store.ListWorkdirEntries(),
		}}
	case "ade.session.start":
		return e.handleSessionStart(ctx, req, false)
	case "ade.session.send":
		return e.handleSessionSend(ctx, req, false)
	case "ade.session.logs":
		return e.handleSessionLogs(ctx, req)
	case "ade.session.approval", "ade.approval.resolve":
		return e.handleSessionApproval(ctx, req, false)
	case "ade.session.interrupt":
		return e.handleSessionInterrupt(ctx, req)
	case "ade.pty.write":
		return e.handlePTYWrite(ctx, req, false, "")
	case "ade.pty.resize":
		return e.handlePTYResize(ctx, req)
	case "ade.git.status":
		return e.handleGitStatus(ctx, req)
	case "ade.git.diff":
		return e.handleGitDiff(ctx, req)
	case "ade.guard.confirm":
		return e.handleGuardConfirm(ctx, req)
	case "ade.keepalive.set", "ade.keepalive":
		return e.handleKeepaliveSet(ctx, req)
	case "ade.app.launch":
		return e.handleAppLaunch(ctx, req)
	default:
		return errResp("UNKNOWN_METHOD", "unsupported ade.v1 method: "+req.Method)
	}
}

func (e *Engine) handleHealth(ctx context.Context) Response {
	healths := e.collectHealth(ctx)
	detected := countDetectedCLIs(healths)
	readyNames := make([]string, 0, len(healths))
	for _, h := range healths {
		if h.Available && h.Driver != "custom" {
			readyNames = append(readyNames, h.DisplayName)
		}
	}
	return Response{
		OK: true,
		Data: map[string]any{
			"helperVersion":    HelperVersion,
			"platform":         "windows",
			"detectedCliCount": detected,
			"detectedClis":     readyNames,
			"drivers":          healths,
			"keepalive":        e.keepalive.Status(),
			"uptimeSec":        int64(time.Since(e.startTime).Seconds()),
		},
	}
}

func (e *Engine) checkGuard(req Request, action, sessionID, text string, pendingParams json.RawMessage) (*Response, *Challenge) {
	match, risky := InspectCommand(text)
	if !risky {
		return nil, nil
	}
	payloadKey := action + "|" + sessionID + "|" + strings.TrimSpace(text)
	if req.ChallengeID != "" {
		ch, err := e.guard.VerifyAndConsume(req.ChallengeID, req.ClientID, action, payloadKey)
		if err == nil {
			_ = e.audit.Record(AuditEntry{
				Action:      action,
				ClientID:    req.ClientID,
				SessionID:   sessionID,
				RiskRule:    ch.Match.RuleID,
				ChallengeID: ch.ID,
				Outcome:     "confirmed_execute",
			})
			return nil, ch
		}
		_ = e.audit.Record(AuditEntry{
			Action:      action,
			ClientID:    req.ClientID,
			SessionID:   sessionID,
			RiskRule:    match.RuleID,
			ChallengeID: req.ChallengeID,
			Outcome:     "confirm_rejected",
			Detail:      err.Error(),
		})
		resp := errResp("CHALLENGE_INVALID", "confirmation challenge expired or invalid: "+err.Error())
		return &resp, nil
	}

	ch, err := e.guard.CreateChallenge(req.ClientID, action, sessionID, payloadKey, text, *match, pendingParams)
	if err != nil {
		resp := errResp("GUARD_ERR", err.Error())
		return &resp, nil
	}
	_ = e.audit.Record(AuditEntry{
		Action:      action,
		ClientID:    req.ClientID,
		SessionID:   sessionID,
		RiskRule:    match.RuleID,
		ChallengeID: ch.ID,
		Outcome:     "challenge_issued",
	})
	e.broadcastEvent(EventPayload{
		Event:     "guard_alert",
		SessionID: sessionID,
		Payload:   ch,
		TS:        nowISO(),
	})
	resp := Response{
		OK:        false,
		Code:      "CONFIRM_REQUIRED",
		Error:     fmt.Sprintf("High-risk rule matched (%s). Confirm within 30s to execute.", match.Label),
		Challenge: ch,
	}
	return &resp, nil
}

func (e *Engine) handleGuardConfirm(ctx context.Context, req Request) Response {
	var p struct {
		ChallengeID string `json:"challengeId"`
		Confirm     *bool  `json:"confirm,omitempty"`
		Action      string `json:"action,omitempty"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("BAD_PARAMS", err.Error())
		}
	}
	cid := strings.TrimSpace(p.ChallengeID)
	if cid == "" {
		cid = strings.TrimSpace(req.ChallengeID)
	}
	if cid == "" {
		return errResp("BAD_PARAMS", "challengeId is required")
	}

	shouldConfirm := false
	if p.Confirm != nil {
		shouldConfirm = *p.Confirm
	} else {
		act := strings.ToLower(strings.TrimSpace(p.Action))
		shouldConfirm = (act == "confirm" || act == "approve" || act == "yes")
	}

	if !shouldConfirm {
		cancelled := e.guard.Cancel(cid, req.ClientID)
		_ = e.audit.Record(AuditEntry{
			Action:      "ade.guard.confirm",
			ClientID:    req.ClientID,
			ChallengeID: cid,
			Outcome:     "cancelled",
			Detail:      fmt.Sprintf("cancelled=%v", cancelled),
		})
		return Response{
			OK: true,
			Data: map[string]any{
				"confirmed":   false,
				"cancelled":   cancelled,
				"challengeId": cid,
			},
		}
	}

	ch, err := e.guard.ConsumeForConfirm(cid, req.ClientID)
	if err != nil {
		_ = e.audit.Record(AuditEntry{
			Action:      "ade.guard.confirm",
			ClientID:    req.ClientID,
			ChallengeID: cid,
			Outcome:     "confirm_rejected",
			Detail:      err.Error(),
		})
		return errResp("CHALLENGE_INVALID", "confirmation challenge expired or invalid: "+err.Error())
	}

	_ = e.audit.Record(AuditEntry{
		Action:      ch.Action,
		ClientID:    req.ClientID,
		SessionID:   ch.SessionID,
		RiskRule:    ch.Match.RuleID,
		ChallengeID: ch.ID,
		Outcome:     "confirmed_execute",
	})

	execReq := Request{
		ID:       req.ID,
		ClientID: req.ClientID,
		Method:   ch.Action,
		Params:   ch.PendingParams,
	}

	var execResp Response
	switch ch.Action {
	case "ade.session.start":
		execResp = e.handleSessionStart(ctx, execReq, true)
	case "ade.session.send":
		execResp = e.handleSessionSend(ctx, execReq, true)
	case "ade.session.approval":
		execResp = e.handleSessionApproval(ctx, execReq, true)
	case "ade.pty.write":
		execResp = e.handlePTYWrite(ctx, execReq, true, ch.Text)
	default:
		return errResp("CHALLENGE_INVALID", "unsupported challenge action: "+ch.Action)
	}

	if !execResp.OK {
		return execResp
	}
	return Response{
		OK: true,
		Data: map[string]any{
			"confirmed":   true,
			"challengeId": ch.ID,
			"action":      ch.Action,
			"result":      execResp.Data,
		},
	}
}

func (e *Engine) handleSessionStart(ctx context.Context, req Request, guardBypassed bool) Response {
	var p StartRequest
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	drv, ok := e.drivers[p.Driver]
	if !ok {
		return errResp("UNKNOWN_DRIVER", "unknown driver: "+p.Driver)
	}

	if !guardBypassed {
		combinedText := strings.TrimSpace(strings.Join([]string{p.Prompt, p.Command, p.CustomCmd}, "\n"))
		if blocked, _ := e.checkGuard(req, "ade.session.start", p.Driver, combinedText, req.Params); blocked != nil {
			return *blocked
		}
	}

	if p.Workdir == "" {
		cfg := e.store.Config()
		if len(cfg.AllowedWorkdirs) > 0 {
			p.Workdir = cfg.AllowedWorkdirs[0]
		}
	}
	validatedDir, err := e.store.ValidateWorkdir(p.Workdir)
	if err != nil {
		return errResp("WORKDIR_DENIED", err.Error())
	}
	p.Workdir = validatedDir

	sess, err := drv.StartSession(ctx, p)
	_ = e.audit.Record(AuditEntry{
		Action:   "ade.session.start",
		ClientID: req.ClientID,
		Driver:   p.Driver,
		Outcome:  outcomeOf(err),
	})
	if err != nil {
		return errResp("START_ERR", err.Error())
	}
	e.syncKeepaliveSessions()
	e.broadcastEvent(EventPayload{
		Event:     "session_updated",
		Driver:    sess.Driver,
		SessionID: sess.ID,
		State:     sess.State,
		Payload:   sess,
		TS:        nowISO(),
	})
	return Response{OK: true, Data: sess}
}

func (e *Engine) handleSessionSend(ctx context.Context, req Request, guardBypassed bool) Response {
	var p struct {
		Driver    string `json:"driver"`
		SessionID string `json:"sessionId"`
		Text      string `json:"text"`
		Source    string `json:"source,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	if strings.TrimSpace(p.Text) == "" {
		return errResp("BAD_PARAMS", "text is required")
	}
	drv, err := e.resolveDriver(p.Driver, p.SessionID)
	if err != nil {
		return errResp("UNKNOWN_DRIVER", err.Error())
	}
	if !guardBypassed {
		if blocked, _ := e.checkGuard(req, "ade.session.send", p.SessionID, p.Text, req.Params); blocked != nil {
			return *blocked
		}
	}
	err = drv.SendPrompt(ctx, p.SessionID, p.Text)
	_ = e.audit.Record(AuditEntry{
		Action:    "ade.session.send",
		ClientID:  req.ClientID,
		Driver:    drv.Name(),
		SessionID: p.SessionID,
		Outcome:   outcomeOf(err),
		Detail:    fmt.Sprintf("source=%s len=%d", p.Source, len(p.Text)),
	})
	if err != nil {
		return errResp("SEND_ERR", err.Error())
	}
	return Response{OK: true, Data: map[string]any{"sent": true, "sessionId": p.SessionID}}
}

func (e *Engine) handleSessionApproval(ctx context.Context, req Request, guardBypassed bool) Response {
	var p struct {
		Driver    string `json:"driver"`
		SessionID string `json:"sessionId"`
		Decision  string `json:"decision"`
		Context   string `json:"context,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	drv, err := e.resolveDriver(p.Driver, p.SessionID)
	if err != nil {
		return errResp("UNKNOWN_DRIVER", err.Error())
	}

	// Authoritative server-side approval context verification: NEVER trust client-supplied benign/empty context.
	decLower := strings.ToLower(strings.TrimSpace(p.Decision))
	if !guardBypassed && decLower != "deny" && decLower != "reject" && decLower != "n" && decLower != "interrupt" && decLower != "ctrl+c" && decLower != "cancel" {
		serverCtx := e.fetchServerApprovalContext(ctx, drv, p.SessionID)
		merged := strings.TrimSpace(strings.Join([]string{serverCtx, p.Context, p.Decision}, "\n"))
		if blocked, _ := e.checkGuard(req, "ade.session.approval", p.SessionID, merged, req.Params); blocked != nil {
			return *blocked
		}
	}

	err = drv.ResolveApproval(ctx, p.SessionID, p.Decision)
	_ = e.audit.Record(AuditEntry{
		Action:    "ade.session.approval",
		ClientID:  req.ClientID,
		Driver:    drv.Name(),
		SessionID: p.SessionID,
		Outcome:   outcomeOf(err),
		Detail:    "decision=" + sanitizeAuditDecision(p.Decision),
	})
	if err != nil {
		return errResp("APPROVAL_ERR", err.Error())
	}
	return Response{OK: true, Data: map[string]any{"resolved": true, "sessionId": p.SessionID}}
}

func sanitizeAuditDecision(d string) string {
	l := strings.ToLower(strings.TrimSpace(d))
	switch l {
	case "approve", "deny", "reject", "interrupt", "cancel", "done", "y", "n":
		return l
	default:
		return "custom"
	}
}

func (e *Engine) handleSessionInterrupt(ctx context.Context, req Request) Response {
	var p struct {
		Driver    string `json:"driver"`
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	drv, err := e.resolveDriver(p.Driver, p.SessionID)
	if err != nil {
		return errResp("UNKNOWN_DRIVER", err.Error())
	}
	err = drv.InterruptSession(ctx, p.SessionID)
	_ = e.audit.Record(AuditEntry{
		Action:    "ade.session.interrupt",
		ClientID:  req.ClientID,
		Driver:    drv.Name(),
		SessionID: p.SessionID,
		Outcome:   outcomeOf(err),
	})
	if err != nil {
		return errResp("INTERRUPT_ERR", err.Error())
	}
	return Response{OK: true, Data: map[string]any{"interrupted": true, "sessionId": p.SessionID}}
}

func (e *Engine) fetchServerApprovalContext(ctx context.Context, drv AgentDriver, sessionID string) string {
	const maxCtxBytes = 2048
	if tracker, ok := drv.(PTYLineTracker); ok {
		return tracker.GetApprovalContext(ctx, sessionID, maxCtxBytes)
	}
	logs, err := drv.ReadLogs(ctx, sessionID)
	if err != nil {
		return ""
	}
	if len(logs) > maxCtxBytes {
		logs = logs[len(logs)-maxCtxBytes:]
	}
	return logs
}

func (e *Engine) handleSessionLogs(ctx context.Context, req Request) Response {
	var p struct {
		Driver    string `json:"driver"`
		SessionID string `json:"sessionId"`
		MaxBytes  int    `json:"maxBytes,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	drv, err := e.resolveDriver(p.Driver, p.SessionID)
	if err != nil {
		return errResp("UNKNOWN_DRIVER", err.Error())
	}
	logs, err := drv.ReadLogs(ctx, p.SessionID)
	if err != nil {
		return errResp("LOGS_ERR", err.Error())
	}
	truncated := false
	limit := p.MaxBytes
	if limit <= 0 || limit > 192*1024 {
		limit = 192 * 1024
	}
	if len(logs) > limit {
		logs = logs[len(logs)-limit:]
		truncated = true
	}
	return Response{OK: true, Data: map[string]any{
		"sessionId": p.SessionID,
		"logs":      logs,
		"truncated": truncated,
		"bytes":     len(logs),
	}}
}

func (e *Engine) handlePTYWrite(ctx context.Context, req Request, guardBypassed bool, confirmedText string) Response {
	var p struct {
		Driver     string `json:"driver"`
		SessionID  string `json:"sessionId"`
		Data       string `json:"data"`
		DataBase64 string `json:"dataBase64,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	drv, err := e.resolveDriver(p.Driver, p.SessionID)
	if err != nil {
		return errResp("UNKNOWN_DRIVER", err.Error())
	}
	tracker, hasTracker := drv.(PTYLineTracker)

	if guardBypassed {
		execBytes := []byte(strings.TrimRight(confirmedText, "\r\n") + "\n")
		if err := drv.WritePTY(ctx, p.SessionID, execBytes); err != nil {
			return errResp("PTY_ERR", err.Error())
		}
		if hasTracker {
			tracker.CommitPTYEdit(p.SessionID, LineEditResult{}, true)
		} else {
			e.resetFallbackLine(p.SessionID)
		}
		return Response{OK: true, Data: map[string]any{"written": len(execBytes), "confirmed": true}}
	}

	if req.ChallengeID != "" {
		ch, verr := e.guard.VerifyAndConsume(req.ChallengeID, req.ClientID, "ade.pty.write", "ade.pty.write|"+p.SessionID)
		if verr != nil {
			_ = e.audit.Record(AuditEntry{
				Action:      "ade.pty.write",
				ClientID:    req.ClientID,
				SessionID:   p.SessionID,
				ChallengeID: req.ChallengeID,
				Outcome:     "confirm_rejected",
				Detail:      verr.Error(),
			})
			return errResp("CHALLENGE_INVALID", "confirmation challenge expired or invalid: "+verr.Error())
		}
		_ = e.audit.Record(AuditEntry{
			Action:      "ade.pty.write",
			ClientID:    req.ClientID,
			SessionID:   p.SessionID,
			RiskRule:    ch.Match.RuleID,
			ChallengeID: ch.ID,
			Outcome:     "confirmed_execute",
		})
		execBytes := []byte(strings.TrimRight(ch.Text, "\r\n") + "\n")
		if err := drv.WritePTY(ctx, p.SessionID, execBytes); err != nil {
			return errResp("PTY_ERR", err.Error())
		}
		if hasTracker {
			tracker.CommitPTYEdit(p.SessionID, LineEditResult{}, true)
		} else {
			e.resetFallbackLine(p.SessionID)
		}
		return Response{OK: true, Data: map[string]any{"written": len(execBytes), "confirmed": true}}
	}

	var raw []byte
	if p.DataBase64 != "" {
		var derr error
		raw, derr = base64.StdEncoding.DecodeString(p.DataBase64)
		if derr != nil {
			return errResp("BAD_PARAMS", "invalid base64")
		}
	} else {
		raw = []byte(p.Data)
	}

	// Pipe-backed (non-ConPTY) ProcessSession mode: buffer partial lines strictly in memory
	// and flush ONLY verified, normalized complete lines on \r/\n so \x15/backspace/partial-chunk
	// desync can never smuggle a dangerous command into the child stdin pipe.
	if pb, ok := drv.(PipeBufferedPTY); ok && pb.IsPipeBuffered() && hasTracker {
		return e.handlePipeBufferedPTYWrite(ctx, req, drv, tracker, p.SessionID, raw)
	}

	var editRes LineEditResult
	if hasTracker {
		var perr error
		editRes, perr = tracker.PreviewPTYEdit(p.SessionID, raw)
		if perr != nil {
			return errResp("PTY_ERR", perr.Error())
		}
	} else {
		editRes = e.previewFallbackLine(p.SessionID, raw)
	}

	var riskMatch *RiskMatch
	if m, risky := InspectCommand(editRes.EffectiveLine); risky {
		riskMatch = m
	} else if editRes.HasNewline && editRes.HasCursorEscape && strings.TrimSpace(editRes.EffectiveLine) != "" {
		riskMatch = &RiskMatch{
			RuleID:   "cursor_edit_ambiguous",
			Label:    "Terminal cursor-movement edit detected; secondary confirmation required",
			Severity: "high",
			Snippet:  clipSnippet(editRes.EffectiveLine),
		}
	}

	if riskMatch != nil {
		if hasTracker {
			_ = tracker.ScrubPTYLine(p.SessionID)
		} else {
			if e.hasFallbackPrefix(p.SessionID) {
				_ = drv.WritePTY(ctx, p.SessionID, []byte{0x03})
			}
			e.resetFallbackLine(p.SessionID)
		}

		return e.issuePTYGuardChallenge(req, drv, p.SessionID, editRes.EffectiveLine, *riskMatch)
	}

	if err := drv.WritePTY(ctx, p.SessionID, raw); err != nil {
		return errResp("PTY_ERR", err.Error())
	}
	if hasTracker {
		tracker.CommitPTYEdit(p.SessionID, editRes, false)
	} else {
		e.commitFallbackLine(p.SessionID, editRes)
	}
	return Response{OK: true, Data: map[string]any{"written": len(raw)}}
}

func (e *Engine) handlePipeBufferedPTYWrite(ctx context.Context, req Request, drv AgentDriver, tracker PTYLineTracker, sessionID string, raw []byte) Response {
	// Ctrl+C (0x03) interrupts immediately and clears any buffered partial line.
	if bytes.IndexByte(raw, 0x03) >= 0 {
		_ = tracker.ScrubPTYLine(sessionID)
		if err := drv.InterruptSession(ctx, sessionID); err != nil {
			return errResp("PTY_ERR", err.Error())
		}
		return Response{OK: true, Data: map[string]any{"written": len(raw), "interrupted": true}}
	}

	baseState, err := tracker.PreviewPTYEdit(sessionID, nil)
	if err != nil {
		return errResp("PTY_ERR", err.Error())
	}

	curLine := baseState.EffectiveLine
	curCursorEsc := baseState.HasCursorEscape
	var linesToFlush []string

	chunks := splitPTYLineChunks(raw)
	for _, chunk := range chunks {
		res := SimulateLineEdit(curLine, curCursorEsc, chunk)
		var riskMatch *RiskMatch
		if m, risky := InspectCommand(res.EffectiveLine); risky {
			riskMatch = m
		} else if res.HasNewline && res.HasCursorEscape && strings.TrimSpace(res.EffectiveLine) != "" {
			riskMatch = &RiskMatch{
				RuleID:   "cursor_edit_ambiguous",
				Label:    "Terminal cursor-movement edit detected; secondary confirmation required",
				Severity: "high",
				Snippet:  clipSnippet(res.EffectiveLine),
			}
		}
		if riskMatch != nil {
			// Clear in-memory buffer without writing any raw bytes or 0x15 into the pipe.
			_ = tracker.ScrubPTYLine(sessionID)
			return e.issuePTYGuardChallenge(req, drv, sessionID, res.EffectiveLine, *riskMatch)
		}
		if res.HasNewline {
			linesToFlush = append(linesToFlush, res.EffectiveLine)
			curLine = ""
			curCursorEsc = false
		} else if res.HasControlClear {
			curLine = ""
			curCursorEsc = false
		} else {
			curLine = res.EffectiveLine
			curCursorEsc = res.HasCursorEscape
		}
	}

	// Only flush clean, guard-verified complete lines to stdin pipe.
	for _, line := range linesToFlush {
		if err := drv.WritePTY(ctx, sessionID, []byte(line+"\n")); err != nil {
			return errResp("PTY_ERR", err.Error())
		}
	}
	tracker.CommitPTYEdit(sessionID, LineEditResult{
		EffectiveLine:   curLine,
		HasCursorEscape: curCursorEsc,
	}, false)
	return Response{OK: true, Data: map[string]any{"written": len(raw)}}
}

func (e *Engine) issuePTYGuardChallenge(req Request, drv AgentDriver, sessionID, effectiveLine string, riskMatch RiskMatch) Response {
	ch, cerr := e.guard.CreateChallenge(req.ClientID, "ade.pty.write", sessionID, "ade.pty.write|"+sessionID, effectiveLine, riskMatch, req.Params)
	if cerr != nil {
		return errResp("GUARD_ERR", cerr.Error())
	}
	_ = e.audit.Record(AuditEntry{
		Action:      "ade.pty.write",
		ClientID:    req.ClientID,
		SessionID:   sessionID,
		RiskRule:    riskMatch.RuleID,
		ChallengeID: ch.ID,
		Outcome:     "challenge_issued",
	})
	e.broadcastEvent(EventPayload{
		Event:     "guard_alert",
		Driver:    drv.Name(),
		SessionID: sessionID,
		Payload:   ch,
		TS:        nowISO(),
	})
	return Response{
		OK:        false,
		Code:      "CONFIRM_REQUIRED",
		Error:     fmt.Sprintf("High-risk rule matched (%s). Confirm within 30s to execute.", riskMatch.Label),
		Challenge: ch,
	}
}

// splitPTYLineChunks splits raw bytes into sub-chunks ending at each line terminator (\r\n, \r, or \n).
func splitPTYLineChunks(raw []byte) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	var out [][]byte
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\r' || raw[i] == '\n' {
			end := i + 1
			if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
				end = i + 2
				i++
			}
			out = append(out, raw[start:end])
			start = end
		}
	}
	if start < len(raw) {
		out = append(out, raw[start:])
	}
	return out
}

func (e *Engine) previewFallbackLine(sessionID string, chunk []byte) LineEditResult {
	e.fallbackLinesMu.Lock()
	st := e.fallbackLines[sessionID]
	var prev string
	var prevEsc bool
	if st != nil {
		prev = st.line
		prevEsc = st.cursorEsc
	}
	e.fallbackLinesMu.Unlock()
	return SimulateLineEdit(prev, prevEsc, chunk)
}

func (e *Engine) commitFallbackLine(sessionID string, res LineEditResult) {
	e.fallbackLinesMu.Lock()
	defer e.fallbackLinesMu.Unlock()
	if res.HasNewline || res.HasControlClear {
		delete(e.fallbackLines, sessionID)
		return
	}
	e.fallbackLines[sessionID] = &fallbackLineState{line: res.EffectiveLine, cursorEsc: res.HasCursorEscape}
}

func (e *Engine) hasFallbackPrefix(sessionID string) bool {
	e.fallbackLinesMu.Lock()
	defer e.fallbackLinesMu.Unlock()
	st := e.fallbackLines[sessionID]
	return st != nil && (len(st.line) > 0 || st.cursorEsc)
}

func (e *Engine) resetFallbackLine(sessionID string) {
	e.fallbackLinesMu.Lock()
	delete(e.fallbackLines, sessionID)
	e.fallbackLinesMu.Unlock()
}

func (e *Engine) handlePTYResize(ctx context.Context, req Request) Response {
	var p struct {
		Driver    string `json:"driver"`
		SessionID string `json:"sessionId"`
		Cols      uint16 `json:"cols"`
		Rows      uint16 `json:"rows"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	drv, err := e.resolveDriver(p.Driver, p.SessionID)
	if err != nil {
		return errResp("UNKNOWN_DRIVER", err.Error())
	}
	if err := drv.ResizePTY(ctx, p.SessionID, p.Cols, p.Rows); err != nil {
		return errResp("RESIZE_ERR", err.Error())
	}
	return Response{OK: true}
}

func (e *Engine) handleGitStatus(ctx context.Context, req Request) Response {
	var p struct {
		Workdir string `json:"workdir"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	validDir, err := e.store.ValidateWorkdir(p.Workdir)
	if err != nil {
		return errResp("WORKDIR_DENIED", err.Error())
	}
	return Response{OK: true, Data: GitStatus(ctx, validDir)}
}

func (e *Engine) handleGitDiff(ctx context.Context, req Request) Response {
	var p struct {
		Workdir       string `json:"workdir"`
		File          string `json:"file,omitempty"`
		MaxBytes      int    `json:"maxBytes,omitempty"`
		IncludeStatus *bool  `json:"includeStatus,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	validDir, err := e.store.ValidateWorkdir(p.Workdir)
	if err != nil {
		return errResp("WORKDIR_DENIED", err.Error())
	}
	maxB := p.MaxBytes
	if maxB <= 0 {
		maxB = DefaultMaxDiffBytes
	}
	if maxB > MaxAllowedDiffBytes {
		maxB = MaxAllowedDiffBytes
	}
	res, err := GitDiff(ctx, validDir, p.File, maxB)
	if err != nil {
		return errResp("DIFF_ERR", err.Error())
	}
	wantStatus := (p.File == "")
	if p.IncludeStatus != nil {
		wantStatus = *p.IncludeStatus
	}
	if wantStatus {
		st := GitStatus(ctx, validDir)
		res.Status = &st
	}
	return Response{OK: true, Data: res}
}

func (e *Engine) handleKeepaliveSet(_ context.Context, req Request) Response {
	var p struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	st, err := e.keepalive.SetManual(p.Enabled)
	_ = e.audit.Record(AuditEntry{
		Action:   "ade.keepalive.set",
		ClientID: req.ClientID,
		Outcome:  outcomeOf(err),
		Detail:   fmt.Sprintf("manual=%v", p.Enabled),
	})
	if err != nil {
		return errResp("KEEPALIVE_ERR", err.Error())
	}
	e.broadcastEvent(EventPayload{
		Event:   "keepalive_changed",
		Payload: st,
		TS:      nowISO(),
	})
	return Response{OK: true, Data: st}
}

func (e *Engine) handleAppLaunch(ctx context.Context, req Request) Response {
	var p struct {
		AppID   string `json:"appId"`
		AppName string `json:"appName,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp("BAD_PARAMS", err.Error())
	}
	target := strings.TrimSpace(p.AppID)
	if target == "" {
		target = strings.TrimSpace(p.AppName)
	}
	if target == "" {
		return errResp("BAD_PARAMS", "appId is required")
	}
	spec, err := e.launcher.Launch(ctx, target)
	_ = e.audit.Record(AuditEntry{
		Action:   "ade.app.launch",
		ClientID: req.ClientID,
		Outcome:  outcomeOf(err),
		Detail:   "appId=" + target,
	})
	if err != nil {
		return errResp("APP_LAUNCH_ERR", err.Error())
	}
	return Response{OK: true, Data: map[string]any{
		"launched": true,
		"app":      spec,
	}}
}

func (e *Engine) resolveDriver(driverName, sessionID string) (AgentDriver, error) {
	if driverName == "" {
		if idx := strings.IndexByte(sessionID, ':'); idx > 0 {
			driverName = sessionID[:idx]
		}
	}
	drv, ok := e.drivers[driverName]
	if !ok {
		return nil, fmt.Errorf("unknown driver %q", driverName)
	}
	return drv, nil
}

func (e *Engine) collectHealth(ctx context.Context) []DriverHealth {
	out := make([]DriverHealth, 0, len(e.driverOrder))
	for _, k := range e.driverOrder {
		if drv, ok := e.drivers[k]; ok {
			out = append(out, drv.Health(ctx))
		}
	}
	return out
}

func countDetectedCLIs(healths []DriverHealth) int {
	n := 0
	for _, h := range healths {
		if h.Available && h.Driver != "custom" {
			n++
		}
	}
	return n
}

func (e *Engine) collectSessionsAndApprovals(ctx context.Context) ([]Session, []ApprovalItem) {
	allSessions := make([]Session, 0)
	allApprovals := make([]ApprovalItem, 0)
	seenApprovalIDs := make(map[string]struct{})
	addApproval := func(item ApprovalItem) {
		if _, dup := seenApprovalIDs[item.ID]; dup {
			return
		}
		seenApprovalIDs[item.ID] = struct{}{}
		allApprovals = append(allApprovals, item)
	}

	for _, k := range e.driverOrder {
		drv, ok := e.drivers[k]
		if !ok {
			continue
		}
		if richLister, ok := drv.(SessionAndApprovalLister); ok {
			if list, approvals, err := richLister.ListSessionsAndApprovals(ctx); err == nil {
				allSessions = append(allSessions, list...)
				for _, apr := range approvals {
					addApproval(apr)
				}
			}
			continue
		}
		if list, err := drv.ListSessions(ctx); err == nil {
			allSessions = append(allSessions, list...)
			for _, sess := range list {
				if sess.NeedsApproval && sess.Approval != nil {
					addApproval(*sess.Approval)
				}
			}
		}
	}
	sort.SliceStable(allSessions, func(i, j int) bool {
		return statePriority(allSessions[i]) < statePriority(allSessions[j])
	})
	return allSessions, allApprovals
}

func statePriority(s Session) int {
	if s.NeedsApproval || s.State == "waiting_approval" {
		return 0
	}
	switch s.State {
	case "running":
		return 1
	case "idle":
		return 2
	case "rescue_only":
		return 3
	default:
		return 4
	}
}

func (e *Engine) buildOverview(ctx context.Context) map[string]any {
	cfg := e.store.Config()
	healths := e.collectHealth(ctx)
	sessions, approvalItems := e.collectSessionsAndApprovals(ctx)
	allowedWorkdirs := cfg.AllowedWorkdirs
	if allowedWorkdirs == nil {
		allowedWorkdirs = make([]string, 0)
	}
	customClis := cfg.CustomCLIs
	if customClis == nil {
		customClis = make([]CustomCLITemplate, 0)
	}
	return map[string]any{
		"hostName":             cfg.HostName,
		"helperVersion":        HelperVersion,
		"uptimeSec":            int64(time.Since(e.startTime).Seconds()),
		"detectedCliCount":     countDetectedCLIs(healths),
		"allowedWorkdirs":      allowedWorkdirs,
		"workdirs":             e.store.ListWorkdirEntries(),
		"customClis":           customClis,
		"drivers":              healths,
		"sessions":             sessions,
		"pendingApprovals":     len(approvalItems),
		"pendingApprovalItems": approvalItems,
		"keepalive":            e.keepalive.Status(),
		"launchableApps":       e.launcher.List(),
		"focusableAIApps":      e.launcher.ListInstalledAIApps(),
	}
}

func (e *Engine) onDriverEvent(ev DriverEvent) {
	e.syncKeepaliveSessions()
	e.broadcastEvent(EventPayload{
		Event:     ev.Type,
		Driver:    ev.Driver,
		SessionID: ev.SessionID,
		State:     ev.State,
		Payload:   ev,
		TS:        ev.Timestamp,
	})
}

func (e *Engine) syncKeepaliveSessions() {
	active := 0
	for _, drv := range e.drivers {
		if counter, ok := drv.(ActiveCounter); ok {
			active += counter.ActiveCount()
		}
	}
	_, _ = e.keepalive.SetActiveSessions(active)
}

func (e *Engine) broadcastEvent(ev EventPayload) {
	e.eventMu.RLock()
	fn := e.onEvent
	e.eventMu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

func errResp(code, msg string) Response {
	return Response{OK: false, Code: code, Error: msg}
}

func outcomeOf(err error) string {
	if err != nil {
		return "error"
	}
	return "ok"
}
