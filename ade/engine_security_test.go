package ade

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeKeepaliveBackend struct {
	mu      sync.Mutex
	active  bool
	calls   []bool
	closed  bool
}

func (f *fakeKeepaliveBackend) SetActive(active bool) error {
	f.mu.Lock()
	f.active = active
	f.calls = append(f.calls, active)
	f.mu.Unlock()
	return nil
}

func (f *fakeKeepaliveBackend) Close() error {
	f.mu.Lock()
	f.active = false
	f.closed = true
	f.mu.Unlock()
	return nil
}

func TestWorkdirReservedNamesSymlinkEscapeAndGitDiffSecurity(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()
	outsideDir := t.TempDir()

	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET_OUTSIDE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := LoadOrInitStore(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddAllowedWorkdir(projDir); err != nil {
		t.Fatal(err)
	}

	// Bare home & sensitive directories rejected
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if err := store.AddAllowedWorkdir(home); err == nil {
			t.Fatal("bare home directory must be rejected")
		}
		if _, err := store.ValidateWorkdir(filepath.Join(home, ".ssh")); err == nil {
			t.Fatal(".ssh directory must be rejected")
		}
	}
	// Outside dir rejected
	if _, err := store.ValidateWorkdir(outsideDir); err == nil {
		t.Fatal("directory outside allowedWorkdirs must be rejected")
	}
	// Windows reserved device names (including NTFS ADS colon streams) rejected
	for _, res := range []string{"CON", "PRN", "AUX", "NUL", "COM1", "LPT9", "nul.txt", "CON:stream", "NUL:ads", "com1:data", filepath.Join(projDir, "NUL")} {
		if !hasWindowsReservedPathSegment(res) {
			t.Fatalf("expected reserved name %q to be detected", res)
		}
	}

	// Create real git repo in projDir
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", projDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Tester")
	demo := filepath.Join(projDir, "demo.txt")
	if err := os.WriteFile(demo, []byte("line1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "demo.txt")
	runGit("commit", "-m", "init")

	// Clean repo must return non-null "files":[]
	ctx := context.Background()
	cleanSt := GitStatus(ctx, projDir)
	rawClean, _ := json.Marshal(cleanSt)
	if !strings.Contains(string(rawClean), `"files":[]`) {
		t.Fatalf("expected non-null files:[], got %s", string(rawClean))
	}

	// Symlink escaping allowed root rejected & omitted from ListWorkdirEntries
	escapeLink := filepath.Join(projDir, "escape-dir")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateWorkdir(escapeLink); err == nil {
		t.Fatal("symlink escaping allowedWorkdirs must be rejected")
	}
	for _, entry := range store.ListWorkdirEntries() {
		if entry.Name == "escape-dir" {
			t.Fatalf("ListWorkdirEntries leaked escaping symlink: %+v", entry)
		}
	}

	// Non-git dir must return non-null "files":[]
	nonGitSt := GitStatus(ctx, outsideDir)
	rawNonGit, _ := json.Marshal(nonGitSt)
	if !strings.Contains(string(rawNonGit), `"files":[]`) {
		t.Fatalf("expected non-null files:[] for non-git dir, got %s", string(rawNonGit))
	}

	// Modify demo.txt & verify bounded truncation
	big := strings.Repeat("windows-ade-diff-line-0123456789\n", 120)
	if err := os.WriteFile(demo, []byte("line1\n"+big), 0o644); err != nil {
		t.Fatal(err)
	}
	diffRes, err := GitDiff(ctx, projDir, "demo.txt", 500)
	if err != nil {
		t.Fatalf("GitDiff failed: %v", err)
	}
	if !diffRes.Truncated || !strings.Contains(diffRes.Diff, "Diff truncated") {
		t.Fatalf("expected truncated diff, got %+v", diffRes)
	}

	// Traversal, CLI option injection, absolute/drive/UNC, NTFS ADS ':', Windows reserved names, and symlink escapes ALL blocked
	if err := os.Symlink(secretFile, filepath.Join(projDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	badFiles := []string{
		"../../etc/passwd",
		`..\secret.txt`,
		"--output=/tmp/pwn",
		"-evil",
		"/etc/passwd",
		`C:\Windows\win.ini`,
		`\\server\share\file.txt`,
		"CON",
		"NUL.txt",
		"CON:stream",
		"foo.txt:ads",
		"sub/file.go:Zone.Identifier",
		"sub/COM1.log",
		"leak.txt",
		"escape-dir/secret.txt",
	}
	for _, bf := range badFiles {
		if res, err := GitDiff(ctx, projDir, bf, 4096); err == nil {
			t.Fatalf("expected GitDiff(%q) to be rejected, got diff=%q", bf, res.Diff)
		}
	}

	// Regression: legitimate diff when tracked parent directory was deleted
	delDir := filepath.Join(projDir, "deleted_dir")
	if err := os.MkdirAll(delDir, 0o755); err != nil {
		t.Fatal(err)
	}
	delFile := filepath.Join(delDir, "file.go")
	if err := os.WriteFile(delFile, []byte("package deleted\n// removed_line_marker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "deleted_dir/file.go")
	runGit("commit", "-m", "add deleted_dir")
	if err := os.RemoveAll(delDir); err != nil {
		t.Fatal(err)
	}
	delDiff, err := GitDiff(ctx, projDir, "deleted_dir/file.go", 4096)
	if err != nil {
		t.Fatalf("expected GitDiff on deleted parent directory to succeed, got err=%v", err)
	}
	if !strings.Contains(delDiff.Diff, "-// removed_line_marker") {
		t.Fatalf("expected deletion diff content, got %q", delDiff.Diff)
	}
}

func TestEngineZeroFakeSessionsServerApprovalContextSplitBypassAndSecurity(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()

	store, err := LoadOrInitStore(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddAllowedWorkdir(projDir); err != nil {
		t.Fatal(err)
	}

	// 1. Verify ZERO fake sessions / ZERO fake approvals when no real CLIs are installed
	t.Setenv("PATH", t.TempDir())
	kaBackend := &fakeKeepaliveBackend{}
	var launchedPath string
	fakeAppPath := filepath.Join(cfgDir, "Cursor.exe")
	if err := os.WriteFile(fakeAppPath, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	launcher := NewAppLauncherWithSpecs([]AppSpec{
		{
			ID:            "cursor",
			DisplayName:   "Cursor",
			BundlePath:    fakeAppPath,
			BundleID:      "Cursor.exe",
			WindowAppName: "Cursor",
			Category:      "ai_gui",
		},
	}, func(_ context.Context, binaryPath string, _ ...string) error {
		launchedPath = binaryPath
		return nil
	}, os.Stat)

	// Plain script file executed via system /bin/sh (avoids macOS syspolicyd scanning newly created executables in /tmp)
	mockScript := filepath.Join(cfgDir, "mock-agent.sh")
	scriptBody := `echo "READY:agent"
while IFS= read -r line; do
  echo "ECHO:$line"
  if [ "$line" = "trigger-win-risk" ]; then
    echo "Execute Remove-Item C:\\danger -Recurse -Force ? [y/n]"
  fi
done
`
	if err := os.WriteFile(mockScript, []byte(scriptBody), 0o600); err != nil {
		t.Fatal(err)
	}

	var evMu sync.Mutex
	var events []EventPayload
	eng, err := NewEngine(EngineOptions{
		Store:        store,
		Keepalive:    NewKeepaliveManager(kaBackend),
		Launcher:     launcher,
		ClaudeDriver: NewClaudeDriver("/nonexistent/claude", nil),
		CodexDriver:  NewCodexDriver("/nonexistent/codex", nil),
		OpenCodeDriver: NewOpenCodeDriver("/nonexistent/opencode", nil),
		OrcaDriver:   NewOrcaDriver("/nonexistent/orca", nil),
		OnEvent: func(ev EventPayload) {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// Verify 0600 permissions on Unix for agent-config.json & agent-audit.jsonl
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Join(cfgDir, ConfigFileName)); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 agent-config.json, got err=%v mode=%v", err, st.Mode().Perm())
		}
		if st, err := os.Stat(store.AuditPath()); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 agent-audit.jsonl, got err=%v mode=%v", err, st.Mode().Perm())
		}
	}

	ctx := context.Background()
	ovResp := eng.SafeDispatch(ctx, Request{ID: "ov-empty", ClientID: "cli-1", Method: "ade.overview"})
	if !ovResp.OK {
		t.Fatalf("ade.overview failed: %+v", ovResp)
	}
	ovRaw, _ := json.Marshal(ovResp.Data)
	ovStr := string(ovRaw)
	if !strings.Contains(ovStr, `"sessions":[]`) || !strings.Contains(ovStr, `"pendingApprovalItems":[]`) || !strings.Contains(ovStr, `"pendingApprovals":0`) {
		t.Fatalf("expected honest empty sessions & approvals with zero fake rows, got %s", ovStr)
	}

	// Verify ade.app.launch allowlist enforcement
	if r := eng.SafeDispatch(ctx, Request{ID: "app-bad-1", ClientID: "cli-1", Method: "ade.app.launch", Params: json.RawMessage(`{"appId":"C:\\Windows\\System32\\cmd.exe"}`)}); r.OK {
		t.Fatalf("arbitrary binary launch must be rejected: %+v", r)
	}
	if r := eng.SafeDispatch(ctx, Request{ID: "app-bad-2", ClientID: "cli-1", Method: "ade.app.launch", Params: json.RawMessage(`{"appId":"cursor; calc.exe"}`)}); r.OK {
		t.Fatalf("shell injection in appId must be rejected: %+v", r)
	}
	if r := eng.SafeDispatch(ctx, Request{ID: "app-ok", ClientID: "cli-1", Method: "ade.app.launch", Params: json.RawMessage(`{"appId":"cursor"}`)}); !r.OK || launchedPath != fakeAppPath {
		t.Fatalf("allowlisted cursor launch failed: %+v launched=%q", r, launchedPath)
	}

	// Verify ade.keepalive.set engages/disengages Win32/platform backend cleanly
	if r := eng.SafeDispatch(ctx, Request{ID: "ka-on", ClientID: "cli-1", Method: "ade.keepalive.set", Params: json.RawMessage(`{"enabled":true}`)}); !r.OK {
		t.Fatalf("ade.keepalive.set(true) failed: %+v", r)
	}
	kaBackend.mu.Lock()
	activeAfterOn := kaBackend.active
	kaBackend.mu.Unlock()
	if !activeAfterOn {
		t.Fatal("expected keepalive backend active=true")
	}
	if r := eng.SafeDispatch(ctx, Request{ID: "ka-off", ClientID: "cli-1", Method: "ade.keepalive.set", Params: json.RawMessage(`{"enabled":false}`)}); !r.OK {
		t.Fatalf("ade.keepalive.set(false) failed: %+v", r)
	}
	kaBackend.mu.Lock()
	activeAfterOff := kaBackend.active
	kaBackend.mu.Unlock()
	if activeAfterOff {
		t.Fatal("expected keepalive backend active=false")
	}

	// 2. Attach real interactive session (via /bin/sh on Unix or self-invoked Go test helper on Windows) and verify:
	// - CLI option injection on resumeId blocked (ClaudeDriver)
	// - Server-side 2KB approval context guard (even with spoofed benign client context!)
	// - Two-part split bypass in ade.pty.write blocked!
	claudeBin := "/bin/cat"
	customCmd := "/bin/sh " + mockScript
	if runtime.GOOS == "windows" {
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable failed: %v", err)
		}
		t.Setenv("TAPDESK_ADE_MOCK_AGENT", "1")
		claudeBin = testExe
		customCmd = quoteCustomCmdArg(testExe) + " -test.run=TestHelperMockAgentProcess"
	}

	var liveEng *Engine
	emitLive := func(ev DriverEvent) {
		if liveEng != nil {
			liveEng.onDriverEvent(ev)
		}
	}
	liveEng, err = NewEngine(EngineOptions{
		Store:        store,
		Keepalive:    NewKeepaliveManager(&fakeKeepaliveBackend{}),
		Launcher:     launcher,
		ClaudeDriver: NewClaudeDriver(claudeBin, emitLive),
		OrcaDriver:   NewOrcaDriver("/nonexistent/orca", nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer liveEng.Close()

	// CLI option injection on resumeId must fail
	badResume := liveEng.SafeDispatch(ctx, Request{
		ID:       "bad-resume",
		ClientID: "cli-1",
		Method:   "ade.session.start",
		Params:   json.RawMessage(`{"driver":"claude","workdir":` + mustJSON(projDir) + `,"resumeId":"--dangerously-skip-permissions"}`),
	})
	if badResume.OK {
		t.Fatalf("leading-dash resumeId must be rejected: %+v", badResume)
	}

	// Start real interactive session via CustomDriver directly (no shell-c wrapper)
	startResp := liveEng.SafeDispatch(ctx, Request{
		ID:       "start-1",
		ClientID: "cli-1",
		Method:   "ade.session.start",
		Params:   json.RawMessage(`{"driver":"custom","workdir":` + mustJSON(projDir) + `,"customCmd":` + mustJSON(customCmd) + `,"title":"Win ADE Test"}`),
	})
	if !startResp.OK {
		t.Fatalf("ade.session.start failed: %+v", startResp)
	}
	sess := startResp.Data.(*Session)

	// Trigger risky prompt output in child process
	sendResp := liveEng.SafeDispatch(ctx, Request{
		ID:       "send-1",
		ClientID: "cli-1",
		Method:   "ade.session.send",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"text":"trigger-win-risk"}`),
	})
	if !sendResp.OK {
		t.Fatalf("safe send failed: %+v", sendResp)
	}
	deadline := time.Now().Add(10 * time.Second)
	var lastLogs string
	found := false
	for time.Now().Before(deadline) {
		lr := liveEng.SafeDispatch(ctx, Request{
			ID:       "logs-poll",
			ClientID: "cli-1",
			Method:   "ade.session.logs",
			Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `}`),
		})
		if lr.OK {
			m := lr.Data.(map[string]any)
			lastLogs = m["logs"].(string)
			if strings.Contains(lastLogs, "Remove-Item") {
				found = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !found {
		t.Fatalf("timed out waiting for Remove-Item in session logs; lastLogs=%q", lastLogs)
	}

	// Client tries to spoof benign context on ade.session.approval -> server MUST inspect authoritative 2KB log & block!
	aprResp := liveEng.SafeDispatch(ctx, Request{
		ID:       "apr-spoof",
		ClientID: "cli-1",
		Method:   "ade.session.approval",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"decision":"approve","context":"git status"}`),
	})
	if aprResp.OK || aprResp.Code != "CONFIRM_REQUIRED" || aprResp.Challenge == nil || aprResp.Challenge.Match.RuleID != "win_rm_rf" {
		t.Fatalf("expected server-side 2KB approval context to block spoofed approval with win_rm_rf, got %+v", aprResp)
	}

	// Confirm via ade.guard.confirm(true)
	confirmResp := liveEng.SafeDispatch(ctx, Request{
		ID:       "apr-confirm",
		ClientID: "cli-1",
		Method:   "ade.guard.confirm",
		Params:   json.RawMessage(`{"challengeId":` + mustJSON(aprResp.Challenge.ID) + `,"confirm":true}`),
	})
	if !confirmResp.OK {
		t.Fatalf("ade.guard.confirm(true) failed: %+v", confirmResp)
	}

	// Two-part split bypass attempt in ade.pty.write: chunk 1 "Remove-Item ", chunk 2 "-Recurse -Force C:\\demo\r"
	p1 := liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-1",
		ClientID: "cli-1",
		Method:   "ade.pty.write",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"data":"Remove-Item "}`),
	})
	if !p1.OK {
		t.Fatalf("chunk 1 should pass before risky flags arrive: %+v", p1)
	}
	p2 := liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-2",
		ClientID: "cli-1",
		Method:   "ade.pty.write",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"data":"-Recurse -Force C:\\demo\r"}`),
	})
	if p2.OK || p2.Code != "CONFIRM_REQUIRED" || p2.Challenge == nil {
		t.Fatalf("expected two-part split bypass to be intercepted with CONFIRM_REQUIRED, got %+v", p2)
	}

	// Regression: buffered pipe prevents \x15 Ctrl+U desync bypass AND zero 0x15 pipe contamination!
	// Cancel p2 challenge, then execute split-and-clear sequence:
	//   1) "Remove-Item dummy" (buffered in memory, 0 bytes written to pipe)
	//   2) "\x15"              (clears in-memory buffer, 0 bytes written to pipe)
	//   3) " -Recurse -Force C:\\demo\n" (only this safe suffix reaches pipe; child never sees Remove-Item or 0x15)
	_ = liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-cancel",
		ClientID: "cli-1",
		Method:   "ade.guard.confirm",
		Params:   json.RawMessage(`{"challengeId":` + mustJSON(p2.Challenge.ID) + `,"confirm":false}`),
	})
	desync1 := liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-d1",
		ClientID: "cli-1",
		Method:   "ade.pty.write",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"data":"Remove-Item dummy"}`),
	})
	desync2 := liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-d2",
		ClientID: "cli-1",
		Method:   "ade.pty.write",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"data":"\u0015"}`),
	})
	desync3 := liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-d3",
		ClientID: "cli-1",
		Method:   "ade.pty.write",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"data":"safe-after-ctrl-u\n"}`),
	})
	if !desync1.OK || !desync2.OK || !desync3.OK {
		t.Fatalf("expected buffered pipe chunks to succeed cleanly: %+v %+v %+v", desync1, desync2, desync3)
	}
	// Multi-line smuggling in a single ade.pty.write call must be rejected BEFORE line 1 is flushed
	multi := liveEng.SafeDispatch(ctx, Request{
		ID:       "pty-multi",
		ClientID: "cli-1",
		Method:   "ade.pty.write",
		Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `,"data":"smuggled-line-1\nrm -rf /tmp/demo\n"}`),
	})
	if multi.OK || multi.Code != "CONFIRM_REQUIRED" {
		t.Fatalf("expected multi-line smuggling to be intercepted, got %+v", multi)
	}
	// Verify child output received clean "ECHO:safe-after-ctrl-u" with ZERO "Remove-Item dummy", ZERO \x15, ZERO "smuggled-line-1"
	deadline = time.Now().Add(5 * time.Second)
	var finalLogs string
	for time.Now().Before(deadline) {
		lr := liveEng.SafeDispatch(ctx, Request{
			ID:       "logs-after-desync",
			ClientID: "cli-1",
			Method:   "ade.session.logs",
			Params:   json.RawMessage(`{"driver":"custom","sessionId":` + mustJSON(sess.ID) + `}`),
		})
		if lr.OK {
			finalLogs = lr.Data.(map[string]any)["logs"].(string)
			if strings.Contains(finalLogs, "ECHO:safe-after-ctrl-u") {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(finalLogs, "ECHO:safe-after-ctrl-u") {
		t.Fatalf("expected clean ECHO:safe-after-ctrl-u in child logs, got %q", finalLogs)
	}
	if strings.Contains(finalLogs, "Remove-Item dummy") || strings.Contains(finalLogs, "\x15") || strings.Contains(finalLogs, "smuggled-line-1") {
		t.Fatalf("pipe buffer desync/smuggling leaked blocked text into child stdin: %q", finalLogs)
	}

	// Verify audit log never contains raw secret prompt payloads
	auditRaw, err := os.ReadFile(store.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditRaw), "trigger-win-risk") {
		t.Fatalf("audit log leaked raw prompt text: %s", string(auditRaw))
	}
}

func TestSourceTreeZeroLocalPathsOrSecrets(t *testing.T) {
	// Walk all non-test Go source files in repository root to guarantee zero developer local paths,
	// zero embedded private keys, and zero regional .cn web links.
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	pemKeySuffix := "private key"
	forbidden := []string{
		"/users/",
		`c:\users\`,
		"-----begin " + pemKeySuffix,
		"-----begin rsa " + pemKeySuffix,
		"-----begin openssh " + pemKeySuffix,
	}
	cnWebRe := regexp.MustCompile(`(?i)https?://[^\s"'<>]*\.cn\b`)
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		lower := strings.ToLower(text)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Errorf("production source %s contains forbidden token %q", path, bad)
			}
		}
		if m := cnWebRe.FindString(text); m != "" {
			t.Errorf("production source %s contains forbidden web URL %q", path, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHelperMockAgentProcess(t *testing.T) {
	if os.Getenv("TAPDESK_ADE_MOCK_AGENT") != "1" {
		return
	}
	fmt.Println("READY:agent")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Printf("ECHO:%s\n", line)
		if line == "trigger-win-risk" {
			fmt.Println(`Execute Remove-Item C:\danger -Recurse -Force ? [y/n]`)
		}
	}
	os.Exit(0)
}

func TestQuoteCustomCmdArgRoundTrip(t *testing.T) {
	winExe := `C:\Program Files\TapDesk Test\ade.test.exe`
	cmdLine := quoteCustomCmdArg(winExe) + " -test.run=TestHelperMockAgentProcess"
	parts, err := splitCommandArgv(cmdLine)
	if err != nil {
		t.Fatalf("splitCommandArgv failed: %v", err)
	}
	if len(parts) != 2 || parts[0] != winExe || parts[1] != "-test.run=TestHelperMockAgentProcess" {
		t.Fatalf("unexpected argv round-trip: %#v", parts)
	}
	if m, risky := InspectCommand(cmdLine); risky {
		t.Fatalf("safe helper command unexpectedly flagged by guard: %+v", m)
	}

	// Verify the self-invoked mock agent subprocess responds identically across platforms.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=TestHelperMockAgentProcess")
	cmd.Env = append(os.Environ(), "TAPDESK_ADE_MOCK_AGENT=1")
	cmd.Stdin = strings.NewReader("trigger-win-risk\nsafe-after-ctrl-u\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mock agent helper subprocess failed: %v (%s)", err, string(out))
	}
	outStr := string(out)
	for _, want := range []string{
		"READY:agent",
		"ECHO:trigger-win-risk",
		`Execute Remove-Item C:\danger -Recurse -Force ? [y/n]`,
		"ECHO:safe-after-ctrl-u",
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("mock agent output missing %q: %q", want, outStr)
		}
	}
}

func quoteCustomCmdArg(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
