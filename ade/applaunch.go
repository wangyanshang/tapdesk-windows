package ade

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AppSpec represents one strictly allowlisted desktop application matching Mac ade.v1 JSON schema.
type AppSpec struct {
	ID            string   `json:"appId"`
	DisplayName   string   `json:"displayName"`
	BundlePath    string   `json:"bundlePath"`
	BundleID      string   `json:"bundleId,omitempty"`
	WindowAppName string   `json:"windowAppName,omitempty"`
	Category      string   `json:"category,omitempty"` // "ai_gui" | "utility"
	Installed     bool     `json:"installed"`
	candidates    []string `json:"-"`
	lookNames     []string `json:"-"`
}

// LaunchExecFn launches a resolved trusted executable directly without any shell interpolation.
type LaunchExecFn func(ctx context.Context, binaryPath string, args ...string) error

func defaultLaunchExec(_ context.Context, binaryPath string, args ...string) error {
	// Launch detached from RPC context so the desktop GUI app survives Launch() returning,
	// while asynchronously reaping the OS process handle when it eventually exits.
	cmd := exec.Command(binaryPath, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

// AppLauncher launches strictly allowlisted Windows desktop apps directly by resolved binary path.
// Zero shell concatenation, zero arbitrary executables, zero Computer Use.
type AppLauncher struct {
	execFn     LaunchExecFn
	statFn     func(string) (os.FileInfo, error)
	lookPathFn func(string) (string, error)
	specs      []AppSpec
}

func defaultWindowsAllowlist() []AppSpec {
	localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	progFiles := strings.TrimSpace(os.Getenv("ProgramFiles"))
	winDir := strings.TrimSpace(os.Getenv("WINDIR"))
	if winDir == "" {
		winDir = strings.TrimSpace(os.Getenv("SystemRoot"))
	}

	joinIf := func(base string, elems ...string) string {
		if base == "" {
			return ""
		}
		parts := append([]string{base}, elems...)
		return filepath.Join(parts...)
	}

	return []AppSpec{
		{
			ID:            "cursor",
			DisplayName:   "Cursor",
			BundleID:      "Cursor.exe",
			WindowAppName: "Cursor",
			Category:      "ai_gui",
			candidates: []string{
				joinIf(localApp, "Programs", "cursor", "Cursor.exe"),
				joinIf(progFiles, "Cursor", "Cursor.exe"),
			},
			lookNames: []string{"cursor.exe"},
		},
		{
			ID:            "claude_desktop",
			DisplayName:   "Claude",
			BundleID:      "claude.exe",
			WindowAppName: "Claude",
			Category:      "ai_gui",
			candidates: []string{
				joinIf(localApp, "AnthropicClaude", "claude.exe"),
				joinIf(localApp, "Programs", "Claude", "Claude.exe"),
			},
		},
		{
			ID:            "vscode",
			DisplayName:   "Visual Studio Code",
			BundleID:      "Code.exe",
			WindowAppName: "Visual Studio Code",
			Category:      "ai_gui",
			candidates: []string{
				joinIf(localApp, "Programs", "Microsoft VS Code", "Code.exe"),
				joinIf(progFiles, "Microsoft VS Code", "Code.exe"),
			},
		},
		{
			ID:            "windsurf",
			DisplayName:   "Windsurf",
			BundleID:      "Windsurf.exe",
			WindowAppName: "Windsurf",
			Category:      "ai_gui",
			candidates: []string{
				joinIf(localApp, "Programs", "Windsurf", "Windsurf.exe"),
				joinIf(progFiles, "Windsurf", "Windsurf.exe"),
			},
		},
		{
			ID:            "antigravity",
			DisplayName:   "Antigravity",
			BundleID:      "Antigravity.exe",
			WindowAppName: "Antigravity",
			Category:      "ai_gui",
			candidates: []string{
				joinIf(localApp, "Programs", "Antigravity", "Antigravity.exe"),
				joinIf(progFiles, "Antigravity", "Antigravity.exe"),
			},
		},
		{
			ID:            "terminal",
			DisplayName:   "Windows Terminal",
			BundleID:      "WindowsTerminal.exe",
			WindowAppName: "Windows Terminal",
			Category:      "utility",
			candidates: []string{
				joinIf(localApp, "Microsoft", "WindowsApps", "wt.exe"),
				joinIf(winDir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
			},
			lookNames: []string{"wt.exe", "pwsh.exe"},
		},
		{
			ID:            "explorer",
			DisplayName:   "File Explorer",
			BundleID:      "explorer.exe",
			WindowAppName: "File Explorer",
			Category:      "utility",
			candidates: []string{
				joinIf(winDir, "explorer.exe"),
			},
			lookNames: []string{"explorer.exe"},
		},
	}
}

func NewAppLauncher(execFn LaunchExecFn, statFn func(string) (os.FileInfo, error)) *AppLauncher {
	if execFn == nil {
		execFn = defaultLaunchExec
	}
	if statFn == nil {
		statFn = os.Stat
	}
	return &AppLauncher{
		execFn:     execFn,
		statFn:     statFn,
		lookPathFn: exec.LookPath,
		specs:      defaultWindowsAllowlist(),
	}
}

// NewAppLauncherWithSpecs allows deterministic unit tests with custom allowlist specs.
func NewAppLauncherWithSpecs(specs []AppSpec, execFn LaunchExecFn, statFn func(string) (os.FileInfo, error)) *AppLauncher {
	if execFn == nil {
		execFn = defaultLaunchExec
	}
	if statFn == nil {
		statFn = os.Stat
	}
	copied := make([]AppSpec, len(specs))
	copy(copied, specs)
	return &AppLauncher{
		execFn:     execFn,
		statFn:     statFn,
		lookPathFn: func(string) (string, error) { return "", exec.ErrNotFound },
		specs:      copied,
	}
}

func (l *AppLauncher) resolveInstalledPath(spec AppSpec) string {
	for _, cand := range spec.candidates {
		if strings.TrimSpace(cand) == "" {
			continue
		}
		if _, err := l.statFn(cand); err == nil {
			return cand
		}
	}
	if spec.BundlePath != "" {
		if _, err := l.statFn(spec.BundlePath); err == nil {
			return spec.BundlePath
		}
	}
	if l.lookPathFn != nil {
		for _, name := range spec.lookNames {
			if p, err := l.lookPathFn(name); err == nil && p != "" {
				return p
			}
		}
	}
	return ""
}

// List returns all allowlisted Windows apps with live installation detection.
func (l *AppLauncher) List() []AppSpec {
	out := make([]AppSpec, 0, len(l.specs))
	for _, spec := range l.specs {
		cp := spec
		if p := l.resolveInstalledPath(spec); p != "" {
			cp.BundlePath = p
			cp.Installed = true
		} else {
			cp.Installed = false
		}
		out = append(out, cp)
	}
	return out
}

// ListInstalledAIApps returns installed GUI AI desktop apps as clean focusable/launchable targets (non-null slice).
func (l *AppLauncher) ListInstalledAIApps() []AppSpec {
	all := l.List()
	out := make([]AppSpec, 0)
	for _, spec := range all {
		if spec.Installed && spec.Category == "ai_gui" {
			out = append(out, spec)
		}
	}
	return out
}

// Launch opens one strictly allowlisted application by ID (e.g. "cursor", "claude_desktop", "vscode", "terminal", "explorer").
// Also maps macOS "finder" alias gracefully to "explorer" for cross-platform mobile clients.
func (l *AppLauncher) Launch(ctx context.Context, appID string) (AppSpec, error) {
	key := strings.ToLower(strings.TrimSpace(appID))
	key = strings.TrimSuffix(key, ".exe")
	key = strings.TrimSuffix(key, ".app")
	if key == "finder" {
		key = "explorer"
	}
	// Reject any path separator or shell metacharacters upfront.
	if key == "" || strings.ContainsAny(key, `/\;|$&><"'`+"`") {
		return AppSpec{}, fmt.Errorf("app %q is not in allowlist", appID)
	}

	var matched *AppSpec
	for i := range l.specs {
		sp := l.specs[i]
		if sp.ID == key ||
			strings.ToLower(sp.DisplayName) == key ||
			strings.ToLower(strings.TrimSuffix(sp.BundleID, ".exe")) == key {
			cp := sp
			matched = &cp
			break
		}
	}
	if matched == nil {
		return AppSpec{}, fmt.Errorf("app %q is not in allowlist", appID)
	}
	resolvedPath := l.resolveInstalledPath(*matched)
	if resolvedPath == "" {
		return *matched, fmt.Errorf("%s is not installed on this Windows host", matched.DisplayName)
	}
	matched.BundlePath = resolvedPath
	matched.Installed = true

	if err := l.execFn(ctx, resolvedPath); err != nil {
		return *matched, errors.New("failed to launch " + matched.DisplayName + ": " + err.Error())
	}
	return *matched, nil
}
