package ade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// HelperVersion is injected via -ldflags or defaults to 1.1.2.
var HelperVersion = "1.1.2"

const (
	ConfigFileName  = "agent-config.json"
	AuditFileName   = "agent-audit.jsonl"
	MaxListedSubdir = 64
)

// CustomCLITemplate defines a user-configured custom CLI preset stored locally in agent-config.json.
type CustomCLITemplate struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Binary     string   `json:"binary"`
	Args       []string `json:"args,omitempty"`
	PromptFlag string   `json:"promptFlag,omitempty"`
}

// WorkdirEntry describes a discoverable project directory inside AllowedWorkdirs.
type WorkdirEntry struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	IsGitRepo bool   `json:"isGitRepo"`
	IsRoot    bool   `json:"isRoot"`
}

// Config stores local embedded Agent Cockpit settings inside user config directory.
type Config struct {
	HostName        string              `json:"hostName"`
	AllowedWorkdirs []string            `json:"allowedWorkdirs"`
	CustomCLIs      []CustomCLITemplate `json:"customClis,omitempty"`
}

// Store manages persistent Agent Cockpit config and strict workdir access control.
type Store struct {
	dir string
	mu  sync.RWMutex
	cfg Config
}

// DefaultConfigDir returns %APPDATA%\MacTapWindows on Windows (or os.UserConfigDir()/MacTapWindows elsewhere).
// Strictly avoids hardcoded usernames or personal paths.
func DefaultConfigDir() (string, error) {
	if base := strings.TrimSpace(os.Getenv("APPDATA")); base != "" {
		return filepath.Join(base, "MacTapWindows"), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return "", errors.New("cannot resolve user config directory")
	}
	return filepath.Join(dir, "MacTapWindows"), nil
}

// LoadOrInitStore loads existing agent-config.json or initializes secure defaults (0700 dir, 0600 file on Unix).
func LoadOrInitStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultConfigDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)

	s := &Store{dir: dir}
	cfgPath := filepath.Join(dir, ConfigFileName)

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		s.cfg = generateDefaultConfig()
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}

	if err := json.Unmarshal(data, &s.cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ConfigFileName, err)
	}

	changed := false
	if strings.TrimSpace(s.cfg.HostName) == "" {
		hn, _ := os.Hostname()
		if hn == "" {
			hn = "Windows PC"
		}
		s.cfg.HostName = hn
		changed = true
	}
	pruned, didPrune := pruneInsecureWorkdirs(s.cfg.AllowedWorkdirs)
	if didPrune {
		s.cfg.AllowedWorkdirs = pruned
		changed = true
	}
	if len(s.cfg.AllowedWorkdirs) == 0 {
		s.cfg.AllowedWorkdirs = defaultAllowedWorkdirs()
		changed = true
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func generateDefaultConfig() Config {
	hn, _ := os.Hostname()
	if hn == "" {
		hn = "Windows PC"
	}
	return Config{
		HostName:        hn,
		AllowedWorkdirs: defaultAllowedWorkdirs(),
		CustomCLIs:      make([]CustomCLITemplate, 0),
	}
}

// defaultAllowedWorkdirs discovers dedicated developer workspace roots via os.UserHomeDir(),
// strictly excluding bare home directories and sensitive OS/credential directories.
func defaultAllowedWorkdirs() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return []string{filepath.Join(os.TempDir(), "TapDeskProjects")}
	}
	candidates := []string{
		filepath.Join(home, "Projects"),
		filepath.Join(home, "source", "repos"),
		filepath.Join(home, "Developer"),
		filepath.Join(home, "Code"),
		filepath.Join(home, "Workspace"),
		filepath.Join(home, "src"),
		filepath.Join(home, "Repos"),
	}
	out := make([]string, 0, len(candidates))
	seen := make(map[string]struct{})
	for _, p := range candidates {
		clean := filepath.Clean(p)
		key := canonicalPathKey(clean)
		if _, ok := seen[key]; ok {
			continue
		}
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			resolved := resolveClean(clean)
			if !isSensitivePath(resolved) {
				seen[key] = struct{}{}
				out = append(out, clean)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, filepath.Join(home, "Projects"))
	}
	return out
}

func pruneInsecureWorkdirs(dirs []string) ([]string, bool) {
	home, _ := os.UserHomeDir()
	homeResolved := ""
	if home != "" {
		homeResolved = resolveClean(home)
	}
	out := make([]string, 0, len(dirs))
	changed := false
	for _, d := range dirs {
		raw := strings.TrimSpace(d)
		if raw == "" || hasWindowsReservedPathSegment(raw) {
			changed = true
			continue
		}
		clean := filepath.Clean(raw)
		if isFilesystemRoot(clean) {
			changed = true
			continue
		}
		resolved := resolveClean(clean)
		if homeResolved != "" && pathEqual(resolved, homeResolved) {
			changed = true
			continue
		}
		if isSensitivePath(resolved) {
			changed = true
			continue
		}
		out = append(out, clean)
	}
	return out, changed
}

func isFilesystemRoot(clean string) bool {
	if clean == "" || clean == "/" || clean == `\` {
		return true
	}
	// Reject bare Windows drive roots like C:\ or C:
	if len(clean) == 2 && clean[1] == ':' {
		return true
	}
	if len(clean) == 3 && clean[1] == ':' && (clean[2] == '\\' || clean[2] == '/') {
		return true
	}
	return filepath.Dir(clean) == clean
}

// isSensitivePath enforces an unbypassable denylist on resolved paths across Windows and Unix.
func isSensitivePath(resolvedPath string) bool {
	clean := filepath.Clean(resolvedPath)
	home, _ := os.UserHomeDir()
	var denied []string
	if home != "" {
		homeRes := resolveClean(home)
		for _, rel := range []string{
			".ssh",
			".gnupg",
			".aws",
			".azure",
			".kube",
			".claude",
			filepath.Join(".config", "mobile-ade"),
			filepath.Join("Library", "Application Support", "TapDesk"),
			filepath.Join("Library", "Keychains"),
			filepath.Join("AppData", "Roaming", "MacTapWindows"),
			filepath.Join("AppData", "Roaming", "TapDesk"),
			filepath.Join("AppData", "Roaming", "Microsoft", "Credentials"),
			filepath.Join("AppData", "Local", "Microsoft", "Credentials"),
			filepath.Join("AppData", "Local", "Microsoft", "Vault"),
		} {
			p := filepath.Join(homeRes, rel)
			denied = append(denied, p)
			if r := resolveClean(p); !pathEqual(r, p) {
				denied = append(denied, r)
			}
		}
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		denied = append(denied, filepath.Join(resolveClean(appData), "MacTapWindows"))
	}
	if winDir := strings.TrimSpace(os.Getenv("WINDIR")); winDir != "" {
		denied = append(denied, resolveClean(winDir))
	}
	if progData := strings.TrimSpace(os.Getenv("ProgramData")); progData != "" {
		denied = append(denied, resolveClean(progData))
	}
	denied = append(denied,
		"/etc", "/private/etc", "/var/root", "/System",
		`C:\Windows`, `C:\ProgramData`, `C:\Program Files`, `C:\Program Files (x86)`,
	)
	for _, d := range denied {
		if pathWithinDir(clean, d) {
			return true
		}
	}
	return false
}

// IsWindowsReservedName checks whether a single path component is a Windows reserved device name
// (CON, PRN, AUX, NUL, COM1..COM9, LPT1..LPT9), including with extensions or NTFS ADS streams
// (e.g. NUL.txt, com1.log, CON:stream, NUL:ads).
func IsWindowsReservedName(component string) bool {
	s := strings.TrimSpace(component)
	if s == "" {
		return false
	}
	s = strings.TrimRight(s, ". ")
	if sep := strings.IndexAny(s, ".:"); sep >= 0 {
		s = s[:sep]
	}
	switch strings.ToUpper(s) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func hasWindowsReservedPathSegment(p string) bool {
	if strings.ContainsRune(p, 0) {
		return true
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if len(seg) == 2 && seg[1] == ':' {
			continue
		}
		if IsWindowsReservedName(seg) {
			return true
		}
	}
	return false
}

func resolveClean(p string) string {
	clean := filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(r)
	}
	return clean
}

func canonicalPathKey(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func pathEqual(a, b string) bool {
	return canonicalPathKey(a) == canonicalPathKey(b)
}

func pathWithinDir(target, base string) bool {
	t := canonicalPathKey(target)
	b := canonicalPathKey(base)
	if b == "" {
		return false
	}
	if t == b {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(b, sep) {
		b += sep
	}
	return strings.HasPrefix(t, b)
}

func (s *Store) Dir() string {
	return s.dir
}

func (s *Store) AuditPath() string {
	return filepath.Join(s.dir, AuditFileName)
}

func (s *Store) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AllowedWorkdirs = make([]string, len(s.cfg.AllowedWorkdirs))
	copy(cp.AllowedWorkdirs, s.cfg.AllowedWorkdirs)
	cp.CustomCLIs = make([]CustomCLITemplate, len(s.cfg.CustomCLIs))
	copy(cp.CustomCLIs, s.cfg.CustomCLIs)
	return cp
}

// ValidateWorkdir verifies that target resolves inside AllowedWorkdirs, is not sensitive,
// contains no Windows reserved device names, and does not escape via symlinks or NTFS junctions.
func (s *Store) ValidateWorkdir(target string) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", errors.New("workdir is required")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("workdir contains NUL byte")
	}
	if hasWindowsReservedPathSegment(trimmed) {
		return "", errors.New("workdir contains Windows reserved device name")
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) {
		return "", errors.New("workdir must be an absolute path")
	}
	if isFilesystemRoot(clean) {
		return "", errors.New("workdir cannot be filesystem root")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("workdir does not exist: %w", err)
	}
	resolved = filepath.Clean(resolved)
	if hasWindowsReservedPathSegment(resolved) || isSensitivePath(resolved) {
		return "", fmt.Errorf("workdir %q is blocked by sensitive directory policy", clean)
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.IsDir() {
		return "", errors.New("workdir is not a directory")
	}

	s.mu.RLock()
	allowed := append([]string(nil), s.cfg.AllowedWorkdirs...)
	s.mu.RUnlock()

	for _, root := range allowed {
		rootResolved := resolveClean(root)
		if pathWithinDir(resolved, rootResolved) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("workdir %q is outside allowedWorkdirs", clean)
}

// AddAllowedWorkdir adds an existing non-sensitive, non-bare-home directory to AllowedWorkdirs.
func (s *Store) AddAllowedWorkdir(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || hasWindowsReservedPathSegment(trimmed) {
		return errors.New("invalid workdir path")
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) || isFilesystemRoot(clean) {
		return errors.New("workdir must be a non-root absolute path")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return errors.New("workdir does not exist")
	}
	resolved = filepath.Clean(resolved)
	if isSensitivePath(resolved) {
		return errors.New("cannot allow sensitive directory")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if pathEqual(resolved, resolveClean(home)) {
			return errors.New("cannot allow bare home directory")
		}
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.IsDir() {
		return errors.New("workdir is not a directory")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.cfg.AllowedWorkdirs {
		if pathEqual(existing, clean) {
			return nil
		}
	}
	s.cfg.AllowedWorkdirs = append(s.cfg.AllowedWorkdirs, clean)
	return s.saveLocked()
}

// ListWorkdirEntries enumerates allowed workspace roots and their immediate non-hidden project subdirectories.
// Symlinks/junctions escaping outside allowed roots and sensitive directories are strictly excluded.
func (s *Store) ListWorkdirEntries() []WorkdirEntry {
	s.mu.RLock()
	roots := append([]string(nil), s.cfg.AllowedWorkdirs...)
	s.mu.RUnlock()

	out := make([]WorkdirEntry, 0)
	seen := make(map[string]struct{})

	for _, root := range roots {
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		resolvedRoot = filepath.Clean(resolvedRoot)
		if isSensitivePath(resolvedRoot) || hasWindowsReservedPathSegment(resolvedRoot) {
			continue
		}
		st, err := os.Stat(resolvedRoot)
		if err != nil || !st.IsDir() {
			continue
		}
		rootKey := canonicalPathKey(resolvedRoot)
		if _, ok := seen[rootKey]; !ok {
			seen[rootKey] = struct{}{}
			out = append(out, WorkdirEntry{
				Path:      resolvedRoot,
				Name:      filepath.Base(resolvedRoot),
				IsGitRepo: isGitDir(resolvedRoot),
				IsRoot:    true,
			})
		}

		entries, err := os.ReadDir(resolvedRoot)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if len(out) >= MaxListedSubdir {
				break
			}
			name := ent.Name()
			if strings.HasPrefix(name, ".") || IsWindowsReservedName(name) {
				continue
			}
			child := filepath.Join(resolvedRoot, name)
			resolvedChild, err := filepath.EvalSymlinks(child)
			if err != nil {
				continue
			}
			resolvedChild = filepath.Clean(resolvedChild)
			if isSensitivePath(resolvedChild) || hasWindowsReservedPathSegment(resolvedChild) {
				continue
			}
			if !pathWithinDir(resolvedChild, resolvedRoot) {
				// Prevent symlink or NTFS junction escaping out of allowed root.
				continue
			}
			cst, err := os.Stat(resolvedChild)
			if err != nil || !cst.IsDir() {
				continue
			}
			childKey := canonicalPathKey(resolvedChild)
			if _, ok := seen[childKey]; ok {
				continue
			}
			seen[childKey] = struct{}{}
			out = append(out, WorkdirEntry{
				Path:      resolvedChild,
				Name:      name,
				IsGitRepo: isGitDir(resolvedChild),
				IsRoot:    false,
			})
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsRoot != out[j].IsRoot {
			return out[i].IsRoot
		}
		if out[i].IsGitRepo != out[j].IsGitRepo {
			return out[i].IsGitRepo
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func isGitDir(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSecure(filepath.Join(s.dir, ConfigFileName), raw)
}

func writeFileSecure(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		// On Windows os.Rename may fail if destination exists on older filesystems; remove and retry.
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}
