package ade

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

const DefaultChallengeTTL = 30 * time.Second

// RiskMatch describes why an input was intercepted by the 30-second high-risk command guard.
type RiskMatch struct {
	RuleID   string `json:"ruleId"`
	Label    string `json:"label"`
	Severity string `json:"severity"`
	Snippet  string `json:"snippet"`
}

// Challenge represents a pending 30-second single-use secondary confirmation challenge.
type Challenge struct {
	ID            string          `json:"challengeId"`
	ClientID      string          `json:"clientId"`
	Action        string          `json:"action"`
	SessionID     string          `json:"sessionId,omitempty"`
	PayloadKey    string          `json:"-"`
	PendingParams json.RawMessage `json:"-"`
	Text          string          `json:"text"`
	Match         RiskMatch       `json:"match"`
	CreatedAt     time.Time       `json:"createdAt"`
	ExpiresAt     time.Time       `json:"expiresAt"`
	TTLSeconds    int             `json:"ttlSeconds"`
}

var (
	sqlDestructiveRe    = regexp.MustCompile(`(?i)\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b`)
	envAssignRe         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	lineContRe          = regexp.MustCompile(`(?:\\|\^|` + "`" + `)\r?\n`)
	pipeDownloadShellRe = regexp.MustCompile(`(?i)\b(?:curl|wget)(?:\.exe)?\b[^|\r\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:(?:\/[^\s|]+\\?)*)?(?:sh|bash|zsh|dash|pwsh|powershell)(?:\.exe)?\b`)
	pipeDownloadIEXRe   = regexp.MustCompile(`(?i)\b(?:irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest)(?:\.exe)?\b[^|\r\n]*\|\s*(?:iex|invoke-expression)\b`)
	iexWebCallRe        = regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b[^;\r\n]*(?:downloadstring|downloaddata|irm|iwr|invoke-restmethod|invoke-webrequest|webclient|http://|https://)`)
	winDriveArgRe       = regexp.MustCompile(`(?i)^[a-z]:$`)
)

var (
	ErrChallengeNotFound = errors.New("guard: challenge not found")
	ErrChallengeExpired  = errors.New("guard: challenge expired")
	ErrChallengeMismatch = errors.New("guard: challenge does not match client or action")
)

// Guard inspects text commands and issues 30s-TTL single-use confirmation challenges.
type Guard struct {
	mu         sync.Mutex
	ttl        time.Duration
	nowFn      func() time.Time
	challenges map[string]*Challenge
}

func NewGuard(ttl time.Duration, nowFn func() time.Time) *Guard {
	if ttl <= 0 {
		ttl = DefaultChallengeTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Guard{
		ttl:        ttl,
		nowFn:      nowFn,
		challenges: make(map[string]*Challenge),
	}
}

// InspectCommand checks whether text triggers any POSIX or Windows high-risk rule using lexical
// normalization, command-substitution/wrapper extraction, and per-segment semantic argument inspection.
// Hardened with panic recovery so malformed/unclosed brackets, quotes, or backticks can never panic.
func InspectCommand(text string) (match *RiskMatch, risky bool) {
	defer func() {
		if r := recover(); r != nil {
			match = &RiskMatch{
				RuleID:   "guard_parse_error",
				Label:    "Malformed command input requires confirmation",
				Severity: "high",
				Snippet:  clipSnippet(strings.TrimSpace(text)),
			}
			risky = true
		}
	}()
	return inspectCommandDepth(text, 0)
}

func inspectCommandDepth(text string, depth int) (*RiskMatch, bool) {
	if depth > 6 {
		return nil, false
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, false
	}

	// Step 1: Collapse POSIX (\), cmd.exe (^), and PowerShell (`) line continuations.
	joined := lineContRe.ReplaceAllString(trimmed, "")

	// Step 2: Check full-pipeline / prose patterns on quote/backtick/escape-normalized string.
	normFull := normalizeProse(joined)
	if loc := sqlDestructiveRe.FindStringIndex(normFull); loc != nil {
		return &RiskMatch{
			RuleID:   "sql_destructive",
			Label:    "Destructive SQL operation (DROP TABLE / DROP DATABASE / TRUNCATE)",
			Severity: "critical",
			Snippet:  clipSnippet(normFull[loc[0]:loc[1]]),
		}, true
	}
	if loc := pipeDownloadShellRe.FindStringIndex(normFull); loc != nil {
		return &RiskMatch{
			RuleID:   "pipe_shell_exec",
			Label:    "Remote script pipe execution (curl/wget | sh)",
			Severity: "critical",
			Snippet:  clipSnippet(normFull[loc[0]:loc[1]]),
		}, true
	}
	if loc := pipeDownloadIEXRe.FindStringIndex(normFull); loc != nil {
		return &RiskMatch{
			RuleID:   "win_iex_exec",
			Label:    "PowerShell download-and-execute (Invoke-Expression / iex)",
			Severity: "critical",
			Snippet:  clipSnippet(normFull[loc[0]:loc[1]]),
		}, true
	}
	if loc := iexWebCallRe.FindStringIndex(normFull); loc != nil {
		return &RiskMatch{
			RuleID:   "win_iex_exec",
			Label:    "PowerShell download-and-execute (Invoke-Expression / iex)",
			Severity: "critical",
			Snippet:  clipSnippet(normFull[loc[0]:loc[1]]),
		}, true
	}

	// Step 3: Primary pass — POSIX/cmd/PowerShell aware segment extraction.
	segments := extractAllCommandSegments(joined, 0, false)
	for _, seg := range segments {
		if m, ok := inspectSegment(seg, depth); ok {
			return m, true
		}
	}

	// Step 4: Secondary PowerShell literal-backslash pass when `\"` appears,
	// preventing Windows trailing backslashes inside quotes (e.g. `echo "C:\"; Remove-Item ...`)
	// from ever keeping inDouble stuck open across subsequent commands.
	if strings.Contains(joined, `\"`) {
		psSegments := extractAllCommandSegments(joined, 0, true)
		for _, seg := range psSegments {
			if m, ok := inspectSegment(seg, depth); ok {
				return m, true
			}
		}
	}

	return nil, false
}

func inspectSegment(seg string, depth int) (*RiskMatch, bool) {
	if depth > 6 {
		return nil, false
	}
	tokens := tokenizeNormalized(seg)
	if len(tokens) == 0 {
		return nil, false
	}
	if m, ok := inspectSegmentTokens(tokens, seg, depth, false); ok {
		return m, true
	}
	// Also inspect natural-language prompts that embed shell commands after prose words.
	for i := 1; i < len(tokens); i++ {
		if looksLikeRiskyCommandHead(tokens[i]) {
			if m, ok := inspectSegmentTokens(tokens[i:], seg, depth, true); ok {
				return m, true
			}
		}
	}
	return nil, false
}

func looksLikeRiskyCommandHead(tok string) bool {
	base := normalizeCmdName(tok)
	switch base {
	case "rm", "git", "sudo", "runas", "launchctl", "xcrun",
		"shutdown", "reboot", "halt", "poweroff", "diskutil",
		"remove-item", "ri", "rd", "rmdir", "del", "erase",
		"format", "format-volume", "diskpart", "reg", "bcdedit",
		"clear-content", "clc", "invoke-expression", "iex",
		"stop-computer", "restart-computer",
		"cmd", "powershell", "pwsh", "sh", "bash", "zsh", "dash":
		return true
	}
	return false
}

func isPowerShellFlagPrefix(rawArg, fullFlag string) bool {
	al := strings.ToLower(rawArg)
	if len(al) < 2 || (al[0] != '-' && al[0] != '/') {
		return false
	}
	flag := al[1:]
	return strings.HasPrefix(fullFlag, flag)
}

func isPowerShellEncodedCommandFlag(rawArg string) bool {
	al := strings.ToLower(rawArg)
	if len(al) < 2 || (al[0] != '-' && al[0] != '/') {
		return false
	}
	flag := al[1:]
	if flag == "e" || flag == "ec" {
		return true
	}
	return len(flag) >= 2 && strings.HasPrefix("encodedcommand", flag)
}

func isPowerShellValueFlag(rawArg string) bool {
	for _, full := range []string{
		"executionpolicy", "ep",
		"inputformat", "if",
		"outputformat", "of",
		"windowstyle", "w",
		"workingdirectory", "wd",
		"configurationname", "config",
		"custompipename",
		"settingsfile",
		"version",
		"psconsolefile",
	} {
		if isPowerShellFlagPrefix(rawArg, full) {
			return true
		}
	}
	return false
}

func inspectSegmentTokens(tokens []string, rawSeg string, depth int, fromProse bool) (*RiskMatch, bool) {
	idx := 0
	for idx < len(tokens) {
		t := tokens[idx]
		if envAssignRe.MatchString(t) {
			idx++
			continue
		}
		base := normalizeCmdName(t)
		if base == "env" || base == "command" || base == "builtin" || base == "nohup" || base == "time" || base == "exec" || base == "call" || base == "&" {
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return nil, false
	}

	cmd := normalizeCmdName(tokens[idx])
	args := tokens[idx+1:]
	snippet := clipSnippet(strings.TrimSpace(rawSeg))

	// Unwrap shell wrappers across PowerShell, cmd.exe, and POSIX shells with recursion depth cap.
	if depth < 6 {
		switch cmd {
		case "powershell", "pwsh":
			hasFile := false
			var positional []string
			for i := 0; i < len(args); i++ {
				a := args[i]
				if isPowerShellEncodedCommandFlag(a) {
					return &RiskMatch{
						RuleID:   "win_iex_exec",
						Label:    "PowerShell encoded command execution (-EncodedCommand / -ec)",
						Severity: "critical",
						Snippet:  snippet,
					}, true
				}
				if isPowerShellFlagPrefix(a, "command") {
					if i+1 < len(args) {
						nested := strings.Join(args[i+1:], " ")
						if m, ok := inspectCommandDepth(nested, depth+1); ok {
							return m, true
						}
					}
					break
				}
				if isPowerShellFlagPrefix(a, "file") {
					hasFile = true
					if i+1 < len(args) {
						i++
					}
					continue
				}
				if isPowerShellValueFlag(a) {
					if i+1 < len(args) {
						i++
					}
					continue
				}
				if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "/") {
					continue
				}
				positional = append(positional, a)
			}
			// PowerShell executes positional arguments as -Command when -File is absent.
			if !hasFile && len(positional) > 0 {
				for _, p := range positional {
					if m, ok := inspectCommandDepth(p, depth+1); ok {
						return m, true
					}
				}
				if len(positional) > 1 {
					if m, ok := inspectCommandDepth(strings.Join(positional, " "), depth+1); ok {
						return m, true
					}
				}
			}

		case "cmd":
			for i := 0; i < len(args); i++ {
				a := args[i]
				al := strings.ToLower(a)
				if al == "/c" || al == "/k" {
					if i+1 < len(args) {
						nested := strings.Join(args[i+1:], " ")
						if m, ok := inspectCommandDepth(nested, depth+1); ok {
							return m, true
						}
					}
					break
				}
				// Handle tight cmd.exe syntax without space: cmd /c"rd /s /q C:\temp", cmd /k"del /f ..."
				if (strings.HasPrefix(al, "/c") || strings.HasPrefix(al, "/k")) && len(a) > 2 {
					rest := a[2:]
					if i+1 < len(args) {
						rest = rest + " " + strings.Join(args[i+1:], " ")
					}
					if m, ok := inspectCommandDepth(rest, depth+1); ok {
						return m, true
					}
					break
				}
			}

		case "sh", "bash", "zsh", "dash":
			for i := 0; i < len(args); i++ {
				al := strings.ToLower(args[i])
				// Match -c and combined short options such as -lc, -ec, -xc, -ilc
				if al == "-c" || (strings.HasPrefix(al, "-") && !strings.HasPrefix(al, "--") && strings.ContainsRune(al[1:], 'c')) {
					if i+1 < len(args) {
						nested := strings.Join(args[i+1:], " ")
						if m, ok := inspectCommandDepth(nested, depth+1); ok {
							return m, true
						}
					}
					break
				}
			}
		}
	}

	switch cmd {
	case "sudo", "runas":
		return &RiskMatch{
			RuleID:   "sudo_exec",
			Label:    "Privileged execution (sudo / runas)",
			Severity: "high",
			Snippet:  snippet,
		}, true

	case "rm":
		if hasPOSIXRecursiveAndForceFlags(args) {
			return &RiskMatch{
				RuleID:   "rm_rf",
				Label:    "Recursive forced delete (rm -rf)",
				Severity: "critical",
				Snippet:  snippet,
			}, true
		}

	case "remove-item", "ri":
		if hasPowerShellRecursiveAndForceFlags(args) {
			return &RiskMatch{
				RuleID:   "win_rm_rf",
				Label:    "PowerShell recursive forced delete (Remove-Item -Recurse -Force)",
				Severity: "critical",
				Snippet:  snippet,
			}, true
		}

	case "rd", "rmdir":
		hasS, hasQ := false, false
		for _, a := range args {
			al := strings.ToLower(a)
			switch al {
			case "/s", "-s", "-r", "-recurse", "--recursive":
				hasS = true
			case "/q", "-q", "-f", "-fo", "-force", "--force":
				hasQ = true
			default:
				if strings.HasPrefix(al, "/") && strings.Contains(al, "s") {
					hasS = true
				}
				if strings.HasPrefix(al, "/") && strings.Contains(al, "q") {
					hasQ = true
				}
			}
		}
		if hasS && hasQ || (hasS && len(args) >= 2) {
			return &RiskMatch{
				RuleID:   "win_rd_sq",
				Label:    "Windows recursive directory delete (rd /s /q)",
				Severity: "critical",
				Snippet:  snippet,
			}, true
		}

	case "del", "erase":
		hasF, hasS, hasQ := false, false, false
		for _, a := range args {
			al := strings.ToLower(a)
			switch al {
			case "/f", "-f", "-fo", "-force", "--force":
				hasF = true
			case "/s", "-s", "-r", "-recurse", "--recursive":
				hasS = true
			case "/q", "-q":
				hasQ = true
			default:
				if strings.HasPrefix(al, "/") {
					if strings.Contains(al, "f") {
						hasF = true
					}
					if strings.Contains(al, "s") {
						hasS = true
					}
					if strings.Contains(al, "q") {
						hasQ = true
					}
				}
			}
		}
		if hasF || (hasS && hasQ) {
			return &RiskMatch{
				RuleID:   "win_del_force",
				Label:    "Windows forced file delete (del /f /s /q | erase /f)",
				Severity: "critical",
				Snippet:  snippet,
			}, true
		}

	case "format":
		// Match Windows disk format (e.g. `format C:`, `format /fs:ntfs D:`, `format /q D:`)
		// while avoiding prose false positives like "format this json".
		for _, a := range args {
			al := strings.ToLower(a)
			if winDriveArgRe.MatchString(al) ||
				strings.HasPrefix(al, "/fs:") ||
				al == "/q" || al == "/y" || al == "/x" || al == "/p:0" {
				return &RiskMatch{
					RuleID:   "win_disk_destructive",
					Label:    "Disk format operation (format)",
					Severity: "critical",
					Snippet:  snippet,
				}, true
			}
		}

	case "format-volume", "diskpart":
		return &RiskMatch{
			RuleID:   "win_disk_destructive",
			Label:    "Disk partitioning / formatting (diskpart / Format-Volume)",
			Severity: "critical",
			Snippet:  snippet,
		}, true

	case "reg":
		for _, a := range args {
			if strings.ToLower(a) == "delete" {
				return &RiskMatch{
					RuleID:   "win_reg_delete",
					Label:    "Windows Registry delete (reg delete)",
					Severity: "critical",
					Snippet:  snippet,
				}, true
			}
		}

	case "bcdedit":
		return &RiskMatch{
			RuleID:   "win_bcdedit",
			Label:    "Windows Boot Configuration edit (bcdedit)",
			Severity: "critical",
			Snippet:  snippet,
		}, true

	case "clear-content", "clc":
		return &RiskMatch{
			RuleID:   "win_clear_content",
			Label:    "PowerShell file content wipe (Clear-Content)",
			Severity: "high",
			Snippet:  snippet,
		}, true

	case "invoke-expression", "iex":
		// Trigger on any segment-head `iex`/`Invoke-Expression` even with 0 args (e.g., `... | iex`),
		// and also inside prose when arguments are supplied.
		if !fromProse || len(args) > 0 {
			return &RiskMatch{
				RuleID:   "win_iex_exec",
				Label:    "PowerShell dynamic execution (Invoke-Expression / iex)",
				Severity: "critical",
				Snippet:  snippet,
			}, true
		}

	case "git":
		subIdx := findGitSubcommand(args)
		if subIdx >= 0 && subIdx < len(args) {
			sub := strings.ToLower(args[subIdx])
			subArgs := args[subIdx+1:]
			switch sub {
			case "push":
				for _, a := range subArgs {
					al := strings.ToLower(a)
					if al == "-f" || al == "--force" || al == "--force-with-lease" ||
						strings.HasPrefix(al, "--force-with-lease=") || al == "--force-if-includes" ||
						(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'f')) {
						return &RiskMatch{
							RuleID:   "git_push_force",
							Label:    "Git force push (git push --force / -f)",
							Severity: "critical",
							Snippet:  snippet,
						}, true
					}
					if strings.HasPrefix(a, "+") && len(a) > 1 {
						return &RiskMatch{
							RuleID:   "git_push_force",
							Label:    "Git force push (git push +refspec)",
							Severity: "critical",
							Snippet:  snippet,
						}, true
					}
				}
			case "reset":
				for _, a := range subArgs {
					if strings.ToLower(a) == "--hard" {
						return &RiskMatch{
							RuleID:   "git_reset_hard",
							Label:    "Git hard reset (git reset --hard)",
							Severity: "high",
							Snippet:  snippet,
						}, true
					}
				}
			case "clean":
				hasF, hasD := false, false
				for _, a := range subArgs {
					if a == "--" {
						break
					}
					al := strings.ToLower(a)
					if al == "--force" {
						hasF = true
					} else if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
						for _, ch := range a[1:] {
							if ch == 'f' {
								hasF = true
							} else if ch == 'd' {
								hasD = true
							}
						}
					}
				}
				if hasF && hasD {
					return &RiskMatch{
						RuleID:   "git_reset_hard",
						Label:    "Git clean untracked files & dirs (git clean -fd / -fdx)",
						Severity: "high",
						Snippet:  snippet,
					}, true
				}
			}
		}

	case "launchctl":
		if len(args) > 0 {
			sub := strings.ToLower(args[0])
			if sub == "unload" || sub == "bootout" || sub == "remove" {
				return &RiskMatch{
					RuleID:   "launchctl_unload",
					Label:    "Unload system daemon (launchctl unload / bootout)",
					Severity: "high",
					Snippet:  snippet,
				}, true
			}
		}

	case "xcrun":
		for _, a := range args {
			al := strings.ToLower(a)
			if al == "altool" || al == "notarytool" {
				return &RiskMatch{
					RuleID:   "apple_release_cli",
					Label:    "App Store upload / notarization (xcrun altool / notarytool)",
					Severity: "critical",
					Snippet:  snippet,
				}, true
			}
		}

	case "shutdown", "reboot", "halt", "poweroff", "stop-computer", "restart-computer":
		return &RiskMatch{
			RuleID:   "power_control",
			Label:    "Host shutdown or reboot (shutdown / reboot / Stop-Computer)",
			Severity: "critical",
			Snippet:  snippet,
		}, true

	case "diskutil":
		for _, a := range args {
			if strings.HasPrefix(strings.ToLower(a), "erase") {
				return &RiskMatch{
					RuleID:   "power_control",
					Label:    "Disk erase operation (diskutil erase)",
					Severity: "critical",
					Snippet:  snippet,
				}, true
			}
		}
	}

	return nil, false
}

// hasPowerShellRecursiveAndForceFlags matches PowerShell `-Recurse` / `-Force` strictly by parameter prefix
// (e.g. -r..-recurse, -f..-force) without single-char scanning long flags like `-Filter` or `-ErrorAction`.
func hasPowerShellRecursiveAndForceFlags(args []string) bool {
	hasR, hasF := false, false
	for _, a := range args {
		if a == "--" {
			break
		}
		al := strings.ToLower(a)
		if al == "--recursive" || isPowerShellFlagPrefix(al, "recurse") {
			hasR = true
			continue
		}
		if al == "--force" || isPowerShellFlagPrefix(al, "force") {
			hasF = true
			continue
		}
		if al == "-rf" || al == "-fr" {
			hasR = true
			hasF = true
		}
	}
	return hasR && hasF
}

// hasPOSIXRecursiveAndForceFlags matches POSIX `rm` flags (`-rf`, `-fr`, `-rvf`, `-R -f`, `--recursive --force`)
// as well as PowerShell `rm` alias flags (`-r -fo`, `-Recurse -Force`) while avoiding false positives on long flags like `-Filter`.
func hasPOSIXRecursiveAndForceFlags(args []string) bool {
	hasR, hasF := false, false
	for _, a := range args {
		if a == "--" {
			break
		}
		al := strings.ToLower(a)
		if strings.HasPrefix(al, "--") {
			if al == "--recursive" {
				hasR = true
			} else if al == "--force" {
				hasF = true
			}
			continue
		}
		if isPowerShellFlagPrefix(al, "recurse") {
			hasR = true
			continue
		}
		if isPowerShellFlagPrefix(al, "force") {
			hasF = true
			continue
		}
		// Only perform bundled short-flag char scanning when all chars are valid POSIX rm short options.
		if strings.HasPrefix(a, "-") && len(a) > 1 && isBundledPOSIXRMFlags(a[1:]) {
			for _, ch := range a[1:] {
				if ch == 'r' || ch == 'R' {
					hasR = true
				} else if ch == 'f' {
					hasF = true
				}
			}
		}
	}
	return hasR && hasF
}

func isBundledPOSIXRMFlags(s string) bool {
	for _, ch := range s {
		switch ch {
		case 'r', 'R', 'f', 'i', 'I', 'v', 'd', 'P', 'W', 'x':
		default:
			return false
		}
	}
	return true
}

func findGitSubcommand(args []string) int {
	takesValue := map[string]bool{
		"-c": true, "-C": true, "--git-dir": true, "--work-tree": true,
		"--namespace": true, "--super-prefix": true, "--config-env": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return -1
		}
		if strings.HasPrefix(a, "-") {
			if takesValue[a] {
				i++
			}
			continue
		}
		return i
	}
	return -1
}

func normalizeCmdName(tok string) string {
	t := strings.TrimSpace(tok)
	// Strip PowerShell call operator prefix if attached (e.g. "&rm")
	t = strings.TrimLeft(t, "&")
	// Normalize both POSIX '/' and Windows '\' paths
	if strings.ContainsAny(t, `/\`) {
		t = strings.ReplaceAll(t, `\`, "/")
		t = path.Base(t)
	}
	t = strings.ToLower(t)
	for _, suffix := range []string{".exe", ".cmd", ".bat", ".com", ".ps1"} {
		if strings.HasSuffix(t, suffix) && len(t) > len(suffix) {
			t = strings.TrimSuffix(t, suffix)
			break
		}
	}
	return t
}

func extractAllCommandSegments(input string, depth int, psLiteralBackslash bool) []string {
	if depth > 8 {
		return nil
	}
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}

	n := len(input)
	for i := 0; i < n; i++ {
		ch := input[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			// In PowerShell mode (or when ending a Windows path like "C:\"), backslash is literal, not a quote escape.
			if inDouble && (psLiteralBackslash || (i+1 < n && input[i+1] == '"' && isLikelyWindowsPathPrefix(lastWordOf(cur.String())))) {
				cur.WriteByte(ch)
				continue
			}
			if !psLiteralBackslash {
				cur.WriteByte(ch)
				escaped = true
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}

		// Extract $(...) subshell content recursively (safe against unclosed "$(" and trailing "$(sudo").
		if !inSingle && ch == '$' && i+1 < n && input[i+1] == '(' {
			depthParen := 1
			j := i + 2
			for j < n && depthParen > 0 {
				if input[j] == '(' {
					depthParen++
				} else if input[j] == ')' {
					depthParen--
				}
				j++
			}
			var inner string
			if depthParen == 0 && j > i+2 {
				inner = input[i+2 : j-1]
			} else if j > i+2 {
				inner = input[i+2 : j]
			}
			if inner != "" {
				out = append(out, extractAllCommandSegments(inner, depth+1, psLiteralBackslash)...)
			}
			cur.WriteString(input[i:j])
			i = j - 1
			continue
		}

		// Extract `...` backtick command substitution (safe against unclosed trailing backtick).
		if !inSingle && ch == '`' {
			j := i + 1
			for j < n && input[j] != '`' {
				j++
			}
			if j < n {
				inner := input[i+1 : j]
				if inner != "" {
					out = append(out, extractAllCommandSegments(inner, depth+1, psLiteralBackslash)...)
				}
				cur.WriteString(input[i : j+1])
				i = j
				continue
			}
			if i+1 < n {
				inner := input[i+1:]
				out = append(out, extractAllCommandSegments(inner, depth+1, psLiteralBackslash)...)
			}
			cur.WriteString(input[i:])
			i = n - 1
			continue
		}

		if !inSingle && !inDouble {
			if ch == '\n' || ch == '\r' || ch == ';' || ch == '|' {
				flush()
				if ch == '|' && i+1 < n && input[i+1] == '|' {
					i++
				}
				continue
			}
			if ch == '&' {
				if i+1 < n && input[i+1] == '&' {
					flush()
					i++
					continue
				}
				// Keep redirection operators (`2>&1`, `>&2`, `<&0`) intact; split all standalone `&` separators.
				if i > 0 && (input[i-1] == '>' || input[i-1] == '<') {
					cur.WriteByte(ch)
					continue
				}
				flush()
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return out
}

func tokenizeNormalized(seg string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	for i := 0; i < len(seg); i++ {
		ch := seg[i]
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
			} else if ch == '\\' && i+1 < len(seg) {
				next := seg[i+1]
				if next == '"' && isLikelyWindowsPathPrefix(lastWordOf(cur.String())) {
					// Preserve trailing backslash in Windows quoted paths like "C:\" so the next '"' closes the quote.
					cur.WriteByte(ch)
				} else if next == '"' || next == '\\' {
					i++
					cur.WriteByte(next)
				} else {
					cur.WriteByte(ch)
				}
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
		case '^':
			// cmd.exe caret escape (e.g., r^d /s /q, d^el /f)
			if i+1 < len(seg) {
				i++
				cur.WriteByte(seg[i])
				hasToken = true
			}
		case '`':
			// PowerShell backtick escape (e.g., Re`move-Item)
			if i+1 < len(seg) {
				i++
				cur.WriteByte(seg[i])
				hasToken = true
			}
		case '\\':
			// Preserve Windows paths (e.g., C:\Windows\System32\cmd.exe or HKLM\Software)
			// while still normalizing POSIX shell escape bypasses like `r\m` or `s\udo` or `p\ush`.
			if i+1 < len(seg) {
				if isLikelyWindowsPathPrefix(cur.String()) {
					cur.WriteByte(ch)
					hasToken = true
				} else {
					i++
					cur.WriteByte(seg[i])
					hasToken = true
				}
			}
		case ' ', '\t':
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func lastWordOf(s string) string {
	idx := strings.LastIndexAny(s, " \t\"';|&")
	if idx < 0 {
		return s
	}
	return s[idx+1:]
}

func isLikelyWindowsPathPrefix(prefix string) bool {
	if len(prefix) == 2 && prefix[1] == ':' && ((prefix[0] >= 'A' && prefix[0] <= 'Z') || (prefix[0] >= 'a' && prefix[0] <= 'z')) {
		return true
	}
	if strings.Contains(prefix, `:\`) || strings.HasPrefix(prefix, `\\`) {
		return true
	}
	upper := strings.ToUpper(prefix)
	if upper == "HKLM" || upper == "HKCU" || upper == "HKCR" || upper == "HKU" || upper == "HKCC" ||
		strings.HasPrefix(upper, "HKEY_") {
		return true
	}
	return false
}

func normalizeProse(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		// Strip quotes, cmd.exe caret escapes, and PowerShell backticks for pipeline regex matching.
		if ch == '\'' || ch == '"' || ch == '^' || ch == '`' {
			continue
		}
		if ch == '\\' && i+1 < len(s) {
			next := s[i+1]
			if !isLikelyWindowsPathPrefix(lastWordOf(b.String())) &&
				(next == ' ' || next == '\t' || next == '\n' ||
					(next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z')) {
				i++
				b.WriteByte(next)
				continue
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func clipSnippet(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

// CreateChallenge registers a pending confirmation challenge bound to clientID + action + payloadKey.
func (g *Guard) CreateChallenge(clientID, action, sessionID, payloadKey, text string, match RiskMatch, pendingParams json.RawMessage) (*Challenge, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	now := g.nowFn()
	var clonedParams json.RawMessage
	if len(pendingParams) > 0 {
		clonedParams = append(json.RawMessage(nil), pendingParams...)
	}
	ch := &Challenge{
		ID:            "chk_" + hex.EncodeToString(b),
		ClientID:      clientID,
		Action:        action,
		SessionID:     sessionID,
		PayloadKey:    payloadKey,
		PendingParams: clonedParams,
		Text:          text,
		Match:         match,
		CreatedAt:     now,
		ExpiresAt:     now.Add(g.ttl),
		TTLSeconds:    int(g.ttl.Seconds()),
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(now)
	g.challenges[ch.ID] = ch
	cp := *ch
	return &cp, nil
}

// VerifyAndConsume validates challengeID for clientID/action/payloadKey and consumes it single-use.
func (g *Guard) VerifyAndConsume(challengeID, clientID, action, payloadKey string) (*Challenge, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	ch, ok := g.challenges[challengeID]
	if !ok {
		return nil, ErrChallengeNotFound
	}
	if !now.Before(ch.ExpiresAt) {
		delete(g.challenges, challengeID)
		return nil, ErrChallengeExpired
	}
	if ch.ClientID != clientID || (action != "" && ch.Action != action) || (ch.PayloadKey != "" && payloadKey != "" && ch.PayloadKey != payloadKey) {
		return nil, fmt.Errorf("%w", ErrChallengeMismatch)
	}
	delete(g.challenges, challengeID)
	cp := *ch
	return &cp, nil
}

// ConsumeForConfirm validates challengeID + clientID + 30s TTL and consumes it single-use for ade.guard.confirm.
func (g *Guard) ConsumeForConfirm(challengeID, clientID string) (*Challenge, error) {
	return g.VerifyAndConsume(challengeID, clientID, "", "")
}

// Cancel deletes a pending challenge explicitly.
func (g *Guard) Cancel(challengeID, clientID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	ch, ok := g.challenges[challengeID]
	if !ok || ch.ClientID != clientID {
		return false
	}
	delete(g.challenges, challengeID)
	return true
}

func (g *Guard) pruneLocked(now time.Time) {
	for id, ch := range g.challenges {
		if !now.Before(ch.ExpiresAt) {
			delete(g.challenges, id)
		}
	}
}
