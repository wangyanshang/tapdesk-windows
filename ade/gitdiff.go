package ade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultMaxDiffBytes = 48 * 1024
	MaxAllowedDiffBytes = 128 * 1024
	DefaultGitTimeout   = 8 * time.Second
)

// GitFileStatus represents a single modified/untracked file from git status.
type GitFileStatus struct {
	Path      string `json:"path"`
	IndexCode string `json:"indexCode"`
	WorkCode  string `json:"workCode"`
	Status    string `json:"status"`
}

// GitStatusResult summarizes repository git status (Files is always non-nil -> JSON "files":[]).
type GitStatusResult struct {
	Workdir   string          `json:"workdir"`
	IsGitRepo bool            `json:"isGitRepo"`
	Branch    string          `json:"branch"`
	Clean     bool            `json:"clean"`
	Files     []GitFileStatus `json:"files"`
	Error     string          `json:"error,omitempty"`
}

// GitDiffResult contains a bounded unified diff string for a workdir or single relative file.
type GitDiffResult struct {
	Workdir    string           `json:"workdir"`
	File       string           `json:"file,omitempty"`
	Diff       string           `json:"diff"`
	Truncated  bool             `json:"truncated"`
	TotalBytes int              `json:"totalBytes"`
	ShownBytes int              `json:"shownBytes"`
	Status     *GitStatusResult `json:"status,omitempty"`
}

// GitStatus runs `git -C <workdir> status --porcelain=v1 -b`.
func GitStatus(ctx context.Context, workdir string) GitStatusResult {
	res := GitStatusResult{
		Workdir: workdir,
		Files:   make([]GitFileStatus, 0),
	}
	cctx, cancel := context.WithTimeout(ctx, DefaultGitTimeout)
	defer cancel()

	raw, _, err := runGitBounded(cctx, 256*1024, false, "-C", workdir, "status", "--porcelain=v1", "-b")
	if err != nil {
		res.IsGitRepo = false
		res.Error = err.Error()
		return res
	}
	res.IsGitRepo = true
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			branch := strings.TrimPrefix(line, "## ")
			if idx := strings.Index(branch, "..."); idx >= 0 {
				branch = branch[:idx]
			}
			res.Branch = strings.TrimSpace(branch)
			continue
		}
		if len(line) < 4 {
			continue
		}
		x := string(line[0])
		y := string(line[1])
		p := strings.TrimSpace(line[3:])
		if idx := strings.Index(p, " -> "); idx >= 0 {
			p = p[idx+4:]
		}
		res.Files = append(res.Files, GitFileStatus{
			Path:      p,
			IndexCode: x,
			WorkCode:  y,
			Status:    describeGitStatus(x, y),
		})
	}
	res.Clean = len(res.Files) == 0
	return res
}

// GitDiff returns unified diff for the whole repo or a specific relative file path with:
// - traversal (`..`), absolute/drive/UNC, leading `-`, NUL byte, and Windows reserved name blocking
// - EvalSymlinks anti-escape protection (covering symlinks and Windows NTFS junctions)
// - `--` CLI option injection isolation
// - io.LimitReader streaming read capped at 128 KiB
func GitDiff(ctx context.Context, workdir, relFile string, maxBytes int) (GitDiffResult, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDiffBytes
	}
	if maxBytes > MaxAllowedDiffBytes {
		maxBytes = MaxAllowedDiffBytes
	}
	out := GitDiffResult{Workdir: workdir, File: relFile}

	resolvedWorkdir, err := filepath.EvalSymlinks(workdir)
	if err != nil {
		return out, fmt.Errorf("invalid workdir: %w", err)
	}
	resolvedWorkdir = filepath.Clean(resolvedWorkdir)

	var resolvedTarget string
	if relFile != "" {
		if err := validateRelativeGitPath(relFile); err != nil {
			return out, err
		}
		normRel := filepath.FromSlash(strings.ReplaceAll(relFile, `\`, "/"))
		clean := filepath.Clean(normRel)
		if filepath.IsAbs(clean) || clean == "." || clean == ".." ||
			strings.HasPrefix(clean, ".."+string(filepath.Separator)) ||
			strings.HasPrefix(clean, "-") {
			return out, errors.New("invalid relative file path")
		}
		relFile = filepath.ToSlash(clean)
		out.File = relFile

		absCandidate := filepath.Join(resolvedWorkdir, clean)
		ancestor, err := resolveNearestExistingAncestor(filepath.Dir(absCandidate), resolvedWorkdir)
		if err != nil {
			return out, fmt.Errorf("invalid target parent path: %w", err)
		}
		if !pathWithinDir(ancestor, resolvedWorkdir) {
			return out, errors.New("symlink escape blocked: parent outside workdir")
		}
		if targetRes, err := filepath.EvalSymlinks(absCandidate); err == nil {
			if !pathWithinDir(targetRes, resolvedWorkdir) {
				return out, errors.New("symlink escape blocked: target outside workdir")
			}
			resolvedTarget = targetRes
		} else if !errors.Is(err, os.ErrNotExist) {
			return out, fmt.Errorf("invalid target path: %w", err)
		}
	}

	cctx, cancel := context.WithTimeout(ctx, DefaultGitTimeout)
	defer cancel()

	readLimit := int64(maxBytes) + 1
	args := []string{"-C", resolvedWorkdir, "diff", "--no-color", "HEAD"}
	if relFile != "" {
		args = append(args, "--", relFile)
	}
	raw, hitLimit, err := runGitBounded(cctx, readLimit, false, args...)
	if err != nil {
		fallback := []string{"-C", resolvedWorkdir, "diff", "--no-color"}
		if relFile != "" {
			fallback = append(fallback, "--", relFile)
		}
		raw, hitLimit, err = runGitBounded(cctx, readLimit, false, fallback...)
		if err != nil {
			return out, err
		}
	}

	if len(raw) == 0 && relFile != "" && resolvedTarget != "" {
		noIdx, noIdxLimit, _ := runGitBounded(cctx, readLimit, true, "-C", resolvedWorkdir, "diff", "--no-color", "--no-index", "--", os.DevNull, resolvedTarget)
		if len(noIdx) > 0 {
			raw = noIdx
			hitLimit = noIdxLimit
		}
	}

	if hitLimit || len(raw) > maxBytes {
		cut := raw
		if len(cut) > maxBytes {
			cut = cut[:maxBytes]
		}
		if nl := bytes.LastIndexByte(cut, '\n'); nl > maxBytes/2 {
			cut = cut[:nl+1]
		}
		out.Truncated = true
		out.TotalBytes = len(raw)
		out.ShownBytes = len(cut)
		out.Diff = string(cut) + fmt.Sprintf("\n... [Diff truncated: showing first %d bytes (limit %d bytes)] ...\n", out.ShownBytes, maxBytes)
		return out, nil
	}

	out.TotalBytes = len(raw)
	out.ShownBytes = len(raw)
	out.Diff = string(raw)
	return out, nil
}

func validateRelativeGitPath(raw string) error {
	if strings.ContainsRune(raw, 0) {
		return errors.New("invalid relative file path: NUL byte")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("invalid relative file path: empty")
	}
	if strings.HasPrefix(trimmed, "-") {
		return errors.New("invalid relative file path: leading dash rejected")
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return errors.New("invalid relative file path: absolute or UNC path rejected")
	}
	// Reject any ':' (blocks both Windows drive prefixes like C:\foo and NTFS ADS like CON:stream / foo.txt:ads)
	if strings.ContainsRune(trimmed, ':') {
		return errors.New("invalid relative file path: colon/ADS/drive prefix rejected")
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return errors.New("invalid relative file path: traversal rejected")
		}
		if IsWindowsReservedName(seg) {
			return errors.New("invalid relative file path: Windows reserved device name rejected")
		}
	}
	return nil
}

// resolveNearestExistingAncestor walks up from dir until an existing directory is found (stopping at workdir),
// then resolves symlinks/junctions so deleted tracked directories still allow `git diff HEAD -- deleted_dir/file.go`
// while still blocking any symlink escape along existing ancestor components.
func resolveNearestExistingAncestor(dir, resolvedWorkdir string) (string, error) {
	cur := filepath.Clean(dir)
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Clean(r), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if pathEqual(cur, resolvedWorkdir) {
			return resolvedWorkdir, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", os.ErrNotExist
		}
		cur = parent
	}
}

func runGitBounded(ctx context.Context, limitBytes int64, allowExit1 bool, args ...string) ([]byte, bool, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	configureHiddenCmd(cmd)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, err
	}

	data, readErr := io.ReadAll(io.LimitReader(stdoutPipe, limitBytes))
	hitLimit := int64(len(data)) >= limitBytes
	if hitLimit {
		_ = stdoutPipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	waitErr := cmd.Wait()
	if readErr != nil && !hitLimit {
		return nil, false, readErr
	}
	if hitLimit {
		return data, true, nil
	}
	if waitErr != nil {
		if allowExit1 {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 1 {
				return data, false, nil
			}
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return nil, false, errors.New(msg)
	}
	return data, false, nil
}

func describeGitStatus(x, y string) string {
	if x == "?" && y == "?" {
		return "untracked"
	}
	if x == "A" || y == "A" {
		return "added"
	}
	if x == "D" || y == "D" {
		return "deleted"
	}
	if x == "R" || y == "R" {
		return "renamed"
	}
	if x == "U" || y == "U" {
		return "conflict"
	}
	return "modified"
}
