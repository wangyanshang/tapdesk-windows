package companion

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	ErrPathTraversalBlocked = errors.New("filetransfer: path traversal or symlink escape blocked")
	ErrFileTooLarge         = errors.New("filetransfer: file exceeds 500 MiB transfer limit")
	ErrTransferBusy         = errors.New("filetransfer: maximum concurrent transfers reached")
	ErrTransferNotFound     = errors.New("filetransfer: pending file not found")
)

const (
	MaxConcurrentFileStreams = 2
	PendingFileTTL           = 10 * time.Minute
)

// PendingFile matches TapDesk Mac Companion PendingMacFile wire schema.
type PendingFile struct {
	TransferID string `json:"transferId"`
	FileName   string `json:"fileName"`
	MimeType   string `json:"mimeType"`
	TotalBytes int64  `json:"totalBytes"`
}

// ReceivedFileRecord records a completed LAN file drop.
type ReceivedFileRecord struct {
	ID         string
	FileName   string
	ByteSize   int64
	FilePath   string
	ReceivedAt time.Time
}

type pendingEntry struct {
	file    PendingFile
	path    string
	addedAt time.Time
}

// ActivePartHandle tracks an in-progress `.mactap.part` file write.
type ActivePartHandle struct {
	TransferID        string
	PartPath          string
	SanitizedFileName string
	File              *os.File
}

// FileTransferService manages LAN file drops into `%USERPROFILE%\Downloads\TapDesk`
// with strict path traversal rejection, symlink containment, and concurrency caps.
type FileTransferService struct {
	mu                sync.Mutex
	downloadsDir      string
	maxConcurrent     int
	activeStreams     int
	pending           []pendingEntry
	recent            []ReceivedFileRecord
	nowFn             func() time.Time
	allowRawRejection bool
}

// DefaultDownloadsDir returns `%USERPROFILE%\Downloads\TapDesk`.
func DefaultDownloadsDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("USERPROFILE")
	}
	if home == "" {
		home = "."
	}
	return filepath.Join(home, "Downloads", "TapDesk")
}

func NewFileTransferService(downloadsDir string) *FileTransferService {
	if strings.TrimSpace(downloadsDir) == "" {
		downloadsDir = DefaultDownloadsDir()
	}
	return &FileTransferService{
		downloadsDir:  downloadsDir,
		maxConcurrent: MaxConcurrentFileStreams,
		nowFn:         time.Now,
	}
}

func (s *FileTransferService) DownloadsDir() string {
	return s.downloadsDir
}

func (s *FileTransferService) TryAcquireSlot() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeStreams >= s.maxConcurrent {
		return false
	}
	s.activeStreams++
	return true
}

func (s *FileTransferService) ReleaseSlot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeStreams > 0 {
		s.activeStreams--
	}
}

// IsUnsafeRawFileName detects explicit path traversal attempts (`..`, `/`, `\`, NUL, drive letters, colon ADS).
func IsUnsafeRawFileName(raw string) bool {
	if raw == "" {
		return true
	}
	if strings.ContainsRune(raw, 0) {
		return true
	}
	if strings.Contains(raw, "/") || strings.Contains(raw, `\`) || strings.Contains(raw, "..") {
		return true
	}
	if strings.Contains(raw, ":") {
		return true
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return true
	}
	return false
}

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// SanitizeFileName strictly validates & sanitizes an incoming filename.
// Rejects path traversal attempts (/, \, .., :, NUL) with ErrPathTraversalBlocked.
func SanitizeFileName(raw string) (string, error) {
	if IsUnsafeRawFileName(raw) {
		return "", ErrPathTraversalBlocked
	}
	var b strings.Builder
	for _, r := range raw {
		if r <= 0x1F || r == 0x7F {
			continue
		}
		if strings.ContainsRune(`<>:"/\|?*`, r) {
			continue
		}
		b.WriteRune(r)
	}
	name := strings.TrimSpace(b.String())
	for strings.HasPrefix(name, ".") {
		name = strings.TrimPrefix(name, ".")
	}
	name = strings.TrimRight(name, " .")
	if name == "" || name == "." || name == ".." {
		return "", ErrPathTraversalBlocked
	}
	stem := strings.ToUpper(strings.TrimSuffix(name, filepath.Ext(name)))
	if _, reserved := windowsReservedNames[stem]; reserved {
		name = "_" + name
	}
	name = truncateUTF8PreservingExt(name, 200)
	return name, nil
}

func truncateUTF8PreservingExt(name string, maxBytes int) string {
	if len(name) <= maxBytes {
		return name
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if ext != "" && len(ext) < maxBytes-4 {
		budget := maxBytes - len(ext)
		cut := cutUTF8(stem, budget)
		if cut == "" {
			cut = "tapdesk-file"
		}
		return cut + ext
	}
	cut := cutUTF8(name, maxBytes)
	if cut == "" {
		return "tapdesk-file"
	}
	return cut
}

func cutUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for i := range s {
		_, size := utf8.DecodeRuneInString(s[i:])
		if i+size > maxBytes {
			break
		}
		n = i + size
	}
	return strings.TrimSpace(s[:n])
}

func sanitizeTransferID(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() >= 64 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return fmt.Sprintf("tx-%d", time.Now().UnixNano())
	}
	return b.String()
}

func (s *FileTransferService) ensureBaseDir() (string, error) {
	if err := os.MkdirAll(s.downloadsDir, 0o755); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(s.downloadsDir)
	if err != nil {
		return filepath.Clean(s.downloadsDir), nil
	}
	return filepath.Clean(resolved), nil
}

// ValidateContainment ensures candidatePath stays strictly inside downloadsDir and is not a symlink.
func (s *FileTransferService) ValidateContainment(candidatePath string) (string, error) {
	base, err := s.ensureBaseDir()
	if err != nil {
		return "", err
	}
	cleanCand := filepath.Clean(candidatePath)
	if fi, lerr := os.Lstat(cleanCand); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", ErrPathTraversalBlocked
		}
	}
	parent := filepath.Dir(cleanCand)
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", ErrPathTraversalBlocked
	}
	if filepath.Clean(resolvedParent) != base {
		return "", ErrPathTraversalBlocked
	}
	rel, err := filepath.Rel(base, cleanCand)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || strings.ContainsRune(rel, filepath.Separator) {
		return "", ErrPathTraversalBlocked
	}
	return filepath.Join(base, rel), nil
}

// PrepareIncomingPart creates `.<safeTransferId>.mactap.part` after strict filename & containment checks.
func (s *FileTransferService) PrepareIncomingPart(transferID, rawFileName string) (*ActivePartHandle, error) {
	safeName, err := SanitizeFileName(rawFileName)
	if err != nil {
		return nil, err
	}
	base, err := s.ensureBaseDir()
	if err != nil {
		return nil, err
	}
	partName := "." + sanitizeTransferID(transferID) + ".mactap.part"
	partPath, err := s.ValidateContainment(filepath.Join(base, partName))
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	return &ActivePartHandle{
		TransferID:        transferID,
		PartPath:          partPath,
		SanitizedFileName: safeName,
		File:              f,
	}, nil
}

func (s *FileTransferService) CleanupPart(h *ActivePartHandle) {
	if h == nil {
		return
	}
	if h.File != nil {
		_ = h.File.Close()
		h.File = nil
	}
	_ = os.Remove(h.PartPath)
}

// FinalizeIncomingPart syncs, closes, and promotes `.mactap.part` to a unique contained filename.
func (s *FileTransferService) FinalizeIncomingPart(h *ActivePartHandle, byteSize int64) (ReceivedFileRecord, error) {
	if err := h.File.Sync(); err != nil {
		s.CleanupPart(h)
		return ReceivedFileRecord{}, err
	}
	if err := h.File.Close(); err != nil {
		_ = os.Remove(h.PartPath)
		return ReceivedFileRecord{}, err
	}
	h.File = nil

	base, err := s.ensureBaseDir()
	if err != nil {
		_ = os.Remove(h.PartPath)
		return ReceivedFileRecord{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ext := filepath.Ext(h.SanitizedFileName)
	stem := strings.TrimSuffix(h.SanitizedFileName, ext)

	var finalPath, finalName string
	for attempt := 1; attempt <= 9999; attempt++ {
		if attempt == 1 {
			finalName = h.SanitizedFileName
		} else if ext == "" {
			finalName = fmt.Sprintf("%s (%d)", stem, attempt)
		} else {
			finalName = fmt.Sprintf("%s (%d)%s", stem, attempt, ext)
		}
		candPath, cerr := s.ValidateContainment(filepath.Join(base, finalName))
		if cerr != nil {
			_ = os.Remove(h.PartPath)
			return ReceivedFileRecord{}, cerr
		}
		if _, stErr := os.Lstat(candPath); stErr == nil {
			continue
		}
		if rerr := os.Rename(h.PartPath, candPath); rerr != nil {
			_ = os.Remove(h.PartPath)
			return ReceivedFileRecord{}, rerr
		}
		finalPath = candPath
		break
	}
	if finalPath == "" {
		_ = os.Remove(h.PartPath)
		return ReceivedFileRecord{}, errors.New("filetransfer: exhausted unique filename slots")
	}

	rec := ReceivedFileRecord{
		ID:         h.TransferID,
		FileName:   finalName,
		ByteSize:   byteSize,
		FilePath:   finalPath,
		ReceivedAt: s.nowFn(),
	}
	s.recent = append([]ReceivedFileRecord{rec}, s.recent...)
	if len(s.recent) > 5 {
		s.recent = s.recent[:5]
	}
	return rec, nil
}

func (s *FileTransferService) ListPendingFiles() []PendingFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prunePendingLocked(s.nowFn())
	out := make([]PendingFile, len(s.pending))
	for i, e := range s.pending {
		out[i] = e.file
	}
	return out
}

func (s *FileTransferService) AddPendingFile(filePath, transferID, mimeType string) (PendingFile, error) {
	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() {
		return PendingFile{}, ErrTransferNotFound
	}
	if info.Size() > MaxLANFileBytes {
		return PendingFile{}, ErrFileTooLarge
	}
	safeName, err := SanitizeFileName(filepath.Base(filePath))
	if err != nil {
		return PendingFile{}, err
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	pf := PendingFile{
		TransferID: transferID,
		FileName:   safeName,
		MimeType:   mimeType,
		TotalBytes: info.Size(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	s.prunePendingLocked(now)
	s.pending = append([]pendingEntry{{file: pf, path: filePath, addedAt: now}}, s.pending...)
	return pf, nil
}

func (s *FileTransferService) ResolvePendingFile(transferID string) (PendingFile, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prunePendingLocked(s.nowFn())
	for _, e := range s.pending {
		if e.file.TransferID == transferID {
			return e.file, e.path, true
		}
	}
	return PendingFile{}, "", false
}

func (s *FileTransferService) DismissPendingFile(transferID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prunePendingLocked(s.nowFn())
	dst := s.pending[:0]
	removed := false
	for _, e := range s.pending {
		if e.file.TransferID == transferID {
			removed = true
			continue
		}
		dst = append(dst, e)
	}
	s.pending = dst
	return removed
}

func (s *FileTransferService) prunePendingLocked(now time.Time) {
	dst := s.pending[:0]
	for _, e := range s.pending {
		if now.Sub(e.addedAt) > PendingFileTTL {
			continue
		}
		if _, err := os.Stat(e.path); err != nil {
			continue
		}
		dst = append(dst, e)
	}
	s.pending = dst
}
