package companion

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image/png"
	"strings"
	"sync"
	"time"
)

const (
	ClipboardKindText  = "text"
	ClipboardKindImage = "image"
	ClipboardKindEmpty = "empty"
)

var (
	ErrClipboardWriteFailed  = errors.New("clipboard: failed to write system clipboard")
	ErrClipboardInvalidImage = errors.New("clipboard: invalid PNG image data")
	ErrClipboardImageTooBig  = errors.New("clipboard: image exceeds 10 MiB limit")
	ErrClipboardNoImage      = errors.New("clipboard: no image available")
)

// ClipboardMetadata matches TapDesk Mac Companion ClipboardMetadataSnapshot.
type ClipboardMetadata struct {
	MacChangeCount int
	ClipKind       string
	ClipHash       string
	MimeType       string
	ByteSize       int
	OriginDeviceID string
}

type ClipboardWriteResult struct {
	Skipped        bool
	ClipHash       string
	MacChangeCount int
	ByteSize       int
}

type ClipboardTextSnapshot struct {
	Meta ClipboardMetadata
	Text string
}

type ClipboardImageSnapshot struct {
	Meta    ClipboardMetadata
	PNGData []byte
}

// ClipboardBackend abstracts OS clipboard operations (Win32 OpenClipboard on Windows, memory on tests).
type ClipboardBackend interface {
	SequenceNumber() int
	ReadText() (string, bool)
	WriteText(text string) error
	ReadImagePNG() ([]byte, bool)
	WriteImagePNG(pngData []byte) error
}

// SetClipboardOwnerHWND associates an owner window handle with backends that support it
// (Win32 OpenClipboard(hwnd) avoids undefined clipboard ownership when a GUI window exists).
func SetClipboardOwnerHWND(backend ClipboardBackend, hwnd uintptr) {
	if backend == nil {
		return
	}
	if ob, ok := backend.(interface{ SetOwnerHWND(uintptr) }); ok {
		ob.SetOwnerHWND(hwnd)
	}
}

// ComputeClipHash computes lowercase_hex(SHA256(UTF8(kind + ":") || bytes)) matching TapDesk Mac Companion 2.3.0.
func ComputeClipHash(kind string, data []byte) string {
	h := sha256.New()
	h.Write([]byte(kind + ":"))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

type hashRingEntry struct {
	hash     string
	originID string
	at       time.Time
}

// RecentClipboardHashRing deduplicates bidirectional clipboard updates (capacity 32, TTL 60s).
type RecentClipboardHashRing struct {
	mu       sync.Mutex
	capacity int
	ttl      time.Duration
	entries  []hashRingEntry
	nowFn    func() time.Time
}

func NewRecentClipboardHashRing() *RecentClipboardHashRing {
	return &RecentClipboardHashRing{
		capacity: 32,
		ttl:      60 * time.Second,
		nowFn:    time.Now,
	}
}

func (r *RecentClipboardHashRing) Record(hash, originID string) {
	norm := strings.ToLower(strings.TrimSpace(hash))
	if norm == "" {
		return
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	dst := r.entries[:0]
	for _, e := range r.entries {
		if e.hash != norm {
			dst = append(dst, e)
		}
	}
	r.entries = append(dst, hashRingEntry{hash: norm, originID: originID, at: now})
	if len(r.entries) > r.capacity {
		r.entries = r.entries[len(r.entries)-r.capacity:]
	}
}

func (r *RecentClipboardHashRing) Contains(hash string) bool {
	norm := strings.ToLower(strings.TrimSpace(hash))
	if norm == "" {
		return false
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	for _, e := range r.entries {
		if e.hash == norm {
			return true
		}
	}
	return false
}

func (r *RecentClipboardHashRing) ShouldSkip(hash, originID, selfID string) bool {
	if originID != "" && selfID != "" && originID == selfID {
		return true
	}
	return r.Contains(hash)
}

func (r *RecentClipboardHashRing) pruneLocked(now time.Time) {
	dst := r.entries[:0]
	for _, e := range r.entries {
		if now.Sub(e.at) <= r.ttl {
			dst = append(dst, e)
		}
	}
	r.entries = dst
}

// ClipboardService implements clipboard.v2 with anti-echo loop protection.
type ClipboardService struct {
	mu                  sync.Mutex
	backend             ClipboardBackend
	ring                *RecentClipboardHashRing
	selfDeviceID        string
	lastRemoteChangeSeq int
	lastRemoteOriginID  string
}

func NewClipboardService(backend ClipboardBackend, selfDeviceID string) *ClipboardService {
	if backend == nil {
		backend = NewPlatformClipboardBackend()
	}
	return &ClipboardService{
		backend:             backend,
		ring:                NewRecentClipboardHashRing(),
		selfDeviceID:        selfDeviceID,
		lastRemoteChangeSeq: -1,
	}
}

func (c *ClipboardService) WriteRemoteText(text, clipHash, originDeviceID string) (ClipboardWriteResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	raw := []byte(text)
	computed := ComputeClipHash(ClipboardKindText, raw)
	effective := strings.ToLower(strings.TrimSpace(clipHash))
	if effective == "" {
		effective = computed
	}

	if c.ring.ShouldSkip(computed, originDeviceID, c.selfDeviceID) ||
		(effective != computed && c.ring.Contains(effective)) {
		return ClipboardWriteResult{
			Skipped:        true,
			ClipHash:       computed,
			MacChangeCount: c.backend.SequenceNumber(),
			ByteSize:       len(raw),
		}, nil
	}

	c.ring.Record(computed, originDeviceID)
	if effective != computed {
		c.ring.Record(effective, originDeviceID)
	}

	if err := c.backend.WriteText(text); err != nil {
		return ClipboardWriteResult{}, err
	}
	seq := c.backend.SequenceNumber()
	c.lastRemoteChangeSeq = seq
	c.lastRemoteOriginID = originDeviceID
	return ClipboardWriteResult{
		Skipped:        false,
		ClipHash:       computed,
		MacChangeCount: seq,
		ByteSize:       len(raw),
	}, nil
}

func (c *ClipboardService) WriteRemoteImagePNG(pngData []byte, clipHash, originDeviceID string) (ClipboardWriteResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(pngData) == 0 {
		return ClipboardWriteResult{}, ErrClipboardInvalidImage
	}
	if len(pngData) > MaxClipboardImageBytes {
		return ClipboardWriteResult{}, ErrClipboardImageTooBig
	}
	if _, err := png.DecodeConfig(bytes.NewReader(pngData)); err != nil {
		return ClipboardWriteResult{}, ErrClipboardInvalidImage
	}

	computed := ComputeClipHash(ClipboardKindImage, pngData)
	effective := strings.ToLower(strings.TrimSpace(clipHash))
	if effective == "" {
		effective = computed
	}
	if c.ring.ShouldSkip(computed, originDeviceID, c.selfDeviceID) ||
		(effective != computed && c.ring.Contains(effective)) {
		return ClipboardWriteResult{
			Skipped:        true,
			ClipHash:       computed,
			MacChangeCount: c.backend.SequenceNumber(),
			ByteSize:       len(pngData),
		}, nil
	}

	c.ring.Record(computed, originDeviceID)
	if effective != computed {
		c.ring.Record(effective, originDeviceID)
	}
	if err := c.backend.WriteImagePNG(pngData); err != nil {
		return ClipboardWriteResult{}, err
	}
	seq := c.backend.SequenceNumber()
	c.lastRemoteChangeSeq = seq
	c.lastRemoteOriginID = originDeviceID
	return ClipboardWriteResult{
		Skipped:        false,
		ClipHash:       computed,
		MacChangeCount: seq,
		ByteSize:       len(pngData),
	}, nil
}

func (c *ClipboardService) ReadMetadata() ClipboardMetadata {
	return c.ReadTextSnapshot().Meta
}

func (c *ClipboardService) ReadTextSnapshot() ClipboardTextSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	seq := c.backend.SequenceNumber()
	origin := c.selfDeviceID
	if seq == c.lastRemoteChangeSeq {
		origin = c.lastRemoteOriginID
	}

	if text, ok := c.backend.ReadText(); ok && text != "" {
		raw := []byte(text)
		return ClipboardTextSnapshot{
			Meta: ClipboardMetadata{
				MacChangeCount: seq,
				ClipKind:       ClipboardKindText,
				ClipHash:       ComputeClipHash(ClipboardKindText, raw),
				MimeType:       "text/plain; charset=utf-8",
				ByteSize:       len(raw),
				OriginDeviceID: origin,
			},
			Text: text,
		}
	}
	if pngBytes, ok := c.backend.ReadImagePNG(); ok && len(pngBytes) > 0 {
		return ClipboardTextSnapshot{
			Meta: ClipboardMetadata{
				MacChangeCount: seq,
				ClipKind:       ClipboardKindImage,
				ClipHash:       ComputeClipHash(ClipboardKindImage, pngBytes),
				MimeType:       "image/png",
				ByteSize:       len(pngBytes),
				OriginDeviceID: origin,
			},
		}
	}
	return ClipboardTextSnapshot{
		Meta: ClipboardMetadata{
			MacChangeCount: seq,
			ClipKind:       ClipboardKindEmpty,
		},
	}
}

func (c *ClipboardService) ReadImagePNG() (ClipboardImageSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	seq := c.backend.SequenceNumber()
	origin := c.selfDeviceID
	if seq == c.lastRemoteChangeSeq {
		origin = c.lastRemoteOriginID
	}
	pngBytes, ok := c.backend.ReadImagePNG()
	if !ok || len(pngBytes) == 0 {
		return ClipboardImageSnapshot{}, ErrClipboardNoImage
	}
	if len(pngBytes) > MaxClipboardImageBytes {
		return ClipboardImageSnapshot{}, ErrClipboardImageTooBig
	}
	return ClipboardImageSnapshot{
		Meta: ClipboardMetadata{
			MacChangeCount: seq,
			ClipKind:       ClipboardKindImage,
			ClipHash:       ComputeClipHash(ClipboardKindImage, pngBytes),
			MimeType:       "image/png",
			ByteSize:       len(pngBytes),
			OriginDeviceID: origin,
		},
		PNGData: pngBytes,
	}, nil
}
