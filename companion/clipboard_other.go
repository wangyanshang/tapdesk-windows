//go:build !windows

package companion

import "sync"

// MemoryClipboardBackend is an in-memory clipboard backend for non-Windows tests.
type MemoryClipboardBackend struct {
	mu      sync.Mutex
	seq     int
	text    string
	hasText bool
	pngData []byte
}

func NewPlatformClipboardBackend() ClipboardBackend {
	return &MemoryClipboardBackend{}
}

func (m *MemoryClipboardBackend) SequenceNumber() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq
}

func (m *MemoryClipboardBackend) ReadText() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.text, m.hasText
}

func (m *MemoryClipboardBackend) WriteText(text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.text = text
	m.hasText = true
	m.pngData = nil
	m.seq++
	return nil
}

func (m *MemoryClipboardBackend) ReadImagePNG() ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pngData) == 0 {
		return nil, false
	}
	out := make([]byte, len(m.pngData))
	copy(out, m.pngData)
	return out, true
}

func (m *MemoryClipboardBackend) WriteImagePNG(pngData []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pngData = append([]byte(nil), pngData...)
	m.text = ""
	m.hasText = false
	m.seq++
	return nil
}
