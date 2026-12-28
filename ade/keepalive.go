package ade

import (
	"sync"
	"time"
)

// KeepaliveStatus describes current anti-sleep keepalive state, matching Mac ade.v1 JSON schema.
type KeepaliveStatus struct {
	Active         bool   `json:"active"`
	ManualEnabled  bool   `json:"manualEnabled"`
	ActiveSessions int    `json:"activeSessions"`
	PID            int    `json:"pid,omitempty"`
	StartedAt      string `json:"startedAt,omitempty"`
	Mode           string `json:"mode"`
}

// KeepaliveBackend abstracts OS-level sleep prevention (Win32 SetThreadExecutionState on Windows).
type KeepaliveBackend interface {
	SetActive(active bool) error
	Close() error
}

// KeepaliveManager engages sleep prevention when manual toggle is on OR activeSessions > 0,
// and cleanly restores ES_CONTINUOUS when idle or on shutdown.
type KeepaliveManager struct {
	mu             sync.Mutex
	backend        KeepaliveBackend
	manual         bool
	activeSessions int
	active         bool
	startedAt      time.Time
}

func NewKeepaliveManager(backend KeepaliveBackend) *KeepaliveManager {
	if backend == nil {
		backend = newPlatformKeepaliveBackend()
	}
	return &KeepaliveManager{backend: backend}
}

func (m *KeepaliveManager) SetManual(enabled bool) (KeepaliveStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.manual = enabled
	err := m.reconcileLocked()
	return m.statusLocked(), err
}

func (m *KeepaliveManager) SetActiveSessions(count int) (KeepaliveStatus, error) {
	if count < 0 {
		count = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activeSessions = count
	err := m.reconcileLocked()
	return m.statusLocked(), err
}

func (m *KeepaliveManager) Status() KeepaliveStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

// Close unconditionally disengages keepalive and releases backend resources.
func (m *KeepaliveManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.manual = false
	m.activeSessions = 0
	m.active = false
	m.startedAt = time.Time{}
	if m.backend != nil {
		return m.backend.Close()
	}
	return nil
}

func (m *KeepaliveManager) reconcileLocked() error {
	want := m.manual || m.activeSessions > 0
	if want == m.active {
		return nil
	}
	if m.backend != nil {
		if err := m.backend.SetActive(want); err != nil {
			return err
		}
	}
	m.active = want
	if want {
		m.startedAt = time.Now().UTC()
	} else {
		m.startedAt = time.Time{}
	}
	return nil
}

func (m *KeepaliveManager) statusLocked() KeepaliveStatus {
	mode := "idle"
	if m.manual && m.activeSessions > 0 {
		mode = "manual+auto"
	} else if m.manual {
		mode = "manual"
	} else if m.activeSessions > 0 {
		mode = "auto"
	}
	st := KeepaliveStatus{
		Active:         m.active,
		ManualEnabled:  m.manual,
		ActiveSessions: m.activeSessions,
		Mode:           mode,
	}
	if !m.startedAt.IsZero() {
		st.StartedAt = m.startedAt.Format(time.RFC3339)
	}
	return st
}
