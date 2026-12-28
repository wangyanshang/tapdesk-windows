package companion

import (
	"errors"
	"strings"
	"sync"
)

// StubAppSwitcher is a deterministic in-memory AppSwitcher usable across all OS targets
// (default platform switcher on non-Windows builds and injectable test double on Windows CI).
type StubAppSwitcher struct {
	mu   sync.Mutex
	apps []RunningAppInfo
}

// NewStubAppSwitcher creates a StubAppSwitcher populated with custom fixtures or default synthetic apps.
func NewStubAppSwitcher(apps ...RunningAppInfo) *StubAppSwitcher {
	if len(apps) == 0 {
		apps = []RunningAppInfo{
			{PID: 1001, BundleID: "explorer.exe", Name: "File Explorer", IsActive: true, IsHidden: false},
			{PID: 1002, BundleID: "Code.exe", Name: "Visual Studio Code", IsActive: false, IsHidden: false},
		}
	}
	cp := make([]RunningAppInfo, len(apps))
	copy(cp, apps)
	return &StubAppSwitcher{apps: cp}
}

func (s *StubAppSwitcher) ListApps() []RunningAppInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RunningAppInfo, len(s.apps))
	copy(out, s.apps)
	return out
}

func (s *StubAppSwitcher) ActivateApp(bundleID string, pid int32) ([]RunningAppInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.apps {
		if (pid > 0 && s.apps[i].PID == pid) || (bundleID != "" && strings.EqualFold(s.apps[i].BundleID, bundleID)) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, errors.New("apps: target not found")
	}
	for i := range s.apps {
		s.apps[i].IsActive = (i == idx)
		if i == idx {
			s.apps[i].IsHidden = false
		}
	}
	out := make([]RunningAppInfo, len(s.apps))
	copy(out, s.apps)
	return out, nil
}

func (s *StubAppSwitcher) FocusWindow(windowID uint32, bundleID string, pid int32) (*WindowFocusResult, string, error) {
	trimmedBundle := strings.TrimSpace(bundleID)
	if windowID == 0 && trimmedBundle == "" && pid <= 0 {
		return nil, "INVALID_PARAM", errors.New("At least one of windowId, bundleId, or pid is required for windows.focus.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.apps {
		a := s.apps[i]
		if windowID > 0 && uint32(a.PID) == windowID {
			idx = i
			break
		}
		if pid > 0 && a.PID == pid {
			idx = i
			break
		}
		if trimmedBundle != "" && (strings.EqualFold(a.BundleID, trimmedBundle) || strings.EqualFold(a.Name, trimmedBundle)) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, "WINDOW_NOT_FOUND", errors.New("Target window not found or application has no visible window.")
	}
	for i := range s.apps {
		s.apps[i].IsActive = (i == idx)
		if i == idx {
			s.apps[i].IsHidden = false
		}
	}
	target := s.apps[idx]
	display := WindowRect{X: 0, Y: 0, Width: 1920, Height: 1080}
	frame := WindowRect{X: 160, Y: 90, Width: 1280, Height: 820}
	return &WindowFocusResult{
		WindowID:       uint32(target.PID),
		AppName:        target.Name,
		Title:          target.Name,
		Frame:          frame,
		DisplayBounds:  display,
		NormalizedRect: NormalizeWindowRect(frame, display),
	}, "", nil
}
