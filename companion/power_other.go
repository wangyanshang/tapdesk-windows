//go:build !windows

package companion

import "sync"

// StubPowerController is a testable power controller for non-Windows builds.
type StubPowerController struct {
	mu          sync.Mutex
	awakeLocked bool
	LockCount   int
}

func NewPlatformPowerController() PowerController {
	return &StubPowerController{}
}

func (p *StubPowerController) SetAwake(enabled bool) error {
	p.mu.Lock()
	p.awakeLocked = enabled
	p.mu.Unlock()
	return nil
}

func (p *StubPowerController) IsAwakeLocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.awakeLocked
}

func (p *StubPowerController) LockScreen() error {
	p.mu.Lock()
	p.LockCount++
	p.mu.Unlock()
	return nil
}

func (p *StubPowerController) BatteryInfo() (*int, *bool, *bool) {
	return nil, nil, nil
}

func (p *StubPowerController) Close() error {
	return nil
}

func PlatformOSVersion() string {
	return "Windows 11 (Simulated)"
}
