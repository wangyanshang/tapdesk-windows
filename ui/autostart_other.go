//go:build !windows

package ui

import "sync"

var (
	autoStartMu      sync.Mutex
	autoStartEnabled bool
)

func IsStartAtLoginEnabled() bool {
	autoStartMu.Lock()
	defer autoStartMu.Unlock()
	return autoStartEnabled
}

func SetStartAtLogin(enabled bool) error {
	autoStartMu.Lock()
	autoStartEnabled = enabled
	autoStartMu.Unlock()
	return nil
}
