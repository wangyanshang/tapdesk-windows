//go:build !windows

package ui

import "errors"

// RestartAsAdministrator is only supported on Windows.
func RestartAsAdministrator(_ uintptr, _ int) error {
	return errors.New("elevation is only supported on Windows")
}
