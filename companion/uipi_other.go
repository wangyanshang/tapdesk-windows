//go:build !windows

package companion

// IsCurrentProcessElevated returns false on non-Windows platforms.
func IsCurrentProcessElevated() bool {
	return false
}

// IsForegroundWindowElevated returns false on non-Windows platforms.
func IsForegroundWindowElevated() bool {
	return false
}
