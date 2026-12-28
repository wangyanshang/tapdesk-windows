//go:build !windows

package capture

// EnablePerMonitorDPIAwareness is a no-op outside Windows.
func EnablePerMonitorDPIAwareness() {}

// NewPlatformCapturer returns a default synthetic capturer on non-Windows platforms.
func NewPlatformCapturer() (Capturer, error) {
	return NewStubCapturer(640, 480), nil
}
