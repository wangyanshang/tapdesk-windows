//go:build !windows

package input

// NewPlatformBackend returns a RecordingBackend on non-Windows platforms.
func NewPlatformBackend() Backend {
	return &RecordingBackend{}
}
