//go:build !windows

package companion

func NewPlatformClipboardBackend() ClipboardBackend {
	return NewMemoryClipboardBackend()
}
