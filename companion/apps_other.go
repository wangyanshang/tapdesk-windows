//go:build !windows

package companion

func NewPlatformAppSwitcher() AppSwitcher {
	return NewStubAppSwitcher()
}
