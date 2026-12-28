//go:build windows

package ui

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	modAdvapi32     = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyW = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryVal = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValW  = modAdvapi32.NewProc("RegSetValueExW")
	procRegDelValW  = modAdvapi32.NewProc("RegDeleteValueW")
	procRegCloseKey = modAdvapi32.NewProc("RegCloseKey")
)

const (
	hkeyCurrentUser uintptr = 0x80000001
	keyRead         uintptr = 0x20019
	keySetValue     uintptr = 0x0002
	regSZ           uintptr = 1
	runKeyPath              = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName            = "MacTapWindows"
)

// IsStartAtLoginEnabled checks HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MacTapWindows.
func IsStartAtLoginEnabled() bool {
	subKey, _ := syscall.UTF16PtrFromString(runKeyPath)
	valName, _ := syscall.UTF16PtrFromString(runValueName)
	var hKey uintptr
	r, _, _ := procRegOpenKeyW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKey)), 0, keyRead, uintptr(unsafe.Pointer(&hKey)))
	if r != 0 {
		return false
	}
	defer procRegCloseKey.Call(hKey)
	var typ, cb uint32
	r, _, _ = procRegQueryVal.Call(hKey, uintptr(unsafe.Pointer(valName)), 0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&cb)))
	return r == 0 && cb > 0
}

// SetStartAtLogin writes or deletes the HKCU Run registry entry for this executable.
func SetStartAtLogin(enabled bool) error {
	subKey, _ := syscall.UTF16PtrFromString(runKeyPath)
	valName, _ := syscall.UTF16PtrFromString(runValueName)
	var hKey uintptr
	r, _, _ := procRegOpenKeyW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKey)), 0, keySetValue, uintptr(unsafe.Pointer(&hKey)))
	if r != 0 {
		return fmt.Errorf("RegOpenKeyExW failed: %d", r)
	}
	defer procRegCloseKey.Call(hKey)

	if !enabled {
		procRegDelValW.Call(hKey, uintptr(unsafe.Pointer(valName)))
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := `"` + exe + `" --minimized`
	u16, err := syscall.UTF16FromString(cmd)
	if err != nil {
		return err
	}
	r, _, _ = procRegSetValW.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)*2),
	)
	if r != 0 {
		return fmt.Errorf("RegSetValueExW failed: %d", r)
	}
	return nil
}
