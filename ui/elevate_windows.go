//go:build windows

package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var procShellExecuteW = modShell32UI.NewProc("ShellExecuteW")

const swShowNormal = 1

// RestartAsAdministrator triggers a user-approved UAC launch via ShellExecuteW("runas").
// If UAC is declined or fails (return value <= 32), an error is returned and the caller MUST keep running.
// Only when nil is returned should the caller gracefully shut down so the elevated child can take over ports.
func RestartAsAdministrator(ownerHWND uintptr, waitPID int) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	cwd := filepath.Dir(exePath)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	verb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	paramsStr := ""
	if waitPID > 0 {
		paramsStr = fmt.Sprintf("--wait-pid %d", waitPID)
	}
	paramsPtr, err := syscall.UTF16PtrFromString(paramsStr)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(cwd)
	if err != nil {
		return err
	}

	ret, _, callErr := procShellExecuteW.Call(
		ownerHWND,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(paramsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		swShowNormal,
	)
	if ret <= 32 {
		return fmt.Errorf("ShellExecuteW(runas) declined or failed: code=%d err=%v", ret, callErr)
	}
	return nil
}
