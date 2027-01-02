//go:build windows

package main

import (
	"log"
	"os"
	"syscall"
	"time"
)

var (
	modKernel32Main          = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcessMain      = modKernel32Main.NewProc("OpenProcess")
	procWaitForSingleObjMain = modKernel32Main.NewProc("WaitForSingleObject")
	procCloseHandleMain      = modKernel32Main.NewProc("CloseHandle")
)

const synchronizeAccess = 0x00100000

// waitForParentProcess waits up to timeout (capped at 10s) for a positive parent PID
// to exit during user-triggered elevation restart so :5900/:5910 bind cleanly without collision.
func waitForParentProcess(pid int, timeout time.Duration) {
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	hProc, _, _ := procOpenProcessMain.Call(synchronizeAccess, 0, uintptr(pid))
	if hProc == 0 {
		// Parent already exited or handle unavailable.
		return
	}
	defer procCloseHandleMain.Call(hProc)
	ms := uint32(timeout / time.Millisecond)
	res, _, _ := procWaitForSingleObjMain.Call(hProc, uintptr(ms))
	log.Printf("startup: waited for parent pid=%d result=%d", pid, uint32(res))
}
