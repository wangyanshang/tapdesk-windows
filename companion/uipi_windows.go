//go:build windows

package companion

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

var (
	modAdvapi32UIPI = syscall.NewLazyDLL("advapi32.dll")
	modKernel32UIPI = syscall.NewLazyDLL("kernel32.dll")
	modUser32UIPI   = syscall.NewLazyDLL("user32.dll")

	procOpenProcessTokenUIPI      = modAdvapi32UIPI.NewProc("OpenProcessToken")
	procGetTokenInformationUIPI   = modAdvapi32UIPI.NewProc("GetTokenInformation")
	procGetSidSubAuthCountUIPI    = modAdvapi32UIPI.NewProc("GetSidSubAuthorityCount")
	procGetSidSubAuthUIPI         = modAdvapi32UIPI.NewProc("GetSidSubAuthority")
	procGetCurrentProcessUIPI     = modKernel32UIPI.NewProc("GetCurrentProcess")
	procOpenProcessUIPI           = modKernel32UIPI.NewProc("OpenProcess")
	procCloseHandleUIPI           = modKernel32UIPI.NewProc("CloseHandle")
	procGetForegroundWindowUIPI   = modUser32UIPI.NewProc("GetForegroundWindow")
	procGetWindowThreadPIDUIPI    = modUser32UIPI.NewProc("GetWindowThreadProcessId")
)

const (
	tokenQueryUIPI                = 0x0008
	tokenElevationClass           = 20
	tokenIntegrityLevelClass      = 25
	securityMandatoryHighRID      = 0x00003000
	processQueryLimitedInfoUIPI   = 0x1000
	errAccessDeniedUIPI           = syscall.Errno(5)
)

var (
	currentElevatedOnce sync.Once
	currentElevatedVal  bool
)

// IsCurrentProcessElevated reports whether the running TapDesk Windows process holds an
// elevated token (TokenElevation != 0) or High/System integrity level (>= SECURITY_MANDATORY_HIGH_RID).
func IsCurrentProcessElevated() bool {
	currentElevatedOnce.Do(func() {
		hProc, _, _ := procGetCurrentProcessUIPI.Call()
		if hProc == 0 {
			return
		}
		currentElevatedVal = isProcessHandleElevated(hProc)
	})
	return currentElevatedVal
}

// IsForegroundWindowElevated reports whether the current foreground window belongs to an
// elevated High/System-IL process (or refuses query with ERROR_ACCESS_DENIED).
func IsForegroundWindowElevated() bool {
	fgHwnd, _, _ := procGetForegroundWindowUIPI.Call()
	if fgHwnd == 0 {
		return false
	}
	var fgPID uint32
	procGetWindowThreadPIDUIPI.Call(fgHwnd, uintptr(unsafe.Pointer(&fgPID)))
	return isProcessElevatedByPID(fgPID)
}

func isProcessElevatedByPID(pid uint32) bool {
	if pid == 0 {
		return false
	}
	if pid == uint32(os.Getpid()) {
		return IsCurrentProcessElevated()
	}
	hProc, _, openErr := procOpenProcessUIPI.Call(processQueryLimitedInfoUIPI, 0, uintptr(pid))
	if hProc == 0 {
		return errors.Is(openErr, errAccessDeniedUIPI)
	}
	defer procCloseHandleUIPI.Call(hProc)
	return isProcessHandleElevated(hProc)
}

func isProcessHandleElevated(hProc uintptr) bool {
	var hToken uintptr
	ok, _, err := procOpenProcessTokenUIPI.Call(hProc, tokenQueryUIPI, uintptr(unsafe.Pointer(&hToken)))
	if ok == 0 || hToken == 0 {
		return errors.Is(err, errAccessDeniedUIPI)
	}
	defer procCloseHandleUIPI.Call(hToken)

	// 1. Check TokenIntegrityLevel >= SECURITY_MANDATORY_HIGH_RID (0x3000).
	var retLen uint32
	procGetTokenInformationUIPI.Call(hToken, tokenIntegrityLevelClass, 0, 0, uintptr(unsafe.Pointer(&retLen)))
	if retLen > 0 && retLen <= 4096 {
		buf := make([]byte, retLen)
		r, _, _ := procGetTokenInformationUIPI.Call(
			hToken,
			tokenIntegrityLevelClass,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if r != 0 && len(buf) >= int(unsafe.Sizeof(uintptr(0))) {
			psid := *(*uintptr)(unsafe.Pointer(&buf[0]))
			if psid != 0 {
				cntPtr, _, _ := procGetSidSubAuthCountUIPI.Call(psid)
				if cntPtr != 0 {
					cnt := *(*uint8)(uintptrToPtr(cntPtr))
					if cnt > 0 {
						ridPtr, _, _ := procGetSidSubAuthUIPI.Call(psid, uintptr(cnt-1))
						if ridPtr != 0 {
							rid := *(*uint32)(uintptrToPtr(ridPtr))
							runtime.KeepAlive(buf)
							if rid >= securityMandatoryHighRID {
								return true
							}
						}
					}
				}
			}
			runtime.KeepAlive(buf)
		}
	}

	// 2. Fallback check: TokenElevation != 0.
	var elev uint32
	var elevLen uint32
	r, _, _ := procGetTokenInformationUIPI.Call(
		hToken,
		tokenElevationClass,
		uintptr(unsafe.Pointer(&elev)),
		unsafe.Sizeof(elev),
		uintptr(unsafe.Pointer(&elevLen)),
	)
	if r != 0 && elev != 0 {
		return true
	}
	return false
}
