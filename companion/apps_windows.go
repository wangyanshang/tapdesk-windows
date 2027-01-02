//go:build windows

package companion

import (
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modUser32Apps    = syscall.NewLazyDLL("user32.dll")
	modKernel32Apps  = syscall.NewLazyDLL("kernel32.dll")
	modDwmapi        = syscall.NewLazyDLL("dwmapi.dll")

	procEnumWindows              = modUser32Apps.NewProc("EnumWindows")
	procIsWindowVisible          = modUser32Apps.NewProc("IsWindowVisible")
	procIsIconic                 = modUser32Apps.NewProc("IsIconic")
	procGetWindowTextLengthW     = modUser32Apps.NewProc("GetWindowTextLengthW")
	procGetWindowTextW           = modUser32Apps.NewProc("GetWindowTextW")
	procGetWindowLongPtrW        = modUser32Apps.NewProc("GetWindowLongPtrW")
	procGetWindowThreadProcessId = modUser32Apps.NewProc("GetWindowThreadProcessId")
	procGetForegroundWindow      = modUser32Apps.NewProc("GetForegroundWindow")
	procSetForegroundWindow      = modUser32Apps.NewProc("SetForegroundWindow")
	procBringWindowToTop         = modUser32Apps.NewProc("BringWindowToTop")
	procShowWindow               = modUser32Apps.NewProc("ShowWindow")
	procAttachThreadInput        = modUser32Apps.NewProc("AttachThreadInput")
	procGetWindow                = modUser32Apps.NewProc("GetWindow")
	procGetAncestor              = modUser32Apps.NewProc("GetAncestor")
	procGetWindowRect            = modUser32Apps.NewProc("GetWindowRect")
	procGetSystemMetricsApps     = modUser32Apps.NewProc("GetSystemMetrics")

	procOpenProcess              = modKernel32Apps.NewProc("OpenProcess")
	procCloseHandleApps          = modKernel32Apps.NewProc("CloseHandle")
	procQueryFullProcessImageW   = modKernel32Apps.NewProc("QueryFullProcessImageNameW")
	procGetCurrentThreadId       = modKernel32Apps.NewProc("GetCurrentThreadId")

	procDwmGetWindowAttribute = modDwmapi.NewProc("DwmGetWindowAttribute")
)

const (
	gwlExStyle              = ^uintptr(19) // -20
	wsExToolWindow          = 0x00000080
	gwOwner                 = 4
	gaRootOwner             = 3
	swRestore               = 9
	processQueryLimitedInfo = 0x1000
	dwmwaCloaked            = 14
	smXVirtualScreen        = 76
	smYVirtualScreen        = 77
	smCXVirtualScreen       = 78
	smCYVirtualScreen       = 79
)

type win32Rect struct {
	Left, Top, Right, Bottom int32
}

type winWindowEntry struct {
	hwnd     uintptr
	pid      int32
	exeName  string
	title    string
	isActive bool
	isHidden bool
}

// Win32AppSwitcher enumerates visible user-mode top-level windows and activates them safely.
type Win32AppSwitcher struct{}

func NewPlatformAppSwitcher() AppSwitcher {
	return &Win32AppSwitcher{}
}

func (w *Win32AppSwitcher) ListApps() []RunningAppInfo {
	entries := enumerateTopWindows()
	seenPID := make(map[int32]bool)
	apps := make([]RunningAppInfo, 0, len(entries))
	for _, e := range entries {
		if seenPID[e.pid] {
			continue
		}
		seenPID[e.pid] = true
		bundle := e.exeName
		if bundle == "" {
			bundle = "windows.app"
		}
		display := e.title
		if display == "" {
			display = bundle
		}
		apps = append(apps, RunningAppInfo{
			PID:      e.pid,
			BundleID: bundle,
			Name:     display,
			IsActive: e.isActive,
			IsHidden: e.isHidden,
		})
	}
	sortRunningApps(apps)
	return apps
}

func (w *Win32AppSwitcher) ActivateApp(bundleID string, pid int32) ([]RunningAppInfo, error) {
	entries := enumerateTopWindows()
	var target *winWindowEntry
	for i := range entries {
		e := &entries[i]
		if pid > 0 && e.pid == pid {
			target = e
			break
		}
	}
	if target == nil && bundleID != "" {
		lower := strings.ToLower(bundleID)
		for i := range entries {
			e := &entries[i]
			if strings.ToLower(e.exeName) == lower {
				target = e
				break
			}
		}
	}
	if target == nil {
		return nil, errors.New("apps: target window not found")
	}

	if _, err := focusWin32Hwnd(target.hwnd); err != nil {
		return nil, err
	}
	return w.ListApps(), nil
}

func (w *Win32AppSwitcher) FocusWindow(windowID uint32, bundleID string, pid int32) (*WindowFocusResult, string, error) {
	trimmedBundle := strings.TrimSpace(bundleID)
	if windowID == 0 && trimmedBundle == "" && pid <= 0 {
		return nil, "INVALID_PARAM", errors.New("At least one of windowId, bundleId, or pid is required for windows.focus.")
	}
	entries := enumerateTopWindows()
	var target *winWindowEntry
	if windowID > 0 {
		for i := range entries {
			if uint32(entries[i].hwnd) == windowID {
				target = &entries[i]
				break
			}
		}
	}
	if target == nil && pid > 0 {
		for i := range entries {
			if entries[i].pid == pid {
				target = &entries[i]
				break
			}
		}
	}
	if target == nil && trimmedBundle != "" {
		lower := strings.ToLower(trimmedBundle)
		lowerNoExe := strings.TrimSuffix(lower, ".exe")
		for i := range entries {
			e := &entries[i]
			exeLower := strings.ToLower(e.exeName)
			if exeLower == lower ||
				strings.TrimSuffix(exeLower, ".exe") == lowerNoExe ||
				strings.EqualFold(e.title, trimmedBundle) ||
				strings.Contains(strings.ToLower(e.title), lowerNoExe) {
				target = e
				break
			}
		}
	}
	if target == nil {
		return nil, "WINDOW_NOT_FOUND", errors.New("Target window not found or application has no visible window.")
	}

	if errCode, err := focusWin32Hwnd(target.hwnd); err != nil {
		return nil, errCode, err
	}

	var wr win32Rect
	procGetWindowRect.Call(target.hwnd, uintptr(unsafe.Pointer(&wr)))
	frame := WindowRect{
		X:      float64(wr.Left),
		Y:      float64(wr.Top),
		Width:  float64(wr.Right - wr.Left),
		Height: float64(wr.Bottom - wr.Top),
	}
	vx, _, _ := procGetSystemMetricsApps.Call(smXVirtualScreen)
	vy, _, _ := procGetSystemMetricsApps.Call(smYVirtualScreen)
	vw, _, _ := procGetSystemMetricsApps.Call(smCXVirtualScreen)
	vh, _, _ := procGetSystemMetricsApps.Call(smCYVirtualScreen)
	display := WindowRect{
		X:      float64(int32(vx)),
		Y:      float64(int32(vy)),
		Width:  float64(int32(vw)),
		Height: float64(int32(vh)),
	}
	if display.Width <= 0 || display.Height <= 0 {
		display = WindowRect{X: 0, Y: 0, Width: 1920, Height: 1080}
	}
	appName := target.exeName
	if appName == "" {
		appName = target.title
	}
	return &WindowFocusResult{
		WindowID:       uint32(target.hwnd),
		AppName:        appName,
		Title:          target.title,
		Frame:          frame,
		DisplayBounds:  display,
		NormalizedRect: NormalizeWindowRect(frame, display),
	}, "", nil
}

func isForegroundMatch(curFG, target uintptr) bool {
	if curFG == 0 || target == 0 {
		return false
	}
	if curFG == target {
		return true
	}
	if procGetAncestor.Find() == nil {
		curRoot, _, _ := procGetAncestor.Call(curFG, gaRootOwner)
		if curRoot == target {
			return true
		}
		targetRoot, _, _ := procGetAncestor.Call(target, gaRootOwner)
		if curRoot != 0 && targetRoot != 0 && curRoot == targetRoot {
			return true
		}
	}
	return false
}

func focusWin32Hwnd(hwnd uintptr) (string, error) {
	fgHwnd, _, _ := procGetForegroundWindow.Call()
	var fgPID uint32
	fgThread, _, _ := procGetWindowThreadProcessId.Call(fgHwnd, uintptr(unsafe.Pointer(&fgPID)))
	fgElevatedBefore := isProcessElevatedByPID(fgPID)
	curThread, _, _ := procGetCurrentThreadId.Call()
	var targetPID uint32
	targetThread, _, _ := procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&targetPID)))

	attachedFG := false
	var attachFGErr error
	if fgThread != 0 && fgThread != curThread {
		r, _, err := procAttachThreadInput.Call(curThread, fgThread, 1)
		attachedFG = r != 0
		if !attachedFG {
			attachFGErr = err
		}
	}
	attachedTarget := false
	if targetThread != 0 && targetThread != curThread && targetThread != fgThread {
		r, _, _ := procAttachThreadInput.Call(curThread, targetThread, 1)
		attachedTarget = r != 0
	}

	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, swRestore)
	}
	procBringWindowToTop.Call(hwnd)
	setFGRet, _, _ := procSetForegroundWindow.Call(hwnd)

	if attachedTarget {
		procAttachThreadInput.Call(curThread, targetThread, 0)
	}
	if attachedFG {
		procAttachThreadInput.Call(curThread, fgThread, 0)
	}

	curFG, _, _ := procGetForegroundWindow.Call()
	if isForegroundMatch(curFG, hwnd) {
		return "", nil
	}
	if setFGRet != 0 {
		for i := 0; i < 3; i++ {
			time.Sleep(15 * time.Millisecond)
			curFG, _, _ = procGetForegroundWindow.Call()
			if isForegroundMatch(curFG, hwnd) {
				return "", nil
			}
		}
	}
	if !IsCurrentProcessElevated() && (fgElevatedBefore || IsForegroundWindowElevated() || errors.Is(attachFGErr, errAccessDeniedUIPI)) {
		return ErrCodeUIPIElevatedForeground, &CodedError{
			Code:    ErrCodeUIPIElevatedForeground,
			Message: "Cannot switch window while an elevated Administrator window holds foreground focus (Windows UIPI). Use Restart as Administrator in TapDesk Windows.",
		}
	}
	return "FOCUS_FAILED", &CodedError{
		Code:    "FOCUS_FAILED",
		Message: "Windows did not switch foreground focus to target window.",
	}
}

var (
	enumWindowsMu  sync.Mutex
	enumWindowsFG  uintptr
	enumWindowsOut []winWindowEntry
	enumWindowsCB  = syscall.NewCallback(enumTopWindowsCallback)
)

func enumTopWindowsCallback(hwnd uintptr, _ uintptr) uintptr {
	vis, _, _ := procIsWindowVisible.Call(hwnd)
	if vis == 0 {
		return 1
	}
	if owner, _, _ := procGetWindow.Call(hwnd, gwOwner); owner != 0 {
		return 1
	}
	exStyle, _, _ := procGetWindowLongPtrW.Call(hwnd, gwlExStyle)
	if exStyle&wsExToolWindow != 0 {
		return 1
	}
	if procDwmGetWindowAttribute.Find() == nil {
		var cloaked uint32
		hr, _, _ := procDwmGetWindowAttribute.Call(hwnd, dwmwaCloaked, uintptr(unsafe.Pointer(&cloaked)), unsafe.Sizeof(cloaked))
		if hr == 0 && cloaked != 0 {
			return 1
		}
	}
	tLen, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if tLen == 0 {
		return 1
	}
	buf := make([]uint16, tLen+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	title := strings.TrimSpace(syscall.UTF16ToString(buf))
	if title == "" {
		return 1
	}

	var pid uint32
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return 1
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	enumWindowsOut = append(enumWindowsOut, winWindowEntry{
		hwnd:     hwnd,
		pid:      int32(pid),
		exeName:  queryProcessExeName(pid),
		title:    title,
		isActive: hwnd == enumWindowsFG,
		isHidden: iconic != 0,
	})
	return 1
}

func enumerateTopWindows() []winWindowEntry {
	enumWindowsMu.Lock()
	defer enumWindowsMu.Unlock()

	enumWindowsFG, _, _ = procGetForegroundWindow.Call()
	enumWindowsOut = enumWindowsOut[:0]
	procEnumWindows.Call(enumWindowsCB, 0)

	out := make([]winWindowEntry, len(enumWindowsOut))
	copy(out, enumWindowsOut)
	enumWindowsOut = nil
	return out
}

func queryProcessExeName(pid uint32) string {
	h, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandleApps.Call(h)
	buf := make([]uint16, 512)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 || size == 0 {
		return ""
	}
	full := syscall.UTF16ToString(buf[:size])
	return filepath.Base(full)
}

func sortRunningApps(apps []RunningAppInfo) {
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].IsActive != apps[j].IsActive {
			return apps[i].IsActive
		}
		if apps[i].IsHidden != apps[j].IsHidden {
			return !apps[i].IsHidden
		}
		li, lj := strings.ToLower(apps[i].Name), strings.ToLower(apps[j].Name)
		if li != lj {
			return li < lj
		}
		return apps[i].PID < apps[j].PID
	})
}
