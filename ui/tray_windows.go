//go:build windows

package ui

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"mactap-windows/pairing"
	"mactap-windows/storage"
)

var (
	modUser32UI   = syscall.NewLazyDLL("user32.dll")
	modGdi32UI    = syscall.NewLazyDLL("gdi32.dll")
	modShell32UI  = syscall.NewLazyDLL("shell32.dll")
	modKernel32UI = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW         = modUser32UI.NewProc("RegisterClassExW")
	procCreateWindowExW          = modUser32UI.NewProc("CreateWindowExW")
	procDefWindowProcW           = modUser32UI.NewProc("DefWindowProcW")
	procShowWindowUI             = modUser32UI.NewProc("ShowWindow")
	procUpdateWindow             = modUser32UI.NewProc("UpdateWindow")
	procInvalidateRect           = modUser32UI.NewProc("InvalidateRect")
	procIsWindowVisible          = modUser32UI.NewProc("IsWindowVisible")
	procGetClientRect            = modUser32UI.NewProc("GetClientRect")
	procGetWindowRect            = modUser32UI.NewProc("GetWindowRect")
	procAdjustWindowRectExForDpi = modUser32UI.NewProc("AdjustWindowRectExForDpi")
	procAdjustWindowRectEx       = modUser32UI.NewProc("AdjustWindowRectEx")
	procMonitorFromWindow        = modUser32UI.NewProc("MonitorFromWindow")
	procMonitorFromRect          = modUser32UI.NewProc("MonitorFromRect")
	procGetMonitorInfoW          = modUser32UI.NewProc("GetMonitorInfoW")
	procSystemParametersInfoW    = modUser32UI.NewProc("SystemParametersInfoW")
	procGetMessageW              = modUser32UI.NewProc("GetMessageW")
	procTranslateMessage         = modUser32UI.NewProc("TranslateMessage")
	procDispatchMessageW         = modUser32UI.NewProc("DispatchMessageW")
	procPostMessageW             = modUser32UI.NewProc("PostMessageW")
	procPostQuitMessage          = modUser32UI.NewProc("PostQuitMessage")
	procDestroyWindow            = modUser32UI.NewProc("DestroyWindow")
	procSetForegroundWindowUI    = modUser32UI.NewProc("SetForegroundWindow")
	procCreatePopupMenu          = modUser32UI.NewProc("CreatePopupMenu")
	procAppendMenuW              = modUser32UI.NewProc("AppendMenuW")
	procTrackPopupMenu           = modUser32UI.NewProc("TrackPopupMenu")
	procDestroyMenu              = modUser32UI.NewProc("DestroyMenu")
	procGetCursorPos             = modUser32UI.NewProc("GetCursorPos")
	procBeginPaint               = modUser32UI.NewProc("BeginPaint")
	procEndPaint                 = modUser32UI.NewProc("EndPaint")
	procFillRect                 = modUser32UI.NewProc("FillRect")
	procDrawTextW                = modUser32UI.NewProc("DrawTextW")
	procSetWindowTextW           = modUser32UI.NewProc("SetWindowTextW")
	procGetWindowTextW           = modUser32UI.NewProc("GetWindowTextW")
	procGetWindowTextLengthW     = modUser32UI.NewProc("GetWindowTextLengthW")
	procGetDpiForWindow          = modUser32UI.NewProc("GetDpiForWindow")
	procSetTimer                 = modUser32UI.NewProc("SetTimer")
	procKillTimer                = modUser32UI.NewProc("KillTimer")
	procCreateIconIndirect       = modUser32UI.NewProc("CreateIconIndirect")
	procDestroyIcon              = modUser32UI.NewProc("DestroyIcon")
	procLoadCursorW              = modUser32UI.NewProc("LoadCursorW")
	procSendMessageW             = modUser32UI.NewProc("SendMessageW")
	procGetSystemMetricsUI       = modUser32UI.NewProc("GetSystemMetrics")
	procSetWindowPos             = modUser32UI.NewProc("SetWindowPos")
	procEnableWindow             = modUser32UI.NewProc("EnableWindow")

	procCreateSolidBrush       = modGdi32UI.NewProc("CreateSolidBrush")
	procDeleteObjectUI         = modGdi32UI.NewProc("DeleteObject")
	procCreateFontW            = modGdi32UI.NewProc("CreateFontW")
	procSelectObjectUI         = modGdi32UI.NewProc("SelectObject")
	procSetBkMode              = modGdi32UI.NewProc("SetBkMode")
	procSetTextColor           = modGdi32UI.NewProc("SetTextColor")
	procStretchDIBits          = modGdi32UI.NewProc("StretchDIBits")
	procSetStretchBltMode      = modGdi32UI.NewProc("SetStretchBltMode")
	procCreateBitmap           = modGdi32UI.NewProc("CreateBitmap")
	procCreateCompatibleDC     = modGdi32UI.NewProc("CreateCompatibleDC")
	procDeleteDC               = modGdi32UI.NewProc("DeleteDC")
	procCreateCompatibleBitmap = modGdi32UI.NewProc("CreateCompatibleBitmap")
	procBitBlt                 = modGdi32UI.NewProc("BitBlt")
	procRoundRect              = modGdi32UI.NewProc("RoundRect")
	procCreatePen              = modGdi32UI.NewProc("CreatePen")

	procShellNotifyIconW = modShell32UI.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW = modKernel32UI.NewProc("GetModuleHandleW")
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsClipChildren = 0x02000000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsBorder       = 0x00800000
	wsTabStop      = 0x00010000
	wsExClientEdge = 0x00000200
	bsPushButton   = 0x00000000
	esAutoHScroll  = 0x0080
	csHRedraw      = 0x0002
	csVRedraw      = 0x0001

	wmDestroy       = 0x0002
	wmPaint         = 0x000F
	wmClose         = 0x0010
	wmEraseBkgnd    = 0x0014
	wmSetFont       = 0x0030
	wmCommand       = 0x0111
	wmTimer         = 0x0113
	wmLButtonUp     = 0x0202
	wmRButtonUp     = 0x0205
	wmEnterSizeMove = 0x0231
	wmExitSizeMove  = 0x0232
	wmDpiChanged    = 0x02E0
	wmApp           = 0x8000
	wmTrayIcon      = wmApp + 1
	wmRefreshUI     = wmApp + 2
	wmSnapFull      = wmApp + 3
	wmSnapCountdown = wmApp + 4
	wmElevateQuit   = wmApp + 5

	swHide    = 0
	swShow    = 5
	swRestore = 9

	swpNoMove     = 0x0002
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010

	spiGetWorkArea          = 0x0030
	monitorDefaultToNearest = 0x00000002

	colorOnColor = 3
	srccopy      = 0x00CC0020

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002
	nifMsg    = 0x00000001
	nifIcon   = 0x00000002
	nifTip    = 0x00000004

	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfSeparator = 0x00000800
	mfChecked   = 0x00000008
	tpmRightBtn = 0x0002
	tpmBottom   = 0x0020

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtRight       = 0x00000002
	dtVCenter     = 0x00000004
	dtWordBreak   = 0x00000010
	dtSingleLine  = 0x00000020
	transparentBk = 1

	idMenuShowCard    = 1001
	idMenuCopyCode    = 1002
	idMenuAwake       = 1003
	idMenuAutoStart   = 1004
	idMenuQuit        = 1005
	idMenuRelayGlobal  = 1006
	idMenuAgentStatus  = 1008
	idMenuRestartAdmin = 1009

	idBtnCopyCode     = 2001
	idBtnRefreshCode  = 2002
	idBtnToggleLegacy = 2003
	idBtnCopyLegacy   = 2004
	idEditRelayURL    = 2005
	idBtnApplyRelay   = 2006
	idBtnResetRelay   = 2007
	idBtnRestartAdmin = 2008

	timerRefreshID         = 1
	timerCopyCodeResetID   = 2
	timerCopyLegacyResetID = 3
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x, y int32
}

type rect struct {
	left, top, right, bottom int32
}

type monitorInfo struct {
	cbSize    uint32
	rcMonitor rect
	rcWork    rect
	dwFlags   uint32
}

type msgStruct struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type paintStruct struct {
	hdc         uintptr
	fErase      int32
	rcPaint     rect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
}

type iconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

type dibHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

var (
	activeWinUI   *Win32Controller
	activeWinUIMu sync.Mutex
)

// Win32Controller runs the native Win32 system tray icon and DPI-aware Pairing Card window.
// ZERO WebView2 dependency. Automatically adapts UI text via Windows GetUserDefaultUILanguage.
type Win32Controller struct {
	cb               Callbacks
	startMinimized   bool
	locale             Locale
	str                Strings
	hwnd               atomic.Uintptr
	windowStyle        uintptr
	hIcon              uintptr
	btnCopyCode        uintptr
	btnRefreshCode     uintptr
	btnToggleLegacy    uintptr
	btnCopyLegacy      uintptr
	editRelayURL       uintptr
	btnApplyRelay      uintptr
	btnResetRelay      uintptr
	btnRestartAdmin    uintptr
	elevating          atomic.Bool
	showLegacySecret   bool
	inSizeMove         bool
	needsPostMoveClamp bool
	inDPIChange        bool
	dpi                int32
	layout             CardLayout

	// Cached GDI handles (created once / refreshed on WM_DPICHANGED, deleted on wmDestroy).
	brushBg       uintptr
	brushCard     uintptr
	penBorder     uintptr
	fontTitle     uintptr
	fontSubtitle  uintptr
	fontCode      uintptr
	fontBody      uintptr
	fontSmallBold uintptr
	fontSmall     uintptr
	fontFootnote  uintptr
	fontButton    uintptr

	// Async cached UI snapshot so WM_PAINT never performs network/registry I/O.
	snapMu     sync.RWMutex
	cachedSnap StateSnapshot
	hasSnap    bool
	refreshCh  chan struct{}
	stopCh     chan struct{}
	stopOnce   sync.Once
	bgWg       sync.WaitGroup

	qrMu         sync.Mutex
	lastQRText   string
	qrPixels     []byte
	qrWidth      int
	qrHeight     int
	relayToast   string
	relayToastOK bool
}

func NewPlatformController(cb Callbacks, startMinimized bool) Controller {
	loc := DetectSystemLocale()
	return &Win32Controller{
		cb:             cb,
		startMinimized: startMinimized,
		locale:         loc,
		str:            StringsFor(loc),
		dpi:            BaseDPI,
		refreshCh:      make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}
}

func (w *Win32Controller) Run() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	activeWinUIMu.Lock()
	activeWinUI = w
	activeWinUIMu.Unlock()
	defer func() {
		activeWinUIMu.Lock()
		activeWinUI = nil
		activeWinUIMu.Unlock()
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("MacTapWindowsCardClass")
	winTitle, _ := syscall.UTF16PtrFromString(w.str.WindowTitle)
	w.hIcon = createAppTrayIcon()
	defer func() {
		if w.hIcon != 0 {
			procDestroyIcon.Call(w.hIcon)
			w.hIcon = 0
		}
	}()

	cursor, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   syscall.NewCallback(win32WndProc),
		hInstance:     hInst,
		hIcon:         w.hIcon,
		hCursor:       cursor,
		hbrBackground: 0, // suppressed via WM_ERASEBKGND returning 1 + double-buffered WM_PAINT
		lpszClassName: className,
		hIconSm:       w.hIcon,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	// WS_CLIPCHILDREN prevents parent repaints from erasing child buttons/edit boxes.
	// Deliberately omit WS_EX_COMPOSITED to avoid Win11 child EDIT rendering glitches;
	// paintCard() uses an off-screen CreateCompatibleDC/CreateCompatibleBitmap/BitBlt buffer.
	w.windowStyle = wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		w.windowStyle,
		200, 100, uintptr(DesignClientWidth), uintptr(DesignClientHeight),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %v", err)
	}
	w.setHWND(hwnd)
	if w.cb.OnWindowHandleChanged != nil {
		w.cb.OnWindowHandleChanged(hwnd)
	}
	defer func() {
		if w.cb.OnWindowHandleChanged != nil {
			w.cb.OnWindowHandleChanged(0)
		}
		w.setHWND(0)
	}()

	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= uintptr(BaseDPI) {
			w.dpi = int32(d)
		}
	}

	ncW, ncH := w.measureNonClientFrame(w.windowStyle, 0, w.dpi)
	workArea := w.getWorkArea(nil)
	w.layout = ComputeCardLayout(w.dpi, workArea, ncW, ncH)
	procSetWindowPos.Call(
		hwnd, 0,
		uintptr(w.layout.WindowX), uintptr(w.layout.WindowY),
		uintptr(w.layout.OuterWidth), uintptr(w.layout.OuterHeight),
		swpNoZOrder,
	)

	w.initGDIResources()
	defer w.destroyGDIResources()

	if w.cb.GetSnapshot != nil {
		initSnap := w.cb.GetSnapshot()
		w.updateQRCache(initSnap.PairingURI)
		w.snapMu.Lock()
		w.cachedSnap = initSnap
		w.hasSnap = true
		w.snapMu.Unlock()
	}

	w.createControls(hInst)
	w.addTrayIcon()
	defer w.removeTrayIcon()

	w.bgWg.Add(1)
	go w.snapshotLoop()
	defer func() {
		w.stopBackground()
		w.bgWg.Wait()
	}()

	procSetTimer.Call(hwnd, timerRefreshID, 1000, 0)
	defer procKillTimer.Call(hwnd, timerRefreshID)

	if !w.startMinimized {
		procShowWindowUI.Call(hwnd, swShow)
		procUpdateWindow.Call(hwnd)
	}

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (w *Win32Controller) getHWND() uintptr {
	return w.hwnd.Load()
}

func (w *Win32Controller) setHWND(hwnd uintptr) {
	w.hwnd.Store(hwnd)
}

func (w *Win32Controller) NotifyUpdate() {
	if hwnd := w.getHWND(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmRefreshUI, 0, 0)
	}
}

func (w *Win32Controller) Close() {
	if hwnd := w.getHWND(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmDestroy, 0, 0)
	}
}

func (w *Win32Controller) stopBackground() {
	w.stopOnce.Do(func() {
		if w.stopCh != nil {
			close(w.stopCh)
		}
	})
}

func (w *Win32Controller) requestAsyncRefresh() {
	select {
	case w.refreshCh <- struct{}{}:
	default:
	}
}

func (w *Win32Controller) snapshotLoop() {
	defer w.bgWg.Done()
	slowTicker := time.NewTicker(15 * time.Second)
	defer slowTicker.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-w.refreshCh:
		case <-slowTicker.C:
			if !w.isWindowVisible() {
				continue
			}
		}

		if w.cb.GetSnapshot == nil {
			continue
		}
		next := w.cb.GetSnapshot()
		w.updateQRCache(next.PairingURI)

		w.snapMu.Lock()
		prev := w.cachedSnap
		hadSnap := w.hasSnap
		w.cachedSnap = next
		w.hasSnap = true
		w.snapMu.Unlock()

		diff := SnapshotDiffFull
		if hadSnap {
			diff = DiffSnapshots(prev, next)
		}
		hwnd := w.getHWND()
		if hwnd == 0 {
			continue
		}
		switch diff {
		case SnapshotDiffFull:
			procPostMessageW.Call(hwnd, wmSnapFull, 0, 0)
		case SnapshotDiffCountdownOnly:
			procPostMessageW.Call(hwnd, wmSnapCountdown, 0, 0)
		}
	}
}

func (w *Win32Controller) getCachedSnapshot() StateSnapshot {
	w.snapMu.RLock()
	defer w.snapMu.RUnlock()
	return w.cachedSnap
}

func (w *Win32Controller) isWindowVisible() bool {
	hwnd := w.getHWND()
	if hwnd == 0 {
		return false
	}
	r, _, _ := procIsWindowVisible.Call(hwnd)
	return r != 0
}

func (w *Win32Controller) invalidateFull() {
	if hwnd := w.getHWND(); hwnd != 0 {
		procInvalidateRect.Call(hwnd, 0, 0)
	}
}

func (w *Win32Controller) invalidateRect(r LayoutRect) {
	hwnd := w.getHWND()
	if hwnd == 0 {
		return
	}
	rc := rect{left: r.Left, top: r.Top, right: r.Right, bottom: r.Bottom}
	procInvalidateRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)), 0)
}

func (w *Win32Controller) measureNonClientFrame(style, exStyle uintptr, dpi int32) (int32, int32) {
	rc := rect{left: 0, top: 0, right: 100, bottom: 100}
	ok := false
	if procAdjustWindowRectExForDpi.Find() == nil {
		r, _, _ := procAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&rc)), style, 0, exStyle, uintptr(dpi))
		ok = r != 0
	}
	if !ok && procAdjustWindowRectEx.Find() == nil {
		r, _, _ := procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), style, 0, exStyle)
		ok = r != 0
	}
	if !ok {
		return ScaleDIP(16, dpi), ScaleDIP(39, dpi)
	}
	ncW := (rc.right - rc.left) - 100
	ncH := (rc.bottom - rc.top) - 100
	if ncW < 0 {
		ncW = 0
	}
	if ncH < 0 {
		ncH = 0
	}
	return ncW, ncH
}

func (w *Win32Controller) getWorkArea(hint *rect) LayoutRect {
	if procGetMonitorInfoW.Find() == nil {
		var hMon uintptr
		if hint != nil && procMonitorFromRect.Find() == nil {
			hMon, _, _ = procMonitorFromRect.Call(uintptr(unsafe.Pointer(hint)), monitorDefaultToNearest)
		} else if hwnd := w.getHWND(); hwnd != 0 && procMonitorFromWindow.Find() == nil {
			hMon, _, _ = procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest)
		}
		if hMon != 0 {
			var mi monitorInfo
			mi.cbSize = uint32(unsafe.Sizeof(mi))
			if r, _, _ := procGetMonitorInfoW.Call(hMon, uintptr(unsafe.Pointer(&mi))); r != 0 {
				if mi.rcWork.right > mi.rcWork.left && mi.rcWork.bottom > mi.rcWork.top {
					return LayoutRect{
						Left:   mi.rcWork.left,
						Top:    mi.rcWork.top,
						Right:  mi.rcWork.right,
						Bottom: mi.rcWork.bottom,
					}
				}
			}
		}
	}
	if procSystemParametersInfoW.Find() == nil {
		var wa rect
		if r, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&wa)), 0); r != 0 {
			if wa.right > wa.left && wa.bottom > wa.top {
				return LayoutRect{Left: wa.left, Top: wa.top, Right: wa.right, Bottom: wa.bottom}
			}
		}
	}
	scrW, _, _ := procGetSystemMetricsUI.Call(0)
	scrH, _, _ := procGetSystemMetricsUI.Call(1)
	if scrW > 0 && scrH > 0 {
		return LayoutRect{Left: 0, Top: 0, Right: int32(scrW), Bottom: int32(scrH)}
	}
	return LayoutRect{Left: 0, Top: 0, Right: 1920, Bottom: 1032}
}

func deleteGDIHandle(h *uintptr) {
	if *h != 0 {
		procDeleteObjectUI.Call(*h)
		*h = 0
	}
}

func (w *Win32Controller) initGDIResources() {
	if w.brushBg == 0 {
		w.brushBg, _, _ = procCreateSolidBrush.Call(rgb(248, 249, 252))
	}
	if w.brushCard == 0 {
		w.brushCard, _, _ = procCreateSolidBrush.Call(rgb(255, 255, 255))
	}
	if w.penBorder == 0 {
		w.penBorder, _, _ = procCreatePen.Call(0, 1, rgb(225, 228, 234))
	}
	w.recreateFonts()
}

func (w *Win32Controller) createDIPFont(pxHeight, weight int32) uintptr {
	face, _ := syscall.UTF16PtrFromString(FontFamilyForLocale(w.locale))
	// Negative cHeight selects exact character em-height in pixels (DIP * effectiveDPI / 96).
	height := uintptr(int32(-pxHeight))
	f, _, _ := procCreateFontW.Call(
		height, 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(face)),
	)
	return f
}

func (w *Win32Controller) recreateFonts() {
	fh := w.layout.Fonts
	oldTitle := w.fontTitle
	oldSubtitle := w.fontSubtitle
	oldCode := w.fontCode
	oldBody := w.fontBody
	oldSmallBold := w.fontSmallBold
	oldSmall := w.fontSmall
	oldFootnote := w.fontFootnote
	oldButton := w.fontButton

	w.fontTitle = w.createDIPFont(fh.Title, 700)
	w.fontSubtitle = w.createDIPFont(fh.Subtitle, 600)
	w.fontCode = w.createDIPFont(fh.Code, 700)
	w.fontBody = w.createDIPFont(fh.Body, 500)
	w.fontSmallBold = w.createDIPFont(fh.SmallBold, 600)
	w.fontSmall = w.createDIPFont(fh.Small, 400)
	w.fontFootnote = w.createDIPFont(fh.Footnote, 400)
	w.fontButton = w.createDIPFont(fh.Button, 500)

	w.applyControlFonts()

	deleteGDIHandle(&oldTitle)
	deleteGDIHandle(&oldSubtitle)
	deleteGDIHandle(&oldCode)
	deleteGDIHandle(&oldBody)
	deleteGDIHandle(&oldSmallBold)
	deleteGDIHandle(&oldSmall)
	deleteGDIHandle(&oldFootnote)
	deleteGDIHandle(&oldButton)
}

func (w *Win32Controller) applyControlFonts() {
	setFont := func(ctrl, font uintptr) {
		if ctrl != 0 && font != 0 {
			procSendMessageW.Call(ctrl, wmSetFont, font, 1)
		}
	}
	setFont(w.btnCopyCode, w.fontButton)
	setFont(w.btnRefreshCode, w.fontButton)
	setFont(w.btnToggleLegacy, w.fontButton)
	setFont(w.btnCopyLegacy, w.fontButton)
	setFont(w.editRelayURL, w.fontSmall)
	setFont(w.btnApplyRelay, w.fontButton)
	setFont(w.btnResetRelay, w.fontButton)
	setFont(w.btnRestartAdmin, w.fontButton)
}

func (w *Win32Controller) destroyGDIResources() {
	deleteGDIHandle(&w.brushBg)
	deleteGDIHandle(&w.brushCard)
	deleteGDIHandle(&w.penBorder)
	deleteGDIHandle(&w.fontTitle)
	deleteGDIHandle(&w.fontSubtitle)
	deleteGDIHandle(&w.fontCode)
	deleteGDIHandle(&w.fontBody)
	deleteGDIHandle(&w.fontSmallBold)
	deleteGDIHandle(&w.fontSmall)
	deleteGDIHandle(&w.fontFootnote)
	deleteGDIHandle(&w.fontButton)
}

func (w *Win32Controller) createControls(hInst uintptr) {
	parentHWND := w.getHWND()
	btnClass, _ := syscall.UTF16PtrFromString("BUTTON")
	makeBtn := func(text string, id uintptr, r LayoutRect) uintptr {
		t, _ := syscall.UTF16PtrFromString(text)
		h, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(btnClass)),
			uintptr(unsafe.Pointer(t)),
			wsChild|wsVisible|wsTabStop|bsPushButton,
			uintptr(r.Left), uintptr(r.Top), uintptr(r.Width()), uintptr(r.Height()),
			parentHWND, id, hInst, 0,
		)
		if h != 0 && w.fontButton != 0 {
			procSendMessageW.Call(h, wmSetFont, w.fontButton, 1)
		}
		return h
	}
	l := w.layout
	w.btnCopyCode = makeBtn(w.str.BtnCopyCode, idBtnCopyCode, l.BtnCopyCode)
	w.btnRefreshCode = makeBtn(w.str.BtnRefreshCode, idBtnRefreshCode, l.BtnRefreshCode)
	w.btnToggleLegacy = makeBtn(w.str.BtnShowLegacy, idBtnToggleLegacy, l.BtnToggleLegacy)
	w.btnCopyLegacy = makeBtn(w.str.BtnCopyLegacy, idBtnCopyLegacy, l.BtnCopyLegacy)

	snap := w.getCachedSnapshot()
	editClass, _ := syscall.UTF16PtrFromString("EDIT")
	relayInit, _ := syscall.UTF16PtrFromString(snap.RelayURL)
	w.editRelayURL, _, _ = procCreateWindowExW.Call(
		wsExClientEdge,
		uintptr(unsafe.Pointer(editClass)),
		uintptr(unsafe.Pointer(relayInit)),
		wsChild|wsVisible|wsTabStop|wsBorder|esAutoHScroll,
		uintptr(l.EditRelayURL.Left), uintptr(l.EditRelayURL.Top),
		uintptr(l.EditRelayURL.Width()), uintptr(l.EditRelayURL.Height()),
		parentHWND, idEditRelayURL, hInst, 0,
	)
	if w.editRelayURL != 0 && w.fontSmall != 0 {
		procSendMessageW.Call(w.editRelayURL, wmSetFont, w.fontSmall, 1)
	}
	w.btnApplyRelay = makeBtn(w.str.BtnApplyRelay, idBtnApplyRelay, l.BtnApplyRelay)
	w.btnResetRelay = makeBtn(w.str.BtnDefaultRelay, idBtnResetRelay, l.BtnResetRelay)

	adminLabel := w.str.BtnRestartAdmin
	if snap.IsElevated {
		adminLabel = w.str.BtnAlreadyAdmin
	}
	w.btnRestartAdmin = makeBtn(adminLabel, idBtnRestartAdmin, l.BtnRestartAdmin)
	if snap.IsElevated && w.btnRestartAdmin != 0 && procEnableWindow.Find() == nil {
		procEnableWindow.Call(w.btnRestartAdmin, 0)
	}
}

func (w *Win32Controller) repositionControls() {
	move := func(hwnd uintptr, r LayoutRect) {
		if hwnd != 0 {
			procSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Width()), uintptr(r.Height()), swpNoZOrder|swpNoActivate)
		}
	}
	l := w.layout
	move(w.btnCopyCode, l.BtnCopyCode)
	move(w.btnRefreshCode, l.BtnRefreshCode)
	move(w.btnToggleLegacy, l.BtnToggleLegacy)
	move(w.btnCopyLegacy, l.BtnCopyLegacy)
	move(w.editRelayURL, l.EditRelayURL)
	move(w.btnApplyRelay, l.BtnApplyRelay)
	move(w.btnResetRelay, l.BtnResetRelay)
	move(w.btnRestartAdmin, l.BtnRestartAdmin)
}

func (w *Win32Controller) readEditText(hwnd uintptr) string {
	if hwnd == 0 {
		return ""
	}
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func (w *Win32Controller) setRelayEditText(text string) {
	if w.editRelayURL == 0 {
		return
	}
	p, _ := syscall.UTF16PtrFromString(text)
	procSetWindowTextW.Call(w.editRelayURL, uintptr(unsafe.Pointer(p)))
}

func (w *Win32Controller) applyRelayURL(raw string) {
	if w.cb.SetRelayURL == nil {
		return
	}
	if err := w.cb.SetRelayURL(raw); err != nil {
		w.relayToast = w.str.RelayInvalidToast
		w.relayToastOK = false
	} else {
		if norm, nerr := storage.NormalizeRelayURL(raw); nerr == nil {
			w.setRelayEditText(norm)
		}
		w.relayToast = w.str.RelaySavedToast
		w.relayToastOK = true
		w.requestAsyncRefresh()
	}
	w.invalidateFull()
}

func (w *Win32Controller) addTrayIcon() {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.getHWND()
	nid.uID = 1
	nid.uFlags = nifMsg | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayIcon
	nid.hIcon = w.hIcon
	tip, _ := syscall.UTF16FromString(w.str.TrayTip)
	copy(nid.szTip[:], tip)
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (w *Win32Controller) removeTrayIcon() {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.getHWND()
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (w *Win32Controller) showTrayMenu() {
	snap := w.getCachedSnapshot()
	w.requestAsyncRefresh()
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	addItem := func(id uintptr, label string, checked bool) {
		flags := uintptr(mfString)
		if checked {
			flags |= mfChecked
		}
		p, _ := syscall.UTF16PtrFromString(label)
		procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(p)))
	}
	addItem(idMenuShowCard, w.str.MenuShowCard, false)
	addItem(idMenuCopyCode, w.str.MenuCopyCode, false)
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	agentLabel, _ := syscall.UTF16PtrFromString(w.str.FormatMenuAgentStatus(snap.AgentReady, snap.DetectedCLICount))
	agentFlags := uintptr(mfString | mfGrayed)
	if snap.AgentReady {
		agentFlags |= mfChecked
	}
	procAppendMenuW.Call(hMenu, agentFlags, idMenuAgentStatus, uintptr(unsafe.Pointer(agentLabel)))
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	addItem(idMenuRelayGlobal, w.str.MenuRelayGlobal, strings.EqualFold(snap.RelayURL, storage.DefaultRelayURL))
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	addItem(idMenuAwake, w.str.MenuPreventSleep, snap.PreventSleep)
	addItem(idMenuAutoStart, w.str.MenuStartAtLogin, snap.StartAtLogin)
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	if snap.IsElevated {
		adminText, _ := syscall.UTF16PtrFromString(w.str.MenuAlreadyAdmin)
		procAppendMenuW.Call(hMenu, mfString|mfGrayed|mfChecked, idMenuRestartAdmin, uintptr(unsafe.Pointer(adminText)))
	} else {
		addItem(idMenuRestartAdmin, w.str.MenuRestartAdmin, false)
	}
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	addItem(idMenuQuit, w.str.MenuQuit, false)

	hwnd := w.getHWND()
	if hwnd == 0 {
		return
	}
	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindowUI.Call(hwnd)
	procTrackPopupMenu.Call(hMenu, tpmRightBtn|tpmBottom, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
}

func (w *Win32Controller) handleDPIChanged(newDPI int32) {
	if w.inDPIChange {
		return
	}
	w.inDPIChange = true
	defer func() { w.inDPIChange = false }()

	hwnd := w.getHWND()
	if hwnd == 0 {
		return
	}
	if newDPI < BaseDPI {
		newDPI = BaseDPI
	}
	ncW, ncH := w.measureNonClientFrame(w.windowStyle, 0, newDPI)
	w.dpi = newDPI

	if w.inSizeMove {
		// During an interactive drag across mixed-DPI monitors, resolve the target monitor
		// under the cursor (1x1 rect) and pass SWP_NOMOVE so the OS drag loop retains ownership
		// of window position (preventing snap-back / reverse WM_DPICHANGED ping-pong).
		var pt point
		procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
		ptRC := rect{left: pt.x, top: pt.y, right: pt.x + 1, bottom: pt.y + 1}
		workArea := w.getWorkArea(&ptRC)
		w.layout = ComputeCardLayout(w.dpi, workArea, ncW, ncH)
		w.recreateFonts()
		w.repositionControls()
		procSetWindowPos.Call(
			hwnd, 0,
			0, 0,
			uintptr(w.layout.OuterWidth), uintptr(w.layout.OuterHeight),
			swpNoZOrder|swpNoActivate|swpNoMove,
		)
		w.needsPostMoveClamp = true
		w.invalidateFull()
		return
	}

	var curRC rect
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&curRC)))
	workArea := w.getWorkArea(&curRC)
	w.layout = ComputeCardLayout(w.dpi, workArea, ncW, ncH)
	posX, posY := ClampWindowOrigin(curRC.left, curRC.top, w.layout.OuterWidth, w.layout.OuterHeight, workArea)
	w.layout.WindowX = posX
	w.layout.WindowY = posY
	w.recreateFonts()
	w.repositionControls()
	procSetWindowPos.Call(
		hwnd, 0,
		uintptr(posX), uintptr(posY),
		uintptr(w.layout.OuterWidth), uintptr(w.layout.OuterHeight),
		swpNoZOrder|swpNoActivate,
	)
	w.invalidateFull()
}

func (w *Win32Controller) handleExitSizeMove() {
	w.inSizeMove = false
	if !w.needsPostMoveClamp {
		return
	}
	w.needsPostMoveClamp = false

	hwnd := w.getHWND()
	if hwnd == 0 {
		return
	}
	var curRC rect
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&curRC)))
	workArea := w.getWorkArea(&curRC)
	ncW, ncH := w.measureNonClientFrame(w.windowStyle, 0, w.dpi)
	prevLayout := w.layout
	w.layout = ComputeCardLayout(w.dpi, workArea, ncW, ncH)
	if w.layout.EffectiveDPI != prevLayout.EffectiveDPI ||
		w.layout.OuterWidth != prevLayout.OuterWidth ||
		w.layout.OuterHeight != prevLayout.OuterHeight {
		w.recreateFonts()
		w.repositionControls()
	}
	posX, posY := ClampWindowOrigin(curRC.left, curRC.top, w.layout.OuterWidth, w.layout.OuterHeight, workArea)
	w.layout.WindowX = posX
	w.layout.WindowY = posY
	procSetWindowPos.Call(
		hwnd, 0,
		uintptr(posX), uintptr(posY),
		uintptr(w.layout.OuterWidth), uintptr(w.layout.OuterHeight),
		swpNoZOrder|swpNoActivate,
	)
	w.invalidateFull()
}

func (w *Win32Controller) paintCard() {
	hwnd := w.getHWND()
	if hwnd == 0 {
		return
	}
	snap := w.getCachedSnapshot()
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

	var clientRC rect
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&clientRC)))
	cw := clientRC.right - clientRC.left
	ch := clientRC.bottom - clientRC.top
	if cw <= 0 || ch <= 0 {
		return
	}

	targetDC := hdc
	var memDC, memBmp, oldBmp uintptr
	if procCreateCompatibleDC.Find() == nil && procCreateCompatibleBitmap.Find() == nil && procBitBlt.Find() == nil {
		if dc, _, _ := procCreateCompatibleDC.Call(hdc); dc != 0 {
			if bmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(cw), uintptr(ch)); bmp != 0 {
				memDC = dc
				memBmp = bmp
				oldBmp, _, _ = procSelectObjectUI.Call(memDC, memBmp)
				targetDC = memDC
			} else {
				procDeleteDC.Call(dc)
			}
		}
	}

	if w.brushBg != 0 {
		procFillRect.Call(targetDC, uintptr(unsafe.Pointer(&clientRC)), w.brushBg)
	}
	procSetBkMode.Call(targetDC, transparentBk)

	l := w.layout

	// Header title, LAN/5G status & embedded Agent Cockpit (ade.v1) status
	w.drawText(targetDC, w.str.HeaderTitle, l.HeaderTitle, w.fontTitle, rgb(29, 29, 31), dtLeft|dtSingleLine|dtVCenter)

	lanDisplay := snap.LANIP
	if lanDisplay == "" {
		lanDisplay = w.str.OfflineLabel
	}
	statusLabel := fmt.Sprintf(w.str.StatusConnectingFmt, lanDisplay, snap.RFBPort)
	statusColor := rgb(180, 100, 0)
	if snap.RelayConnected {
		statusLabel = fmt.Sprintf(w.str.StatusReadyFmt, lanDisplay, snap.RFBPort)
		statusColor = rgb(24, 138, 61)
	}
	w.drawText(targetDC, statusLabel, l.StatusLine, w.fontSubtitle, statusColor, dtLeft|dtSingleLine|dtVCenter)

	agentLabel := w.str.FormatAgentStatus(snap.AgentReady, snap.DetectedCLICount)
	agentColor := rgb(110, 110, 115)
	if snap.AgentReady {
		agentColor = rgb(0, 102, 204)
	}
	w.drawText(targetDC, agentLabel, l.AgentStatusLine, w.fontSmallBold, agentColor, dtLeft|dtSingleLine|dtVCenter)

	// 6-Digit Pairing Code Card box
	w.drawCardBox(targetDC, l.CodeCardBox)
	w.drawText(targetDC, w.str.CodeCardTitle, l.CodeCardTitle, w.fontBody, rgb(110, 110, 115), dtLeft|dtSingleLine|dtVCenter)
	w.drawText(targetDC, snap.Code.FormattedCode(), l.CodeDigits, w.fontCode, rgb(0, 122, 255), dtLeft|dtSingleLine|dtVCenter)
	countdown := fmt.Sprintf(w.str.CodeRefreshFmt, snap.Code.RemainingSeconds)
	if snap.Code.IsRateLimited {
		countdown = fmt.Sprintf(w.str.CodeCooldownFmt, snap.Code.CooldownRemainingSeconds)
	}
	w.drawText(targetDC, countdown, l.CodeCountdown, w.fontSubtitle, rgb(90, 90, 96), dtRight|dtSingleLine|dtVCenter)

	// QR Code Card (QRPrompt and LegacyLabel strictly disjoint with DT_WORDBREAK)
	w.drawCardBox(targetDC, l.QRCardBox)
	w.drawText(targetDC, w.str.QRPrompt, l.QRPrompt, w.fontBody, rgb(110, 110, 115), dtCenter|dtWordBreak)
	w.drawQRBitmap(targetDC, snap.PairingURI, l.QRBitmap)
	if w.showLegacySecret {
		w.drawText(targetDC, fmt.Sprintf(w.str.LegacyShownFmt, snap.RFBSecret, snap.RFBPort), l.LegacyLabel, w.fontSmallBold, rgb(29, 29, 31), dtCenter|dtWordBreak)
	} else {
		w.drawText(targetDC, w.str.LegacyHiddenHint, l.LegacyLabel, w.fontSmall, rgb(110, 110, 115), dtCenter|dtWordBreak)
	}

	// Custom 5G Relay URL Card
	w.drawCardBox(targetDC, l.RelayCardBox)
	w.drawText(targetDC, w.str.RelaySectionLabel, l.RelaySectionLabel, w.fontSmallBold, rgb(70, 70, 76), dtLeft|dtSingleLine|dtVCenter)
	if w.relayToast != "" {
		col := rgb(24, 138, 61)
		if !w.relayToastOK {
			col = rgb(196, 43, 28)
		}
		w.drawText(targetDC, w.relayToast, l.RelayStatusLine, w.fontSmallBold, col, dtLeft|dtSingleLine|dtVCenter)
	} else if snap.RelayOverriddenByEnv {
		w.drawText(targetDC, w.str.RelayEnvHint, l.RelayStatusLine, w.fontFootnote, rgb(180, 100, 0), dtLeft|dtSingleLine|dtVCenter)
	}

	// Honest user-mode scope note
	w.drawText(targetDC, w.str.ScopeNote, l.ScopeNote, w.fontFootnote, rgb(110, 110, 115), dtLeft|dtWordBreak)

	if memDC != 0 {
		bx := ps.rcPaint.left
		by := ps.rcPaint.top
		br := ps.rcPaint.right
		bb := ps.rcPaint.bottom
		if bx < clientRC.left {
			bx = clientRC.left
		}
		if by < clientRC.top {
			by = clientRC.top
		}
		if br > clientRC.right {
			br = clientRC.right
		}
		if bb > clientRC.bottom {
			bb = clientRC.bottom
		}
		if br <= bx || bb <= by {
			bx, by, br, bb = clientRC.left, clientRC.top, clientRC.right, clientRC.bottom
		}
		procBitBlt.Call(
			hdc,
			uintptr(bx), uintptr(by), uintptr(br-bx), uintptr(bb-by),
			memDC,
			uintptr(bx), uintptr(by),
			srccopy,
		)
		procSelectObjectUI.Call(memDC, oldBmp)
		procDeleteObjectUI.Call(memBmp)
		procDeleteDC.Call(memDC)
	}
}

func (w *Win32Controller) updateQRCache(uri string) {
	if uri == "" {
		return
	}
	w.qrMu.Lock()
	unchanged := uri == w.lastQRText && len(w.qrPixels) > 0
	w.qrMu.Unlock()
	if unchanged {
		return
	}
	qr, err := pairing.EncodeQR([]byte(uri))
	if err != nil {
		return
	}
	px, qw, qh := qr.ToBGRA32(4, 2)
	w.qrMu.Lock()
	w.qrPixels = px
	w.qrWidth = qw
	w.qrHeight = qh
	w.lastQRText = uri
	w.qrMu.Unlock()
}

func (w *Win32Controller) drawQRBitmap(hdc uintptr, uri string, r LayoutRect) {
	if uri == "" {
		return
	}
	w.qrMu.Lock()
	var pixels []byte
	var qw, qh int
	if uri == w.lastQRText && len(w.qrPixels) > 0 {
		pixels, qw, qh = w.qrPixels, w.qrWidth, w.qrHeight
	}
	w.qrMu.Unlock()

	if len(pixels) == 0 || qw <= 0 || qh <= 0 {
		return
	}
	bi := dibHeader{
		biSize:        uint32(unsafe.Sizeof(dibHeader{})),
		biWidth:       int32(qw),
		biHeight:      -int32(qh), // top-down
		biPlanes:      1,
		biBitCount:    32,
		biCompression: 0,
	}
	if procSetStretchBltMode.Find() == nil {
		procSetStretchBltMode.Call(hdc, colorOnColor)
	}
	procStretchDIBits.Call(
		hdc,
		uintptr(r.Left), uintptr(r.Top), uintptr(r.Width()), uintptr(r.Height()),
		0, 0, uintptr(qw), uintptr(qh),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bi)),
		0,
		srccopy,
	)
}

func (w *Win32Controller) drawCardBox(hdc uintptr, r LayoutRect) {
	if w.brushCard == 0 || w.penBorder == 0 {
		return
	}
	oldB, _, _ := procSelectObjectUI.Call(hdc, w.brushCard)
	oldP, _, _ := procSelectObjectUI.Call(hdc, w.penBorder)
	cr := w.layout.CornerRadius
	procRoundRect.Call(hdc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), uintptr(cr), uintptr(cr))
	procSelectObjectUI.Call(hdc, oldB)
	procSelectObjectUI.Call(hdc, oldP)
}

func (w *Win32Controller) drawText(hdc uintptr, text string, r LayoutRect, font, col, flags uintptr) {
	if font == 0 {
		return
	}
	oldF, _, _ := procSelectObjectUI.Call(hdc, font)
	procSetTextColor.Call(hdc, col)
	rc := rect{left: r.Left, top: r.Top, right: r.Right, bottom: r.Bottom}
	u16, _ := syscall.UTF16FromString(text)
	if len(u16) > 1 {
		procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)-1), uintptr(unsafe.Pointer(&rc)), flags)
	}
	procSelectObjectUI.Call(hdc, oldF)
}

func win32WndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	activeWinUIMu.Lock()
	w := activeWinUI
	activeWinUIMu.Unlock()

	if w != nil {
		switch msg {
		case wmEraseBkgnd:
			return 1
		case wmPaint:
			w.paintCard()
			return 0
		case wmEnterSizeMove:
			w.inSizeMove = true
			return 0
		case wmExitSizeMove:
			w.handleExitSizeMove()
			return 0
		case wmDpiChanged:
			w.handleDPIChanged(int32(wParam & 0xFFFF))
			return 0
		case wmTimer:
			switch wParam {
			case timerRefreshID:
				if w.isWindowVisible() {
					w.requestAsyncRefresh()
				}
			case timerCopyCodeResetID:
				procKillTimer.Call(hwnd, timerCopyCodeResetID)
				if w.btnCopyCode != 0 {
					p, _ := syscall.UTF16PtrFromString(w.str.BtnCopyCode)
					procSetWindowTextW.Call(w.btnCopyCode, uintptr(unsafe.Pointer(p)))
				}
			case timerCopyLegacyResetID:
				procKillTimer.Call(hwnd, timerCopyLegacyResetID)
				if w.btnCopyLegacy != 0 {
					p, _ := syscall.UTF16PtrFromString(w.str.BtnCopyLegacy)
					procSetWindowTextW.Call(w.btnCopyLegacy, uintptr(unsafe.Pointer(p)))
				}
			}
			return 0
		case wmRefreshUI:
			w.requestAsyncRefresh()
			return 0
		case wmSnapFull:
			if w.isWindowVisible() {
				w.invalidateFull()
			}
			return 0
		case wmSnapCountdown:
			if w.isWindowVisible() {
				w.invalidateRect(w.layout.CodeCountdown)
			}
			return 0
		case wmElevateQuit:
			if w.cb.Quit != nil {
				w.cb.Quit()
			}
			procDestroyWindow.Call(hwnd)
			return 0
		case wmClose:
			// Hide to system tray instead of quitting
			procShowWindowUI.Call(hwnd, swHide)
			return 0
		case wmDestroy:
			procKillTimer.Call(hwnd, timerCopyCodeResetID)
			procKillTimer.Call(hwnd, timerCopyLegacyResetID)
			w.stopBackground()
			w.destroyGDIResources()
			procPostQuitMessage.Call(0)
			return 0
		case wmTrayIcon:
			switch uint32(lParam) {
			case wmLButtonUp:
				procShowWindowUI.Call(hwnd, swRestore)
				procSetForegroundWindowUI.Call(hwnd)
				w.requestAsyncRefresh()
				w.invalidateFull()
			case wmRButtonUp:
				w.showTrayMenu()
			}
			return 0
		case wmCommand:
			notifyCode := uint16((wParam >> 16) & 0xFFFF)
			if notifyCode != 0 {
				// Only handle BN_CLICKED / menu item / accelerator==0 notifications.
				return 0
			}
			cmdID := uint16(wParam & 0xFFFF)
			switch cmdID {
			case idMenuShowCard:
				procShowWindowUI.Call(hwnd, swRestore)
				procSetForegroundWindowUI.Call(hwnd)
				w.requestAsyncRefresh()
				w.invalidateFull()
			case idMenuCopyCode, idBtnCopyCode:
				if w.cb.CopySixDigitCode != nil {
					if err := w.cb.CopySixDigitCode(); err == nil && w.btnCopyCode != 0 {
						p, _ := syscall.UTF16PtrFromString(w.str.BtnCopied)
						procSetWindowTextW.Call(w.btnCopyCode, uintptr(unsafe.Pointer(p)))
						procSetTimer.Call(hwnd, timerCopyCodeResetID, 1500, 0)
					}
				}
			case idBtnRefreshCode:
				if w.cb.RefreshSixDigit != nil {
					w.cb.RefreshSixDigit()
				}
				w.requestAsyncRefresh()
			case idBtnToggleLegacy:
				w.showLegacySecret = !w.showLegacySecret
				label := w.str.BtnShowLegacy
				if w.showLegacySecret {
					label = w.str.BtnHideLegacy
				}
				p, _ := syscall.UTF16PtrFromString(label)
				procSetWindowTextW.Call(w.btnToggleLegacy, uintptr(unsafe.Pointer(p)))
				w.invalidateFull()
			case idBtnCopyLegacy:
				if w.cb.CopyLegacyPasscode != nil {
					if err := w.cb.CopyLegacyPasscode(); err == nil && w.btnCopyLegacy != 0 {
						p, _ := syscall.UTF16PtrFromString(w.str.BtnCopied)
						procSetWindowTextW.Call(w.btnCopyLegacy, uintptr(unsafe.Pointer(p)))
						procSetTimer.Call(hwnd, timerCopyLegacyResetID, 1500, 0)
					}
				}
			case idBtnApplyRelay:
				w.applyRelayURL(w.readEditText(w.editRelayURL))
			case idBtnResetRelay, idMenuRelayGlobal:
				w.applyRelayURL(storage.DefaultRelayURL)
			case idMenuAwake:
				if w.cb.TogglePreventSleep != nil {
					w.cb.TogglePreventSleep()
				}
			case idMenuAutoStart:
				if w.cb.ToggleStartAtLogin != nil {
					w.cb.ToggleStartAtLogin()
				}
			case idBtnRestartAdmin, idMenuRestartAdmin:
				w.triggerRestartAsAdmin()
			case idMenuQuit:
				if w.cb.Quit != nil {
					w.cb.Quit()
				}
				procDestroyWindow.Call(hwnd)
			}
			return 0
		}
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func (w *Win32Controller) triggerRestartAsAdmin() {
	snap := w.getCachedSnapshot()
	if snap.IsElevated || w.cb.RestartAsAdmin == nil {
		return
	}
	if !w.elevating.CompareAndSwap(false, true) {
		return
	}
	owner := w.getHWND()
	go func() {
		if err := w.cb.RestartAsAdmin(owner); err != nil {
			w.elevating.Store(false)
			return
		}
		if hwnd := w.getHWND(); hwnd != 0 {
			procPostMessageW.Call(hwnd, wmElevateQuit, 0, 0)
		}
	}()
}

// createAppTrayIcon programmatically builds a crisp 32x32 Apple-blue rounded desktop icon via CreateIconIndirect.
func createAppTrayIcon() uintptr {
	const dim = 32
	pixels := make([]byte, dim*dim*4)
	for y := 0; y < dim; y++ {
		for x := 0; x < dim; x++ {
			off := (y*dim + x) * 4
			// Rounded square background in #007AFF (BGRA: FF, 7A, 00, FF)
			inCorner := (x < 4 && y < 4) || (x >= dim-4 && y < 4) || (x < 4 && y >= dim-4) || (x >= dim-4 && y >= dim-4)
			if inCorner {
				continue
			}
			// Inner white monitor glyph
			isScreen := x >= 7 && x <= 24 && y >= 7 && y <= 19
			isStand := (x >= 14 && x <= 17 && y >= 20 && y <= 23) || (x >= 11 && x <= 20 && y >= 23 && y <= 24)
			if isScreen || isStand {
				pixels[off+0] = 0xFF
				pixels[off+1] = 0xFF
				pixels[off+2] = 0xFF
				pixels[off+3] = 0xFF
			} else {
				pixels[off+0] = 0xFF
				pixels[off+1] = 0x7A
				pixels[off+2] = 0x00
				pixels[off+3] = 0xFF
			}
		}
	}
	hColor, _, _ := procCreateBitmap.Call(dim, dim, 1, 32, uintptr(unsafe.Pointer(&pixels[0])))
	mask := make([]byte, dim*dim/8)
	hMask, _, _ := procCreateBitmap.Call(dim, dim, 1, 1, uintptr(unsafe.Pointer(&mask[0])))
	if hColor == 0 || hMask == 0 {
		if hColor != 0 {
			procDeleteObjectUI.Call(hColor)
		}
		if hMask != 0 {
			procDeleteObjectUI.Call(hMask)
		}
		return 0
	}
	defer procDeleteObjectUI.Call(hColor)
	defer procDeleteObjectUI.Call(hMask)

	ii := iconInfo{
		fIcon:    1,
		hbmMask:  hMask,
		hbmColor: hColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return hIcon
}

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | (uint32(g) << 8) | (uint32(b) << 16))
}
