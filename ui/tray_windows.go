//go:build windows

package ui

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"mactap-windows/pairing"
	"mactap-windows/storage"
)

var (
	modUser32UI   = syscall.NewLazyDLL("user32.dll")
	modGdi32UI    = syscall.NewLazyDLL("gdi32.dll")
	modShell32UI  = syscall.NewLazyDLL("shell32.dll")
	modKernel32UI = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW      = modUser32UI.NewProc("RegisterClassExW")
	procCreateWindowExW       = modUser32UI.NewProc("CreateWindowExW")
	procDefWindowProcW        = modUser32UI.NewProc("DefWindowProcW")
	procShowWindowUI          = modUser32UI.NewProc("ShowWindow")
	procUpdateWindow          = modUser32UI.NewProc("UpdateWindow")
	procInvalidateRect        = modUser32UI.NewProc("InvalidateRect")
	procGetMessageW           = modUser32UI.NewProc("GetMessageW")
	procTranslateMessage      = modUser32UI.NewProc("TranslateMessage")
	procDispatchMessageW      = modUser32UI.NewProc("DispatchMessageW")
	procPostMessageW          = modUser32UI.NewProc("PostMessageW")
	procPostQuitMessage       = modUser32UI.NewProc("PostQuitMessage")
	procDestroyWindow         = modUser32UI.NewProc("DestroyWindow")
	procSetForegroundWindowUI = modUser32UI.NewProc("SetForegroundWindow")
	procCreatePopupMenu       = modUser32UI.NewProc("CreatePopupMenu")
	procAppendMenuW           = modUser32UI.NewProc("AppendMenuW")
	procTrackPopupMenu        = modUser32UI.NewProc("TrackPopupMenu")
	procDestroyMenu           = modUser32UI.NewProc("DestroyMenu")
	procGetCursorPos          = modUser32UI.NewProc("GetCursorPos")
	procBeginPaint            = modUser32UI.NewProc("BeginPaint")
	procEndPaint              = modUser32UI.NewProc("EndPaint")
	procFillRect              = modUser32UI.NewProc("FillRect")
	procDrawTextW             = modUser32UI.NewProc("DrawTextW")
	procSetWindowTextW        = modUser32UI.NewProc("SetWindowTextW")
	procGetWindowTextW        = modUser32UI.NewProc("GetWindowTextW")
	procGetWindowTextLengthW  = modUser32UI.NewProc("GetWindowTextLengthW")
	procGetDpiForWindow       = modUser32UI.NewProc("GetDpiForWindow")
	procSetTimer              = modUser32UI.NewProc("SetTimer")
	procKillTimer             = modUser32UI.NewProc("KillTimer")
	procCreateIconIndirect    = modUser32UI.NewProc("CreateIconIndirect")
	procDestroyIcon           = modUser32UI.NewProc("DestroyIcon")
	procLoadCursorW           = modUser32UI.NewProc("LoadCursorW")
	procSendMessageW          = modUser32UI.NewProc("SendMessageW")
	procGetSystemMetricsUI    = modUser32UI.NewProc("GetSystemMetrics")
	procSetWindowPos          = modUser32UI.NewProc("SetWindowPos")

	procCreateSolidBrush  = modGdi32UI.NewProc("CreateSolidBrush")
	procDeleteObjectUI    = modGdi32UI.NewProc("DeleteObject")
	procCreateFontW       = modGdi32UI.NewProc("CreateFontW")
	procSelectObjectUI    = modGdi32UI.NewProc("SelectObject")
	procSetBkMode         = modGdi32UI.NewProc("SetBkMode")
	procSetTextColor      = modGdi32UI.NewProc("SetTextColor")
	procStretchDIBits     = modGdi32UI.NewProc("StretchDIBits")
	procCreateBitmap      = modGdi32UI.NewProc("CreateBitmap")
	procRoundRect         = modGdi32UI.NewProc("RoundRect")
	procCreatePen         = modGdi32UI.NewProc("CreatePen")

	procShellNotifyIconW = modShell32UI.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW = modKernel32UI.NewProc("GetModuleHandleW")
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsBorder       = 0x00800000
	wsTabStop      = 0x00010000
	wsExClientEdge = 0x00000200
	bsPushButton   = 0x00000000
	esAutoHScroll  = 0x0080
	csHRedraw      = 0x0002
	csVRedraw      = 0x0001

	wmDestroy   = 0x0002
	wmPaint     = 0x000F
	wmClose     = 0x0010
	wmSetFont   = 0x0030
	wmCommand   = 0x0111
	wmTimer     = 0x0113
	wmLButtonUp = 0x0202
	wmRButtonUp = 0x0205
	wmApp       = 0x8000
	wmTrayIcon  = wmApp + 1
	wmRefreshUI = wmApp + 2

	swHide    = 0
	swShow    = 5
	swRestore = 9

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
	dtWordBreak   = 0x00000010
	dtSingleLine  = 0x00000020
	dtVCenter     = 0x00000004
	transparentBk = 1

	idMenuShowCard    = 1001
	idMenuCopyCode    = 1002
	idMenuAwake       = 1003
	idMenuAutoStart   = 1004
	idMenuQuit        = 1005
	idMenuRelayGlobal = 1006
	idMenuAgentStatus = 1008

	idBtnCopyCode     = 2001
	idBtnRefreshCode  = 2002
	idBtnToggleLegacy = 2003
	idBtnCopyLegacy   = 2004
	idEditRelayURL    = 2005
	idBtnApplyRelay   = 2006
	idBtnResetRelay   = 2007

	timerRefreshID = 1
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
	str              Strings
	hwnd             uintptr
	hIcon            uintptr
	btnCopyCode      uintptr
	btnRefreshCode   uintptr
	btnToggleLegacy  uintptr
	btnCopyLegacy    uintptr
	editRelayURL     uintptr
	btnApplyRelay    uintptr
	btnResetRelay    uintptr
	showLegacySecret bool
	dpi              int32

	qrMu         sync.Mutex
	lastQRText   string
	qrPixels     []byte
	qrWidth      int
	qrHeight     int
	relayToast   string
	relayToastOK bool
}

func NewPlatformController(cb Callbacks, startMinimized bool) Controller {
	return &Win32Controller{
		cb:             cb,
		startMinimized: startMinimized,
		str:            StringsFor(DetectSystemLocale()),
		dpi:            96,
	}
}

func (w *Win32Controller) s(px int32) int32 {
	return (px * w.dpi) / 96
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
		}
	}()

	cursor, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW
	bgBrush, _, _ := procCreateSolidBrush.Call(rgb(248, 249, 252))
	defer procDeleteObjectUI.Call(bgBrush)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   syscall.NewCallback(win32WndProc),
		hInstance:     hInst,
		hIcon:         w.hIcon,
		hCursor:       cursor,
		hbrBackground: bgBrush,
		lpszClassName: className,
		hIconSm:       w.hIcon,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		style,
		200, 100, 440, 748,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %v", err)
	}
	w.hwnd = hwnd

	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			w.dpi = int32(d)
		}
	}

	// Center DPI-scaled window on screen
	winW := w.s(440)
	winH := w.s(748)
	scrW, _, _ := procGetSystemMetricsUI.Call(0)
	scrH, _, _ := procGetSystemMetricsUI.Call(1)
	posX := (int32(scrW) - winW) / 2
	posY := (int32(scrH) - winH) / 2
	if posX < 20 {
		posX = 20
	}
	if posY < 20 {
		posY = 20
	}
	procSetWindowPos.Call(hwnd, 0, uintptr(posX), uintptr(posY), uintptr(winW), uintptr(winH), 0x0004)

	w.createControls(hInst)
	w.addTrayIcon()
	defer w.removeTrayIcon()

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

func (w *Win32Controller) NotifyUpdate() {
	if w.hwnd != 0 {
		procPostMessageW.Call(w.hwnd, wmRefreshUI, 0, 0)
	}
}

func (w *Win32Controller) Close() {
	if w.hwnd != 0 {
		procPostMessageW.Call(w.hwnd, wmDestroy, 0, 0)
	}
}

func (w *Win32Controller) createControls(hInst uintptr) {
	btnClass, _ := syscall.UTF16PtrFromString("BUTTON")
	makeBtn := func(text string, id uintptr, x, y, width, height int32) uintptr {
		t, _ := syscall.UTF16PtrFromString(text)
		h, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(btnClass)),
			uintptr(unsafe.Pointer(t)),
			wsChild|wsVisible|wsTabStop|bsPushButton,
			uintptr(w.s(x)), uintptr(w.s(y)), uintptr(w.s(width)), uintptr(w.s(height)),
			w.hwnd, id, hInst, 0,
		)
		font := w.createFont(12, 500)
		procSendMessageW.Call(h, wmSetFont, font, 1)
		return h
	}
	w.btnCopyCode = makeBtn(w.str.BtnCopyCode, idBtnCopyCode, 28, 198, 182, 34)
	w.btnRefreshCode = makeBtn(w.str.BtnRefreshCode, idBtnRefreshCode, 220, 198, 182, 34)
	w.btnToggleLegacy = makeBtn(w.str.BtnShowLegacy, idBtnToggleLegacy, 28, 510, 240, 32)
	w.btnCopyLegacy = makeBtn(w.str.BtnCopyLegacy, idBtnCopyLegacy, 278, 510, 124, 32)

	// Custom 5G Relay URL edit box + Apply / Default buttons
	snap := w.cb.GetSnapshot()
	editClass, _ := syscall.UTF16PtrFromString("EDIT")
	relayInit, _ := syscall.UTF16PtrFromString(snap.RelayURL)
	w.editRelayURL, _, _ = procCreateWindowExW.Call(
		wsExClientEdge,
		uintptr(unsafe.Pointer(editClass)),
		uintptr(unsafe.Pointer(relayInit)),
		wsChild|wsVisible|wsTabStop|wsBorder|esAutoHScroll,
		uintptr(w.s(38)), uintptr(w.s(576)), uintptr(w.s(228)), uintptr(w.s(26)),
		w.hwnd, idEditRelayURL, hInst, 0,
	)
	editFont := w.createFont(11, 400)
	procSendMessageW.Call(w.editRelayURL, wmSetFont, editFont, 1)
	w.btnApplyRelay = makeBtn(w.str.BtnApplyRelay, idBtnApplyRelay, 272, 575, 56, 28)
	w.btnResetRelay = makeBtn(w.str.BtnDefaultRelay, idBtnResetRelay, 334, 575, 58, 28)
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
		snap := w.cb.GetSnapshot()
		w.setRelayEditText(snap.RelayURL)
		w.relayToast = w.str.RelaySavedToast
		w.relayToastOK = true
	}
	procInvalidateRect.Call(w.hwnd, 0, 1)
}

func (w *Win32Controller) addTrayIcon() {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.hwnd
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
	nid.hWnd = w.hwnd
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (w *Win32Controller) showTrayMenu() {
	snap := w.cb.GetSnapshot()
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
	addItem(idMenuQuit, w.str.MenuQuit, false)

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindowUI.Call(w.hwnd)
	procTrackPopupMenu.Call(hMenu, tpmRightBtn|tpmBottom, uintptr(pt.x), uintptr(pt.y), 0, w.hwnd, 0)
}

func (w *Win32Controller) paintCard() {
	snap := w.cb.GetSnapshot()
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(w.hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer procEndPaint.Call(w.hwnd, uintptr(unsafe.Pointer(&ps)))

	procSetBkMode.Call(hdc, transparentBk)

	// Header title, LAN/5G status & embedded Agent Cockpit (ade.v1) status
	w.drawText(hdc, w.str.HeaderTitle, 28, 16, 374, 44, 20, 700, rgb(29, 29, 31), dtLeft|dtSingleLine)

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
	w.drawText(hdc, statusLabel, 28, 46, 404, 66, 12, 600, statusColor, dtLeft|dtSingleLine)

	agentLabel := w.str.FormatAgentStatus(snap.AgentReady, snap.DetectedCLICount)
	agentColor := rgb(110, 110, 115)
	if snap.AgentReady {
		agentColor = rgb(0, 102, 204)
	}
	w.drawText(hdc, agentLabel, 28, 68, 404, 88, 11, 600, agentColor, dtLeft|dtSingleLine)

	// 6-Digit Pairing Code Card box
	w.drawRoundedBox(hdc, 28, 96, 402, 184, rgb(255, 255, 255), rgb(225, 228, 234))
	w.drawText(hdc, w.str.CodeCardTitle, 42, 106, 388, 126, 12, 500, rgb(110, 110, 115), dtLeft|dtSingleLine)
	w.drawText(hdc, snap.Code.FormattedCode(), 42, 126, 260, 174, 34, 700, rgb(0, 122, 255), dtLeft|dtSingleLine)
	countdown := fmt.Sprintf(w.str.CodeRefreshFmt, snap.Code.RemainingSeconds)
	if snap.Code.IsRateLimited {
		countdown = fmt.Sprintf(w.str.CodeCooldownFmt, snap.Code.CooldownRemainingSeconds)
	}
	w.drawText(hdc, countdown, 260, 140, 392, 166, 12, 600, rgb(90, 90, 96), dtCenter|dtSingleLine)

	// QR Code Card
	w.drawRoundedBox(hdc, 28, 242, 402, 498, rgb(255, 255, 255), rgb(225, 228, 234))
	w.drawText(hdc, w.str.QRPrompt, 40, 250, 390, 272, 12, 500, rgb(110, 110, 115), dtCenter|dtSingleLine)
	w.drawQRBitmap(hdc, snap.PairingURI, 112, 276, 206)
	if w.showLegacySecret {
		w.drawText(hdc, fmt.Sprintf(w.str.LegacyShownFmt, snap.RFBSecret, snap.RFBPort), 36, 468, 394, 492, 11, 600, rgb(29, 29, 31), dtCenter|dtSingleLine)
	} else {
		w.drawText(hdc, w.str.LegacyHiddenHint, 36, 466, 394, 494, 10, 400, rgb(110, 110, 115), dtCenter|dtWordBreak)
	}

	// Custom 5G Relay URL Card
	w.drawRoundedBox(hdc, 28, 550, 402, 628, rgb(255, 255, 255), rgb(225, 228, 234))
	w.drawText(hdc, w.str.RelaySectionLabel, 38, 557, 392, 574, 11, 600, rgb(70, 70, 76), dtLeft|dtSingleLine)
	if w.relayToast != "" {
		col := rgb(24, 138, 61)
		if !w.relayToastOK {
			col = rgb(196, 43, 28)
		}
		w.drawText(hdc, w.relayToast, 38, 607, 392, 624, 10, 600, col, dtLeft|dtSingleLine)
	} else if snap.RelayOverriddenByEnv {
		w.drawText(hdc, w.str.RelayEnvHint, 38, 607, 392, 624, 10, 500, rgb(180, 100, 0), dtLeft|dtSingleLine)
	}

	// Honest user-mode scope note
	w.drawText(hdc, w.str.ScopeNote, 28, 636, 402, 704, 10, 400, rgb(110, 110, 115), dtLeft|dtWordBreak)
}

func (w *Win32Controller) drawQRBitmap(hdc uintptr, uri string, x, y, drawSize int32) {
	if uri == "" {
		return
	}
	w.qrMu.Lock()
	if uri != w.lastQRText {
		if qr, err := pairing.EncodeQR([]byte(uri)); err == nil {
			px, qw, qh := qr.ToBGRA32(4, 2)
			w.qrPixels = px
			w.qrWidth = qw
			w.qrHeight = qh
			w.lastQRText = uri
		}
	}
	pixels, qw, qh := w.qrPixels, w.qrWidth, w.qrHeight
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
	procStretchDIBits.Call(
		hdc,
		uintptr(w.s(x)), uintptr(w.s(y)), uintptr(w.s(drawSize)), uintptr(w.s(drawSize)),
		0, 0, uintptr(qw), uintptr(qh),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bi)),
		0,
		0x00CC0020, // SRCCOPY
	)
}

func (w *Win32Controller) drawRoundedBox(hdc uintptr, x1, y1, x2, y2 int32, fillColor, borderColor uintptr) {
	brush, _, _ := procCreateSolidBrush.Call(fillColor)
	pen, _, _ := procCreatePen.Call(0, 1, borderColor)
	oldB, _, _ := procSelectObjectUI.Call(hdc, brush)
	oldP, _, _ := procSelectObjectUI.Call(hdc, pen)
	procRoundRect.Call(hdc, uintptr(w.s(x1)), uintptr(w.s(y1)), uintptr(w.s(x2)), uintptr(w.s(y2)), uintptr(w.s(14)), uintptr(w.s(14)))
	procSelectObjectUI.Call(hdc, oldB)
	procSelectObjectUI.Call(hdc, oldP)
	procDeleteObjectUI.Call(brush)
	procDeleteObjectUI.Call(pen)
}

func (w *Win32Controller) createFont(ptSize int32, weight int32) uintptr {
	face, _ := syscall.UTF16PtrFromString("Segoe UI")
	height := -((ptSize * w.dpi) / 72)
	f, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(face)),
	)
	return f
}

func (w *Win32Controller) drawText(hdc uintptr, text string, l, t, r, b, ptSize, weight int32, col, flags uintptr) {
	font := w.createFont(ptSize, weight)
	oldF, _, _ := procSelectObjectUI.Call(hdc, font)
	procSetTextColor.Call(hdc, col)
	rc := rect{left: w.s(l), top: w.s(t), right: w.s(r), bottom: w.s(b)}
	u16, _ := syscall.UTF16FromString(text)
	if len(u16) > 1 {
		procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)-1), uintptr(unsafe.Pointer(&rc)), flags)
	}
	procSelectObjectUI.Call(hdc, oldF)
	procDeleteObjectUI.Call(font)
}

func win32WndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	activeWinUIMu.Lock()
	w := activeWinUI
	activeWinUIMu.Unlock()

	if w != nil {
		switch msg {
		case wmPaint:
			w.paintCard()
			return 0
		case wmTimer, wmRefreshUI:
			procInvalidateRect.Call(hwnd, 0, 1)
			return 0
		case wmClose:
			// Hide to system tray instead of quitting
			procShowWindowUI.Call(hwnd, swHide)
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		case wmTrayIcon:
			switch uint32(lParam) {
			case wmLButtonUp:
				procShowWindowUI.Call(hwnd, swRestore)
				procSetForegroundWindowUI.Call(hwnd)
				procInvalidateRect.Call(hwnd, 0, 1)
			case wmRButtonUp:
				w.showTrayMenu()
			}
			return 0
		case wmCommand:
			cmdID := uint16(wParam & 0xFFFF)
			switch cmdID {
			case idMenuShowCard:
				procShowWindowUI.Call(hwnd, swRestore)
				procSetForegroundWindowUI.Call(hwnd)
				procInvalidateRect.Call(hwnd, 0, 1)
			case idMenuCopyCode, idBtnCopyCode:
				if w.cb.CopySixDigitCode != nil {
					w.cb.CopySixDigitCode()
				}
			case idBtnRefreshCode:
				if w.cb.RefreshSixDigit != nil {
					w.cb.RefreshSixDigit()
				}
				procInvalidateRect.Call(hwnd, 0, 1)
			case idBtnToggleLegacy:
				w.showLegacySecret = !w.showLegacySecret
				label := w.str.BtnShowLegacy
				if w.showLegacySecret {
					label = w.str.BtnHideLegacy
				}
				p, _ := syscall.UTF16PtrFromString(label)
				procSetWindowTextW.Call(w.btnToggleLegacy, uintptr(unsafe.Pointer(p)))
				procInvalidateRect.Call(hwnd, 0, 1)
			case idBtnCopyLegacy:
				if w.cb.CopyLegacyPasscode != nil {
					w.cb.CopyLegacyPasscode()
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
