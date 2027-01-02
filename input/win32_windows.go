//go:build windows && (amd64 || arm64)

package input

import (
	"errors"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	modUser32In          = syscall.NewLazyDLL("user32.dll")
	procSendInput        = modUser32In.NewProc("SendInput")
	procGetSystemMetrics = modUser32In.NewProc("GetSystemMetrics")
)

const (
	inputMouse    uint32 = 0
	inputKeyboard uint32 = 1

	mouseeventfMove        uint32 = 0x0001
	mouseeventfLeftDown    uint32 = 0x0002
	mouseeventfLeftUp      uint32 = 0x0004
	mouseeventfRightDown   uint32 = 0x0008
	mouseeventfRightUp     uint32 = 0x0010
	mouseeventfMiddleDown  uint32 = 0x0020
	mouseeventfMiddleUp    uint32 = 0x0040
	mouseeventfWheel       uint32 = 0x0800
	mouseeventfHWheel      uint32 = 0x1000
	mouseeventfVirtualDesk uint32 = 0x4000
	mouseeventfAbsolute    uint32 = 0x8000

	keyeventfExtendedKey uint32 = 0x0001
	keyeventfKeyUp       uint32 = 0x0002
	keyeventfUnicode     uint32 = 0x0004

	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
)

// Win32 64-bit INPUT structure (40 bytes: 4B type + 4B pad + 32B union).
type mouseInput struct {
	dx          int32
	dy          int32
	mouseData   uint32
	dwFlags     uint32
	time        uint32
	dwExtraInfo uintptr
}

type keybdInput struct {
	wVk         uint16
	wScan       uint16
	dwFlags     uint32
	time        uint32
	dwExtraInfo uintptr
	_pad        [8]byte // pad to match mouseInput union size (32B on 64-bit)
}

type inputMouseUnion struct {
	typ uint32
	_   uint32
	mi  mouseInput
}

type inputKeybdUnion struct {
	typ uint32
	_   uint32
	ki  keybdInput
}

// Compile-time assertions guaranteeing exact 64-bit WinUser.h INPUT size (40 bytes).
var (
	_ [40]byte = [unsafe.Sizeof(inputMouseUnion{})]byte{}
	_ [40]byte = [unsafe.Sizeof(inputKeybdUnion{})]byte{}
)

// Win32Backend dispatches remote input via user32.dll SendInput and tracks blocked events (UIPI).
type Win32Backend struct {
	telemetry SendInputTelemetry
}

// NewPlatformBackend returns the Win32 SendInput backend on Windows.
func NewPlatformBackend() Backend {
	return &Win32Backend{}
}

// RecentInputBlocked reports whether SendInput returned 0 events sent within window.
func (b *Win32Backend) RecentInputBlocked(window time.Duration) bool {
	return b.telemetry.RecentBlocked(window)
}

// LastInputBlock returns the timestamp and Win32 error code of the last blocked SendInput call.
func (b *Win32Backend) LastInputBlock() (time.Time, uint32) {
	return b.telemetry.LastBlock()
}

func (b *Win32Backend) sendInputChecked(op string, pInputs, cbSize uintptr) {
	nSent, _, lastErr := procSendInput.Call(1, pInputs, cbSize)
	if nSent == 0 {
		var code uint32
		var errno syscall.Errno
		if errors.As(lastErr, &errno) {
			code = uint32(errno)
		}
		b.telemetry.RecordFailure(op, code)
	}
}

func (b *Win32Backend) MoveMouseAbsolute(x, y, fbW, fbH int) {
	b.MoveMouseAbsoluteRect(x, y, fbW, fbH, 0, 0, fbW, fbH)
}

func (b *Win32Backend) MoveMouseAbsoluteRect(x, y, fbW, fbH, originX, originY, capW, capH int) {
	if fbW <= 0 {
		fbW = 1
	}
	if fbH <= 0 {
		fbH = 1
	}
	if capW <= 0 {
		capW = fbW
	}
	if capH <= 0 {
		capH = fbH
	}
	// Map captured monitor coordinates into virtual desktop normalized [0..65535] with pixel-center math.
	vxRaw, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	vyRaw, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	vwRaw, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	vhRaw, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)

	vx := int(int32(vxRaw))
	vy := int(int32(vyRaw))
	vw := int(int32(vwRaw))
	vh := int(int32(vhRaw))
	if vw <= 1 {
		vw = capW
	}
	if vh <= 1 {
		vh = capH
	}

	absX, absY := ComputeVirtualDesktopAbsoluteRect(x, y, fbW, fbH, originX, originY, capW, capH, vx, vy, vw, vh)

	inp := inputMouseUnion{
		typ: inputMouse,
		mi: mouseInput{
			dx:      absX,
			dy:      absY,
			dwFlags: mouseeventfMove | mouseeventfAbsolute | mouseeventfVirtualDesk,
		},
	}
	b.sendInputChecked("mouse_move", uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
}

func (b *Win32Backend) MouseButton(button uint8, down bool) {
	var flags uint32
	switch button {
	case ButtonLeft:
		if down {
			flags = mouseeventfLeftDown
		} else {
			flags = mouseeventfLeftUp
		}
	case ButtonMiddle:
		if down {
			flags = mouseeventfMiddleDown
		} else {
			flags = mouseeventfMiddleUp
		}
	case ButtonRight:
		if down {
			flags = mouseeventfRightDown
		} else {
			flags = mouseeventfRightUp
		}
	default:
		return
	}
	inp := inputMouseUnion{
		typ: inputMouse,
		mi:  mouseInput{dwFlags: flags},
	}
	b.sendInputChecked("mouse_button", uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
}

func (b *Win32Backend) MouseWheel(vertical bool, delta int32) {
	flags := mouseeventfWheel
	if !vertical {
		flags = mouseeventfHWheel
	}
	inp := inputMouseUnion{
		typ: inputMouse,
		mi: mouseInput{
			mouseData: uint32(delta),
			dwFlags:   flags,
		},
	}
	b.sendInputChecked("mouse_wheel", uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
}

func (b *Win32Backend) KeyVK(vk, scan uint16, extended, down bool) {
	var flags uint32
	if extended {
		flags |= keyeventfExtendedKey
	}
	if !down {
		flags |= keyeventfKeyUp
	}
	inp := inputKeybdUnion{
		typ: inputKeyboard,
		ki: keybdInput{
			wVk:     vk,
			wScan:   scan,
			dwFlags: flags,
		},
	}
	b.sendInputChecked("key_vk", uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
}

func (b *Win32Backend) KeyUnicode(r rune, down bool) {
	units := utf16.Encode([]rune{r})
	var flags uint32 = keyeventfUnicode
	if !down {
		flags |= keyeventfKeyUp
	}
	for _, u := range units {
		inp := inputKeybdUnion{
			typ: inputKeyboard,
			ki: keybdInput{
				wVk:     0,
				wScan:   u,
				dwFlags: flags,
			},
		}
		b.sendInputChecked("key_unicode", uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
	}
}
