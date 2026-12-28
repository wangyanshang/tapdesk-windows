//go:build windows

package input

import (
	"syscall"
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

// Win32Backend dispatches remote input via user32.dll SendInput.
type Win32Backend struct{}

// NewPlatformBackend returns the Win32 SendInput backend on Windows.
func NewPlatformBackend() Backend {
	return &Win32Backend{}
}

func (b *Win32Backend) MoveMouseAbsolute(x, y, fbW, fbH int) {
	if fbW <= 0 {
		fbW = 1
	}
	if fbH <= 0 {
		fbH = 1
	}
	// Map primary display pixel coordinates (x, y) into virtual desktop normalized [0..65535].
	vxRaw, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	vyRaw, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	vwRaw, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	vhRaw, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)

	vx := int(int32(vxRaw))
	vy := int(int32(vyRaw))
	vw := int(int32(vwRaw))
	vh := int(int32(vhRaw))
	if vw <= 1 {
		vw = fbW
	}
	if vh <= 1 {
		vh = fbH
	}

	absX := int32(((x - vx) * 65535) / maxInt(1, vw-1))
	absY := int32(((y - vy) * 65535) / maxInt(1, vh-1))
	if absX < 0 {
		absX = 0
	}
	if absX > 65535 {
		absX = 65535
	}
	if absY < 0 {
		absY = 0
	}
	if absY > 65535 {
		absY = 65535
	}

	inp := inputMouseUnion{
		typ: inputMouse,
		mi: mouseInput{
			dx:      absX,
			dy:      absY,
			dwFlags: mouseeventfMove | mouseeventfAbsolute | mouseeventfVirtualDesk,
		},
	}
	procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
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
	procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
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
	procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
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
	procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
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
		procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
