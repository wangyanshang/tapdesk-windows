package input

import "sync"

const (
	ButtonLeft        uint8 = 1 << 0
	ButtonMiddle      uint8 = 1 << 1
	ButtonRight       uint8 = 1 << 2
	ButtonScrollUp    uint8 = 1 << 3
	ButtonScrollDown  uint8 = 1 << 4
	ButtonScrollLeft  uint8 = 1 << 5
	ButtonScrollRight uint8 = 1 << 6

	WheelDelta int32 = 120
)

// Backend is the low-level OS input dispatch target (Win32 SendInput on Windows, mock in tests).
type Backend interface {
	MoveMouseAbsolute(x, y, fbW, fbH int)
	MouseButton(button uint8, down bool)
	MouseWheel(vertical bool, delta int32)
	KeyVK(vk, scan uint16, extended, down bool)
	KeyUnicode(r rune, down bool)
}

// DesktopAwareBackend is an optional Backend extension that accepts the captured monitor's
// virtual-desktop origin and size for accurate multi-monitor and mixed-DPI pointer mapping.
type DesktopAwareBackend interface {
	MoveMouseAbsoluteRect(x, y, fbW, fbH, originX, originY, capW, capH int)
}

// Injector handles RFB pointer & keyboard events while tracking all pressed buttons and keys
// so FlushAll() guarantees zero stuck modifiers or mouse buttons on disconnect/timeout.
type Injector struct {
	mu           sync.Mutex
	backend      Backend
	heldButtons  uint8
	prevWheel    uint8
	heldKeySyms  map[uint32]KeyMapping
}

// NewInjector wraps backend with stuck-key / stuck-button tracking.
func NewInjector(backend Backend) *Injector {
	return &Injector{
		backend:     backend,
		heldKeySyms: make(map[uint32]KeyMapping),
	}
}

// PointerEvent processes an RFB PointerEvent (buttonMask, x, y) assuming origin (0, 0).
func (in *Injector) PointerEvent(mask uint8, x, y uint16, fbW, fbH int) {
	in.PointerEventInRect(mask, x, y, fbW, fbH, 0, 0, fbW, fbH)
}

// PointerEventInRect processes an RFB PointerEvent mapped into the captured monitor desktop rectangle.
func (in *Injector) PointerEventInRect(mask uint8, x, y uint16, fbW, fbH, originX, originY, capW, capH int) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.backend == nil {
		return
	}

	if dab, ok := in.backend.(DesktopAwareBackend); ok {
		dab.MoveMouseAbsoluteRect(int(x), int(y), fbW, fbH, originX, originY, capW, capH)
	} else {
		in.backend.MoveMouseAbsolute(int(x), int(y), fbW, fbH)
	}

	// Discrete physical buttons (left, middle, right)
	for _, btn := range [3]uint8{ButtonLeft, ButtonMiddle, ButtonRight} {
		wasDown := (in.heldButtons & btn) != 0
		nowDown := (mask & btn) != 0
		if nowDown != wasDown {
			in.backend.MouseButton(btn, nowDown)
		}
	}
	in.heldButtons = mask & (ButtonLeft | ButtonMiddle | ButtonRight)

	// Wheel edges: trigger on rising edge (0 -> 1) of RFB wheel bits 3..6
	wheelNow := mask & (ButtonScrollUp | ButtonScrollDown | ButtonScrollLeft | ButtonScrollRight)
	rising := wheelNow &^ in.prevWheel
	in.prevWheel = wheelNow

	if rising&ButtonScrollUp != 0 {
		in.backend.MouseWheel(true, WheelDelta)
	}
	if rising&ButtonScrollDown != 0 {
		in.backend.MouseWheel(true, -WheelDelta)
	}
	if rising&ButtonScrollLeft != 0 {
		in.backend.MouseWheel(false, -WheelDelta)
	}
	if rising&ButtonScrollRight != 0 {
		in.backend.MouseWheel(false, WheelDelta)
	}
}

// KeyEvent processes an RFB KeyEvent (down, keysym).
func (in *Injector) KeyEvent(down bool, keysym uint32) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.backend == nil {
		return
	}
	km, ok := MapKeySym(keysym)
	if !ok {
		return
	}
	if down {
		in.heldKeySyms[keysym] = km
	} else {
		delete(in.heldKeySyms, keysym)
	}
	if km.UseUnicode {
		in.backend.KeyUnicode(km.Unicode, down)
	} else {
		in.backend.KeyVK(km.VK, km.ScanCode, km.Extended, down)
	}
}

// FlushAll unconditionally releases every held mouse button and every held key/modifier.
// Must be called whenever an RFB session disconnects or times out.
func (in *Injector) FlushAll() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.backend == nil {
		in.heldButtons = 0
		in.prevWheel = 0
		clear(in.heldKeySyms)
		return
	}

	for _, btn := range [3]uint8{ButtonLeft, ButtonMiddle, ButtonRight} {
		if in.heldButtons&btn != 0 {
			in.backend.MouseButton(btn, false)
		}
	}
	in.heldButtons = 0
	in.prevWheel = 0

	for sym, km := range in.heldKeySyms {
		if km.UseUnicode {
			in.backend.KeyUnicode(km.Unicode, false)
		} else {
			in.backend.KeyVK(km.VK, km.ScanCode, km.Extended, false)
		}
		delete(in.heldKeySyms, sym)
	}
}

// HeldCounts returns the count of currently held mouse buttons and keys (for diagnostics/tests).
func (in *Injector) HeldCounts() (buttons int, keys int) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, btn := range [3]uint8{ButtonLeft, ButtonMiddle, ButtonRight} {
		if in.heldButtons&btn != 0 {
			buttons++
		}
	}
	return buttons, len(in.heldKeySyms)
}
