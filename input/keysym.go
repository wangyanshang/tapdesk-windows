package input

// Win32 Virtual-Key constants (clean-room standard WinUser.h values).
const (
	VKBack       uint16 = 0x08
	VKTab        uint16 = 0x09
	VKReturn     uint16 = 0x0D
	VKPause      uint16 = 0x13
	VKCapital    uint16 = 0x14
	VKEscape     uint16 = 0x1B
	VKSpace      uint16 = 0x20
	VKPrior      uint16 = 0x21 // PageUp
	VKNext       uint16 = 0x22 // PageDown
	VKEnd        uint16 = 0x23
	VKHome       uint16 = 0x24
	VKLeft       uint16 = 0x25
	VKUp         uint16 = 0x26
	VKRight      uint16 = 0x27
	VKDown       uint16 = 0x28
	VKSnapshot   uint16 = 0x2C // PrintScreen
	VKInsert     uint16 = 0x2D
	VKDelete     uint16 = 0x2E
	VKLWin       uint16 = 0x5B
	VKRWin       uint16 = 0x5C
	VKApps       uint16 = 0x5D
	VKNumPad0    uint16 = 0x60
	VKMultiply   uint16 = 0x6A
	VKAdd        uint16 = 0x6B
	VKSubtract   uint16 = 0x6D
	VKDecimal    uint16 = 0x6E
	VKDivide     uint16 = 0x6F
	VKF1         uint16 = 0x70
	VKNumLock    uint16 = 0x90
	VKScroll     uint16 = 0x91
	VKLShift     uint16 = 0xA0
	VKRShift     uint16 = 0xA1
	VKLControl   uint16 = 0xA2
	VKRControl   uint16 = 0xA3
	VKLMenu      uint16 = 0xA4 // Left Alt
	VKRMenu      uint16 = 0xA5 // Right Alt
	VKOEM1       uint16 = 0xBA // ;:
	VKOEMPlus    uint16 = 0xBB // =+
	VKOEMComma   uint16 = 0xBC // ,<
	VKOEMMinus   uint16 = 0xBD // -_
	VKOEMPeriod  uint16 = 0xBE // .>
	VKOEM2       uint16 = 0xBF // /?
	VKOEM3       uint16 = 0xC0 // `~
	VKOEM4       uint16 = 0xDB // [{
	VKOEM5       uint16 = 0xDC // \|
	VKOEM6       uint16 = 0xDD // ]}
	VKOEM7       uint16 = 0xDE // '"
)

// KeyMapping describes how an X11 KeySym translates to a Windows SendInput event.
type KeyMapping struct {
	VK         uint16
	ScanCode   uint16
	Extended   bool
	UseUnicode bool
	Unicode    rune
}

// MapKeySym converts an X11 KeySym (RFC 6143 KeyEvent) to a Win32 VK/ScanCode
// or KEYEVENTF_UNICODE fallback for CJK and non-ASCII UTF-8 characters.
func MapKeySym(keysym uint32) (KeyMapping, bool) {
	// 1. Standard X11 Unicode KeySym: 0x01000000 | Unicode scalar
	if keysym >= 0x01000000 && keysym <= 0x0110FFFF {
		r := rune(keysym - 0x01000000)
		if r > 0 {
			return KeyMapping{UseUnicode: true, Unicode: r}, true
		}
		return KeyMapping{}, false
	}

	// 2. Control, navigation, modifier, function & keypad keys (0xFF00..0xFFFF)
	if keysym >= 0xFF00 {
		switch keysym {
		case 0xFF08:
			return KeyMapping{VK: VKBack, ScanCode: 0x0E}, true
		case 0xFF09:
			return KeyMapping{VK: VKTab, ScanCode: 0x0F}, true
		case 0xFF0D:
			return KeyMapping{VK: VKReturn, ScanCode: 0x1C}, true
		case 0xFF13:
			return KeyMapping{VK: VKPause, ScanCode: 0x45}, true
		case 0xFF14:
			return KeyMapping{VK: VKScroll, ScanCode: 0x46}, true
		case 0xFF1B:
			return KeyMapping{VK: VKEscape, ScanCode: 0x01}, true
		case 0xFF50:
			return KeyMapping{VK: VKHome, ScanCode: 0x47, Extended: true}, true
		case 0xFF51:
			return KeyMapping{VK: VKLeft, ScanCode: 0x4B, Extended: true}, true
		case 0xFF52:
			return KeyMapping{VK: VKUp, ScanCode: 0x48, Extended: true}, true
		case 0xFF53:
			return KeyMapping{VK: VKRight, ScanCode: 0x4D, Extended: true}, true
		case 0xFF54:
			return KeyMapping{VK: VKDown, ScanCode: 0x50, Extended: true}, true
		case 0xFF55:
			return KeyMapping{VK: VKPrior, ScanCode: 0x49, Extended: true}, true
		case 0xFF56:
			return KeyMapping{VK: VKNext, ScanCode: 0x51, Extended: true}, true
		case 0xFF57:
			return KeyMapping{VK: VKEnd, ScanCode: 0x4F, Extended: true}, true
		case 0xFF61:
			return KeyMapping{VK: VKSnapshot, ScanCode: 0x37, Extended: true}, true
		case 0xFF63:
			return KeyMapping{VK: VKInsert, ScanCode: 0x52, Extended: true}, true
		case 0xFF67:
			return KeyMapping{VK: VKApps, ScanCode: 0x5D, Extended: true}, true
		case 0xFF7F:
			return KeyMapping{VK: VKNumLock, ScanCode: 0x45, Extended: true}, true
		case 0xFF8D: // KP_Enter
			return KeyMapping{VK: VKReturn, ScanCode: 0x1C, Extended: true}, true
		case 0xFFAA:
			return KeyMapping{VK: VKMultiply, ScanCode: 0x37}, true
		case 0xFFAB:
			return KeyMapping{VK: VKAdd, ScanCode: 0x4E}, true
		case 0xFFAD:
			return KeyMapping{VK: VKSubtract, ScanCode: 0x4A}, true
		case 0xFFAE:
			return KeyMapping{VK: VKDecimal, ScanCode: 0x53}, true
		case 0xFFAF:
			return KeyMapping{VK: VKDivide, ScanCode: 0x35, Extended: true}, true
		case 0xFFE1:
			return KeyMapping{VK: VKLShift, ScanCode: 0x2A}, true
		case 0xFFE2:
			return KeyMapping{VK: VKRShift, ScanCode: 0x36}, true
		case 0xFFE3:
			return KeyMapping{VK: VKLControl, ScanCode: 0x1D}, true
		case 0xFFE4:
			return KeyMapping{VK: VKRControl, ScanCode: 0x1D, Extended: true}, true
		case 0xFFE5:
			return KeyMapping{VK: VKCapital, ScanCode: 0x3A}, true
		case 0xFFE7, 0xFFEB: // Meta_L / Super_L -> Left Win
			return KeyMapping{VK: VKLWin, ScanCode: 0x5B, Extended: true}, true
		case 0xFFE8, 0xFFEC: // Meta_R / Super_R -> Right Win
			return KeyMapping{VK: VKRWin, ScanCode: 0x5C, Extended: true}, true
		case 0xFFE9:
			return KeyMapping{VK: VKLMenu, ScanCode: 0x38}, true
		case 0xFFEA, 0xFE03:
			return KeyMapping{VK: VKRMenu, ScanCode: 0x38, Extended: true}, true
		case 0xFFFF:
			return KeyMapping{VK: VKDelete, ScanCode: 0x53, Extended: true}, true
		}
		// F1..F24 (0xFFBE..0xFFD5)
		if keysym >= 0xFFBE && keysym <= 0xFFD5 {
			idx := uint16(keysym - 0xFFBE)
			return KeyMapping{VK: VKF1 + idx}, true
		}
		// Keypad 0..9 (0xFFB0..0xFFB9)
		if keysym >= 0xFFB0 && keysym <= 0xFFB9 {
			idx := uint16(keysym - 0xFFB0)
			return KeyMapping{VK: VKNumPad0 + idx}, true
		}
		return KeyMapping{}, false
	}

	// 3. Printable ASCII (0x0020..0x007E) -> Win32 VK/ScanCode so shortcuts like Ctrl+C/Win+D work cleanly
	if keysym >= 0x20 && keysym <= 0x7E {
		ch := byte(keysym)
		if ch >= 'a' && ch <= 'z' {
			vk := uint16(ch - 'a' + 'A')
			return KeyMapping{VK: vk, ScanCode: asciiLetterScan(vk)}, true
		}
		if ch >= 'A' && ch <= 'Z' {
			vk := uint16(ch)
			return KeyMapping{VK: vk, ScanCode: asciiLetterScan(vk)}, true
		}
		if ch >= '0' && ch <= '9' {
			return KeyMapping{VK: uint16(ch), ScanCode: asciiDigitScan(ch)}, true
		}
		switch ch {
		case ' ':
			return KeyMapping{VK: VKSpace, ScanCode: 0x39}, true
		case ';', ':':
			return KeyMapping{VK: VKOEM1, ScanCode: 0x27}, true
		case '=', '+':
			return KeyMapping{VK: VKOEMPlus, ScanCode: 0x0D}, true
		case ',', '<':
			return KeyMapping{VK: VKOEMComma, ScanCode: 0x33}, true
		case '-', '_':
			return KeyMapping{VK: VKOEMMinus, ScanCode: 0x0C}, true
		case '.', '>':
			return KeyMapping{VK: VKOEMPeriod, ScanCode: 0x34}, true
		case '/', '?':
			return KeyMapping{VK: VKOEM2, ScanCode: 0x35}, true
		case '`', '~':
			return KeyMapping{VK: VKOEM3, ScanCode: 0x29}, true
		case '[', '{':
			return KeyMapping{VK: VKOEM4, ScanCode: 0x1A}, true
		case '\\', '|':
			return KeyMapping{VK: VKOEM5, ScanCode: 0x2B}, true
		case ']', '}':
			return KeyMapping{VK: VKOEM6, ScanCode: 0x1B}, true
		case '\'', '"':
			return KeyMapping{VK: VKOEM7, ScanCode: 0x28}, true
		// Shifted top-row symbols map to their digit VK so Shift+digit combinations behave cleanly
		case '!':
			return KeyMapping{VK: '1', ScanCode: 0x02}, true
		case '@':
			return KeyMapping{VK: '2', ScanCode: 0x03}, true
		case '#':
			return KeyMapping{VK: '3', ScanCode: 0x04}, true
		case '$':
			return KeyMapping{VK: '4', ScanCode: 0x05}, true
		case '%':
			return KeyMapping{VK: '5', ScanCode: 0x06}, true
		case '^':
			return KeyMapping{VK: '6', ScanCode: 0x07}, true
		case '&':
			return KeyMapping{VK: '7', ScanCode: 0x08}, true
		case '*':
			return KeyMapping{VK: '8', ScanCode: 0x09}, true
		case '(':
			return KeyMapping{VK: '9', ScanCode: 0x0A}, true
		case ')':
			return KeyMapping{VK: '0', ScanCode: 0x0B}, true
		}
	}

	// 4. Latin-1 (0x00A0..0x00FF) -> Unicode injection
	if keysym >= 0xA0 && keysym <= 0xFF {
		return KeyMapping{UseUnicode: true, Unicode: rune(keysym)}, true
	}

	return KeyMapping{}, false
}

func asciiDigitScan(ch byte) uint16 {
	if ch == '0' {
		return 0x0B
	}
	return uint16(0x02 + (ch - '1'))
}

func asciiLetterScan(vk uint16) uint16 {
	switch vk {
	case 'Q':
		return 0x10
	case 'W':
		return 0x11
	case 'E':
		return 0x12
	case 'R':
		return 0x13
	case 'T':
		return 0x14
	case 'Y':
		return 0x15
	case 'U':
		return 0x16
	case 'I':
		return 0x17
	case 'O':
		return 0x18
	case 'P':
		return 0x19
	case 'A':
		return 0x1E
	case 'S':
		return 0x1F
	case 'D':
		return 0x20
	case 'F':
		return 0x21
	case 'G':
		return 0x22
	case 'H':
		return 0x23
	case 'J':
		return 0x24
	case 'K':
		return 0x25
	case 'L':
		return 0x26
	case 'Z':
		return 0x2C
	case 'X':
		return 0x2D
	case 'C':
		return 0x2E
	case 'V':
		return 0x2F
	case 'B':
		return 0x30
	case 'N':
		return 0x31
	case 'M':
		return 0x32
	default:
		return 0
	}
}
