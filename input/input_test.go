package input

import "testing"

func TestKeySymMappingAndStuckStateFlush(t *testing.T) {
	// Verify key mappings: modifiers, arrows, function keys, ASCII, CJK Unicode
	cases := []struct {
		sym        uint32
		wantVK     uint16
		wantUni    rune
		useUnicode bool
	}{
		{0xFFE1, VKLShift, 0, false},
		{0xFFE3, VKLControl, 0, false},
		{0xFFE7, VKLWin, 0, false},
		{0xFFE9, VKLMenu, 0, false},
		{0xFF0D, VKReturn, 0, false},
		{0xFF52, VKUp, 0, false},
		{0xFFBE, VKF1, 0, false},
		{'c', 'C', 0, false},
		{0x01000000 | '中', 0, '中', true},
		{0x01000000 | '文', 0, '文', true},
	}
	for _, tc := range cases {
		km, ok := MapKeySym(tc.sym)
		if !ok {
			t.Fatalf("MapKeySym(0x%X) failed", tc.sym)
		}
		if km.UseUnicode != tc.useUnicode {
			t.Fatalf("sym 0x%X useUnicode=%v want %v", tc.sym, km.UseUnicode, tc.useUnicode)
		}
		if tc.useUnicode && km.Unicode != tc.wantUni {
			t.Fatalf("sym 0x%X unicode=%q want %q", tc.sym, km.Unicode, tc.wantUni)
		}
		if !tc.useUnicode && km.VK != tc.wantVK {
			t.Fatalf("sym 0x%X VK=0x%X want 0x%X", tc.sym, km.VK, tc.wantVK)
		}
	}

	backend := &RecordingBackend{}
	inj := NewInjector(backend)

	// Press left button, wheel up & right, hold Ctrl + Shift + '中'
	inj.PointerEvent(ButtonLeft|ButtonScrollUp|ButtonScrollRight, 100, 200, 1920, 1080)
	inj.PointerEvent(ButtonLeft, 120, 220, 1920, 1080) // release wheel bits, keep left held (drag)
	inj.KeyEvent(true, 0xFFE3)                         // Ctrl down
	inj.KeyEvent(true, 0xFFE1)                         // Shift down
	inj.KeyEvent(true, 0x01000000|'中')                // CJK down

	heldBtns, heldKeys := inj.HeldCounts()
	if heldBtns != 1 || heldKeys != 3 {
		t.Fatalf("expected 1 held button & 3 held keys, got %d / %d", heldBtns, heldKeys)
	}

	// Simulate abrupt disconnect -> FlushAll MUST release all held buttons & keys
	inj.FlushAll()
	heldBtns, heldKeys = inj.HeldCounts()
	if heldBtns != 0 || heldKeys != 0 {
		t.Fatalf("FlushAll left stuck state: btns=%d keys=%d", heldBtns, heldKeys)
	}

	events := backend.Snapshot()
	var gotWheelUp, gotWheelRight, gotLeftUp, gotCtrlUp, gotShiftUp, gotCJKUp bool
	for _, ev := range events {
		if ev.Kind == "wheel" && ev.Vertical && ev.Delta == WheelDelta {
			gotWheelUp = true
		}
		if ev.Kind == "wheel" && !ev.Vertical && ev.Delta == WheelDelta {
			gotWheelRight = true
		}
		if ev.Kind == "button" && ev.Button == ButtonLeft && !ev.Down {
			gotLeftUp = true
		}
		if ev.Kind == "vk" && ev.VK == VKLControl && !ev.Down {
			gotCtrlUp = true
		}
		if ev.Kind == "vk" && ev.VK == VKLShift && !ev.Down {
			gotShiftUp = true
		}
		if ev.Kind == "unicode" && ev.Unicode == '中' && !ev.Down {
			gotCJKUp = true
		}
	}
	if !gotWheelUp || !gotWheelRight || !gotLeftUp || !gotCtrlUp || !gotShiftUp || !gotCJKUp {
		t.Fatalf("missing expected input/flush events: up=%v right=%v leftUp=%v ctrlUp=%v shiftUp=%v cjkUp=%v",
			gotWheelUp, gotWheelRight, gotLeftUp, gotCtrlUp, gotShiftUp, gotCJKUp)
	}
}
