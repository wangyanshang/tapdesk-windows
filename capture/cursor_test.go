package capture

import (
	"bytes"
	"testing"
)

func makeSolidBGRA(w, h int, b, g, r, a byte) []byte {
	out := make([]byte, w*h*4)
	for i := 0; i < w*h; i++ {
		out[i*4+0] = b
		out[i*4+1] = g
		out[i*4+2] = r
		out[i*4+3] = a
	}
	return out
}

func pxAt(buf []byte, stride, x, y int) [4]byte {
	off := y*stride + x*4
	return [4]byte{buf[off+0], buf[off+1], buf[off+2], buf[off+3]}
}

func TestCompositePointerBGRAMonochrome(t *testing.T) {
	// 4x1 monochrome cursor (total height = 2: 1 AND row + 1 XOR row).
	// Pixel 0: AND=0, XOR=0 -> black
	// Pixel 1: AND=0, XOR=1 -> white
	// Pixel 2: AND=1, XOR=0 -> transparent (keep 0x10,0x20,0x30)
	// Pixel 3: AND=1, XOR=1 -> invert (0xEF,0xDF,0xCF)
	// AND bits: 0,0,1,1 -> 0b00110000 = 0x30
	// XOR bits: 0,1,0,1 -> 0b01010000 = 0x50
	frame := makeSolidBGRA(6, 3, 0x10, 0x20, 0x30, 0xFF)
	shape := PointerShape{
		Type:   PointerShapeTypeMonochrome,
		Width:  4,
		Height: 2,
		Pitch:  1,
		Data:   []byte{0x30, 0x50},
	}
	CompositePointerBGRA(frame, 6, 3, 6*4, shape, 1, 1, true)

	if got := pxAt(frame, 24, 1, 1); got != [4]byte{0x00, 0x00, 0x00, 0xFF} {
		t.Fatalf("mono black = %v", got)
	}
	if got := pxAt(frame, 24, 2, 1); got != [4]byte{0xFF, 0xFF, 0xFF, 0xFF} {
		t.Fatalf("mono white = %v", got)
	}
	if got := pxAt(frame, 24, 3, 1); got != [4]byte{0x10, 0x20, 0x30, 0xFF} {
		t.Fatalf("mono transparent = %v", got)
	}
	if got := pxAt(frame, 24, 4, 1); got != [4]byte{0xEF, 0xDF, 0xCF, 0xFF} {
		t.Fatalf("mono invert = %v", got)
	}
	// Untouched neighbor.
	if got := pxAt(frame, 24, 0, 0); got != [4]byte{0x10, 0x20, 0x30, 0xFF} {
		t.Fatalf("neighbor modified = %v", got)
	}
}

func TestCompositePointerBGRAColorAndMaskedColor(t *testing.T) {
	frame := makeSolidBGRA(4, 2, 0x00, 0x00, 0xC8, 0xFF) // R=200, G=0, B=0
	colorShape := PointerShape{
		Type:   PointerShapeTypeColor,
		Width:  3,
		Height: 1,
		Pitch:  12,
		Data: []byte{
			0xFF, 0xFF, 0xFF, 0x00, // alpha=0 skip
			0x00, 0xFF, 0x00, 0x80, // ~50% green blend
			0x11, 0x22, 0x33, 0xFF, // opaque replace
		},
	}
	CompositePointerBGRA(frame, 4, 2, 16, colorShape, 0, 0, true)

	if got := pxAt(frame, 16, 0, 0); got != [4]byte{0x00, 0x00, 0xC8, 0xFF} {
		t.Fatalf("color alpha=0 = %v", got)
	}
	mid := pxAt(frame, 16, 1, 0)
	if mid[0] != 0 || mid[1] < 120 || mid[1] > 135 || mid[2] < 95 || mid[2] > 105 || mid[3] != 0xFF {
		t.Fatalf("color 50%% blend = %v", mid)
	}
	if got := pxAt(frame, 16, 2, 0); got != [4]byte{0x11, 0x22, 0x33, 0xFF} {
		t.Fatalf("color opaque = %v", got)
	}

	// Masked color: mask=0 replaces RGB; mask=0xFF XORs RGB with dst.
	frame2 := makeSolidBGRA(4, 2, 0x0F, 0xF0, 0xAA, 0xFF)
	masked := PointerShape{
		Type:   PointerShapeTypeMaskedColor,
		Width:  2,
		Height: 1,
		Pitch:  8,
		Data: []byte{
			0x12, 0x34, 0x56, 0x00, // replace
			0xFF, 0x0F, 0x55, 0xFF, // XOR
		},
	}
	CompositePointerBGRA(frame2, 4, 2, 16, masked, 1, 1, true)
	if got := pxAt(frame2, 16, 1, 1); got != [4]byte{0x12, 0x34, 0x56, 0xFF} {
		t.Fatalf("masked replace = %v", got)
	}
	if got := pxAt(frame2, 16, 2, 1); got != [4]byte{0xF0, 0xFF, 0xFF, 0xFF} {
		t.Fatalf("masked XOR = %v", got)
	}
}

func TestCompositePointerBGRAVisibilityClippingAndSafety(t *testing.T) {
	base := makeSolidBGRA(4, 4, 0x20, 0x40, 0x60, 0xFF)
	frame := append([]byte(nil), base...)
	shape := PointerShape{
		Type:   PointerShapeTypeColor,
		Width:  3,
		Height: 3,
		Pitch:  12,
		Data:   makeSolidBGRA(3, 3, 0xAA, 0xBB, 0xCC, 0xFF),
	}

	// visible=false leaves frame byte-identical.
	CompositePointerBGRA(frame, 4, 4, 16, shape, 1, 1, false)
	if !bytes.Equal(frame, base) {
		t.Fatal("visible=false must not modify frame")
	}

	// Negative top-left edge clipping (only bottom-right pixel lands at (0,0)).
	CompositePointerBGRA(frame, 4, 4, 16, shape, -2, -2, true)
	if got := pxAt(frame, 16, 0, 0); got != [4]byte{0xAA, 0xBB, 0xCC, 0xFF} {
		t.Fatalf("clipped top-left pixel (0,0) = %v", got)
	}
	if got := pxAt(frame, 16, 1, 0); got != [4]byte{0x20, 0x40, 0x60, 0xFF} {
		t.Fatalf("clipped pixel (1,0) should stay untouched, got %v", got)
	}

	// Bottom-right edge clipping (only top-left pixel lands at (3,3)).
	CompositePointerBGRA(frame, 4, 4, 16, shape, 3, 3, true)
	if got := pxAt(frame, 16, 3, 3); got != [4]byte{0xAA, 0xBB, 0xCC, 0xFF} {
		t.Fatalf("clipped bottom-right pixel (3,3) = %v", got)
	}

	// Completely off-screen and truncated buffers must never panic.
	CompositePointerBGRA(frame, 4, 4, 16, shape, -100, -100, true)
	CompositePointerBGRA(frame, 4, 4, 16, shape, 100, 100, true)
	trunc := shape
	trunc.Data = shape.Data[:2]
	CompositePointerBGRA(frame, 4, 4, 16, trunc, 0, 0, true)
	CompositePointerBGRA(frame[:4], 4, 4, 16, shape, 0, 0, true)
}
