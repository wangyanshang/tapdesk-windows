package capture

import (
	"testing"
	"time"
)

func TestDiffFramesAndAdaptivePacer(t *testing.T) {
	stub := NewStubCapturer(256, 128)
	f1, _ := stub.Capture()
	f2, _ := stub.Capture()
	if rects := DiffFrames(f1, f2, 64); len(rects) != 0 {
		t.Fatalf("identical frames should produce 0 dirty rects, got %d", len(rects))
	}

	// Mutate 2 horizontally adjacent 64x64 tiles -> must merge into 1 128x64 rect
	stub.PaintRect(Rect{X: 10, Y: 10, W: 80, H: 20}, 0xFF, 0x00, 0x00)
	f3, _ := stub.Capture()
	rects := DiffFrames(f1, f3, 64)
	if len(rects) != 1 || rects[0].X != 0 || rects[0].Y != 0 || rects[0].W != 128 || rects[0].H != 64 {
		t.Fatalf("expected merged 128x64 rect, got %+v", rects)
	}

	// Adaptive pacer stays within [15, 30] fps and scales down when bandwidth exceeds target
	p := NewAdaptivePacer(15, 30, 1_000_000)
	p.windowStart = time.Now().Add(-2 * time.Second)
	p.windowBytes = 2_000_000
	p.RecordSentBytes(1024)
	if fps := p.CurrentFPS(); fps < 15 || fps >= 30 {
		t.Fatalf("expected pacer to step down below 30 fps under heavy load, got %d", fps)
	}
}
