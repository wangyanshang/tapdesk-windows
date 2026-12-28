package companion

import "math"

// WindowRect matches TapDesk Mac Companion MTV1Rect JSON schema byte-for-byte.
type WindowRect struct {
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Width  float64 `json:"width"`
	Height float64 `json:"height"`
}

// WindowFocusResult matches TapDesk Mac Companion WindowFocusResult JSON schema for Scheme C `windows.focus`.
type WindowFocusResult struct {
	WindowID       uint32
	AppName        string
	Title          string
	Frame          WindowRect
	DisplayBounds  WindowRect
	NormalizedRect WindowRect
}

// NormalizeWindowRect converts a top-left pixel window frame into [0,1]x[0,1] relative to displayBounds.
func NormalizeWindowRect(winFrame, displayBounds WindowRect) WindowRect {
	if displayBounds.Width <= 0 || displayBounds.Height <= 0 ||
		math.IsNaN(displayBounds.Width) || math.IsNaN(displayBounds.Height) ||
		math.IsInf(displayBounds.Width, 0) || math.IsInf(displayBounds.Height, 0) {
		return WindowRect{X: 0, Y: 0, Width: 1, Height: 1}
	}

	left := math.Max(winFrame.X, displayBounds.X)
	top := math.Max(winFrame.Y, displayBounds.Y)
	right := math.Min(winFrame.X+winFrame.Width, displayBounds.X+displayBounds.Width)
	bottom := math.Min(winFrame.Y+winFrame.Height, displayBounds.Y+displayBounds.Height)

	if right > left && bottom > top {
		nx := clamp01((left - displayBounds.X) / displayBounds.Width)
		ny := clamp01((top - displayBounds.Y) / displayBounds.Height)
		nw := math.Min(1.0-nx, math.Max(0.0, (right-left)/displayBounds.Width))
		nh := math.Min(1.0-ny, math.Max(0.0, (bottom-top)/displayBounds.Height))
		return WindowRect{X: nx, Y: ny, Width: nw, Height: nh}
	}

	nx := clamp01((winFrame.X - displayBounds.X) / displayBounds.Width)
	ny := clamp01((winFrame.Y - displayBounds.Y) / displayBounds.Height)
	nw := math.Min(1.0-nx, math.Max(0.0, math.Max(0, winFrame.Width)/displayBounds.Width))
	nh := math.Min(1.0-ny, math.Max(0.0, math.Max(0, winFrame.Height)/displayBounds.Height))
	return WindowRect{X: nx, Y: ny, Width: nw, Height: nh}
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
