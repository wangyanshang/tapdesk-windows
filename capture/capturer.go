package capture

import (
	"bytes"
	"sync"
	"time"
)

// Frame holds a tightly packed 32-bit BGRA/BGRX framebuffer ([B, G, R, X] per pixel)
// together with the captured monitor's virtual-desktop origin and logical desktop dimensions.
type Frame struct {
	Width    int
	Height   int
	Stride   int    // bytes per row (>= Width*4)
	Pixels   []byte // len >= Height*Stride
	OriginX  int    // Virtual-desktop origin X of captured monitor (default 0)
	OriginY  int    // Virtual-desktop origin Y of captured monitor (default 0)
	DesktopW int    // Captured monitor virtual-desktop width (0 => Width)
	DesktopH int    // Captured monitor virtual-desktop height (0 => Height)
}

// Rect is a dirty rectangle in framebuffer pixel coordinates.
type Rect struct {
	X, Y, W, H int
}

// Capturer abstracts screen capture backends (DXGI Desktop Duplication + GDI BitBlt on Windows;
// synthetic frame generator on non-Windows test builds).
type Capturer interface {
	Capture() (*Frame, error)
	Size() (width, height int)
	BackendName() string
	Close() error
}

// Clone returns a deep copy of Frame with tightly packed Stride == Width*4.
func (f *Frame) Clone() *Frame {
	if f == nil {
		return nil
	}
	rowBytes := f.Width * 4
	dst := make([]byte, f.Height*rowBytes)
	if f.Stride == rowBytes && len(f.Pixels) >= len(dst) {
		copy(dst, f.Pixels[:len(dst)])
	} else {
		for y := 0; y < f.Height; y++ {
			copy(dst[y*rowBytes:(y+1)*rowBytes], f.Pixels[y*f.Stride:y*f.Stride+rowBytes])
		}
	}
	return &Frame{
		Width:    f.Width,
		Height:   f.Height,
		Stride:   rowBytes,
		Pixels:   dst,
		OriginX:  f.OriginX,
		OriginY:  f.OriginY,
		DesktopW: f.DesktopW,
		DesktopH: f.DesktopH,
	}
}

// ExtractRect copies rectangle r from f into a tightly packed BGRA32 byte slice.
func (f *Frame) ExtractRect(r Rect) []byte {
	if f == nil || r.W <= 0 || r.H <= 0 {
		return nil
	}
	rowBytes := r.W * 4
	out := make([]byte, r.H*rowBytes)
	for row := 0; row < r.H; row++ {
		srcOff := (r.Y+row)*f.Stride + r.X*4
		copy(out[row*rowBytes:(row+1)*rowBytes], f.Pixels[srcOff:srcOff+rowBytes])
	}
	return out
}

// DiffFrames compares prev and cur BGRA32 frames using a tile grid (tileSize px, default 64)
// and merges horizontally adjacent dirty tiles into clean rectangles.
// If prev is nil or dimensions changed, returns a single full-frame Rect.
func DiffFrames(prev, cur *Frame, tileSize int) []Rect {
	if cur == nil || cur.Width <= 0 || cur.Height <= 0 {
		return nil
	}
	if tileSize <= 0 {
		tileSize = 64
	}
	if prev == nil || prev.Width != cur.Width || prev.Height != cur.Height {
		return []Rect{{X: 0, Y: 0, W: cur.Width, H: cur.Height}}
	}

	cols := (cur.Width + tileSize - 1) / tileSize
	rows := (cur.Height + tileSize - 1) / tileSize
	dirtyCount := 0
	var rects []Rect

	for ty := 0; ty < rows; ty++ {
		y0 := ty * tileSize
		h := tileSize
		if y0+h > cur.Height {
			h = cur.Height - y0
		}

		runStart := -1
		for tx := 0; tx < cols; tx++ {
			x0 := tx * tileSize
			w := tileSize
			if x0+w > cur.Width {
				w = cur.Width - x0
			}
			if tileChanged(prev, cur, x0, y0, w, h) {
				dirtyCount++
				if runStart < 0 {
					runStart = tx
				}
			} else if runStart >= 0 {
				rx := runStart * tileSize
				rw := tx*tileSize - rx
				rects = append(rects, Rect{X: rx, Y: y0, W: rw, H: h})
				runStart = -1
			}
		}
		if runStart >= 0 {
			rx := runStart * tileSize
			rw := cur.Width - rx
			rects = append(rects, Rect{X: rx, Y: y0, W: rw, H: h})
		}
	}

	// If more than 75% of tiles changed, coalesce into a single full-frame rectangle for better Zlib compression.
	if dirtyCount > (cols*rows*3)/4 {
		return []Rect{{X: 0, Y: 0, W: cur.Width, H: cur.Height}}
	}
	return rects
}

func tileChanged(prev, cur *Frame, x, y, w, h int) bool {
	rowBytes := w * 4
	for row := 0; row < h; row++ {
		pOff := (y+row)*prev.Stride + x*4
		cOff := (y+row)*cur.Stride + x*4
		if !bytes.Equal(prev.Pixels[pOff:pOff+rowBytes], cur.Pixels[cOff:cOff+rowBytes]) {
			return true
		}
	}
	return false
}

// AdaptivePacer regulates frame delivery between minFPS (15) and maxFPS (30)
// while keeping wire throughput comfortably under mactap-relay's 2.5 MiB/s cap.
type AdaptivePacer struct {
	mu                 sync.Mutex
	minFPS             int
	maxFPS             int
	targetBytesPerSec  int64
	currentFPS         int
	windowStart        time.Time
	windowBytes        int64
	lastFrameAt        time.Time
}

// NewAdaptivePacer creates a pacer targeting 15–30 fps and <= targetBytesPerSec (default 1.6 MiB/s).
func NewAdaptivePacer(minFPS, maxFPS int, targetBytesPerSec int64) *AdaptivePacer {
	if minFPS <= 0 {
		minFPS = 15
	}
	if maxFPS < minFPS {
		maxFPS = 30
	}
	if targetBytesPerSec <= 0 {
		targetBytesPerSec = 1_600_000 // ~1.53 MiB/s soft target, well under 2.5 MiB/s relay cap
	}
	return &AdaptivePacer{
		minFPS:            minFPS,
		maxFPS:            maxFPS,
		targetBytesPerSec: targetBytesPerSec,
		currentFPS:        maxFPS,
		windowStart:       time.Now(),
	}
}

// RecordSentBytes updates the 1-second bandwidth window and adapts target FPS smoothly.
func (p *AdaptivePacer) RecordSentBytes(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if now.Sub(p.windowStart) >= time.Second {
		if p.windowBytes > p.targetBytesPerSec {
			if p.currentFPS > p.minFPS {
				p.currentFPS -= 3
				if p.currentFPS < p.minFPS {
					p.currentFPS = p.minFPS
				}
			}
		} else if p.windowBytes < (p.targetBytesPerSec*7)/10 {
			if p.currentFPS < p.maxFPS {
				p.currentFPS += 2
				if p.currentFPS > p.maxFPS {
					p.currentFPS = p.maxFPS
				}
			}
		}
		p.windowStart = now
		p.windowBytes = 0
	}
	p.windowBytes += int64(n)
	p.lastFrameAt = now
}

// CurrentFPS returns the active paced frame rate (15..30).
func (p *AdaptivePacer) CurrentFPS() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentFPS
}

// FrameInterval returns the delay between consecutive frames at the current FPS.
func (p *AdaptivePacer) FrameInterval() time.Duration {
	fps := p.CurrentFPS()
	if fps <= 0 {
		fps = 15
	}
	return time.Second / time.Duration(fps)
}
