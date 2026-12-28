package capture

import "sync"

// StubCapturer is a pure-Go headless capturer available on all platforms for unit & E2E tests.
type StubCapturer struct {
	mu    sync.Mutex
	frame *Frame
}

// NewStubCapturer creates a synthetic BGRA32 test capturer filled with a deterministic pattern.
func NewStubCapturer(width, height int) *StubCapturer {
	if width <= 0 {
		width = 320
	}
	if height <= 0 {
		height = 240
	}
	pixels := make([]byte, width*height*4)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			off := (y*width + x) * 4
			pixels[off+0] = byte((x + y) & 0xFF) // B
			pixels[off+1] = byte((y * 2) & 0xFF) // G
			pixels[off+2] = byte((x * 2) & 0xFF) // R
			pixels[off+3] = 0xFF                 // X
		}
	}
	return &StubCapturer{
		frame: &Frame{Width: width, Height: height, Stride: width * 4, Pixels: pixels},
	}
}

func (s *StubCapturer) SetFrame(f *Frame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frame = f.Clone()
}

func (s *StubCapturer) PaintRect(r Rect, b, g, rr byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.frame.Clone()
	for y := r.Y; y < r.Y+r.H && y < next.Height; y++ {
		if y < 0 {
			continue
		}
		for x := r.X; x < r.X+r.W && x < next.Width; x++ {
			if x < 0 {
				continue
			}
			off := y*next.Stride + x*4
			next.Pixels[off+0] = b
			next.Pixels[off+1] = g
			next.Pixels[off+2] = rr
			next.Pixels[off+3] = 0xFF
		}
	}
	s.frame = next
}

func (s *StubCapturer) Capture() (*Frame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frame.Clone(), nil
}

func (s *StubCapturer) CaptureNoErr() *Frame {
	f, _ := s.Capture()
	return f
}

func (s *StubCapturer) Size() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frame.Width, s.frame.Height
}

func (s *StubCapturer) BackendName() string { return "stub" }
func (s *StubCapturer) Close() error        { return nil }
