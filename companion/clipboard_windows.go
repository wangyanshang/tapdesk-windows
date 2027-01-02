//go:build windows

package companion

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	modUser32Clip = syscall.NewLazyDLL("user32.dll")
	modKernel32C  = syscall.NewLazyDLL("kernel32.dll")

	procOpenClipboard              = modUser32Clip.NewProc("OpenClipboard")
	procCloseClipboard             = modUser32Clip.NewProc("CloseClipboard")
	procEmptyClipboard             = modUser32Clip.NewProc("EmptyClipboard")
	procGetClipboardData           = modUser32Clip.NewProc("GetClipboardData")
	procSetClipboardData           = modUser32Clip.NewProc("SetClipboardData")
	procIsClipboardFormatAvailable = modUser32Clip.NewProc("IsClipboardFormatAvailable")
	procGetClipboardSequenceNumber = modUser32Clip.NewProc("GetClipboardSequenceNumber")
	procRegisterClipboardFormatW   = modUser32Clip.NewProc("RegisterClipboardFormatW")

	procGlobalAlloc  = modKernel32C.NewProc("GlobalAlloc")
	procGlobalFree   = modKernel32C.NewProc("GlobalFree")
	procGlobalLock   = modKernel32C.NewProc("GlobalLock")
	procGlobalUnlock = modKernel32C.NewProc("GlobalUnlock")
	procGlobalSize   = modKernel32C.NewProc("GlobalSize")
)

const (
	cfDIB         = 8
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

type Win32ClipboardBackend struct {
	mu        sync.Mutex
	ownerHWND atomic.Uintptr
	pngFmt    uintptr
}

func (b *Win32ClipboardBackend) SetOwnerHWND(hwnd uintptr) {
	b.ownerHWND.Store(hwnd)
}

func NewPlatformClipboardBackend() ClipboardBackend {
	name, _ := syscall.UTF16PtrFromString("PNG")
	fmtID, _, _ := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(name)))
	return &Win32ClipboardBackend{pngFmt: fmtID}
}

func (b *Win32ClipboardBackend) SequenceNumber() int {
	r, _, _ := procGetClipboardSequenceNumber.Call()
	return int(uint32(r))
}

func (b *Win32ClipboardBackend) openWithRetry() bool {
	owner := b.ownerHWND.Load()
	for i := 0; i < 6; i++ {
		hwnd := owner
		if i >= 3 {
			// Fall back to NULL owner if the UI window handle is transiently invalid/closing.
			hwnd = 0
		}
		r, _, _ := procOpenClipboard.Call(hwnd)
		if r != 0 {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return false
}

func (b *Win32ClipboardBackend) ReadText() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	avail, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText)
	if avail == 0 {
		return "", false
	}
	if !b.openWithRetry() {
		return "", false
	}
	defer procCloseClipboard.Call()

	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", false
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return "", false
	}
	defer procGlobalUnlock.Call(h)

	sz, _, _ := procGlobalSize.Call(h)
	if sz < 2 {
		return "", false
	}
	u16Len := int(sz / 2)
	raw := unsafe.Slice((*uint16)(uintptrToPtr(ptr)), u16Len)
	end := 0
	for end < len(raw) && raw[end] != 0 {
		end++
	}
	if end == 0 {
		return "", false
	}
	return string(utf16.Decode(raw[:end])), true
}

func (b *Win32ClipboardBackend) WriteText(text string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	u16 := utf16.Encode([]rune(text))
	u16 = append(u16, 0)
	byteLen := uintptr(len(u16) * 2)

	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return ErrClipboardWriteFailed
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return ErrClipboardWriteFailed
	}
	dst := unsafe.Slice((*uint16)(uintptrToPtr(ptr)), len(u16))
	copy(dst, u16)
	procGlobalUnlock.Call(hMem)

	if !b.openWithRetry() {
		procGlobalFree.Call(hMem)
		return ErrClipboardWriteFailed
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	r, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem)
	if r == 0 {
		procGlobalFree.Call(hMem)
		return ErrClipboardWriteFailed
	}
	return nil
}

func (b *Win32ClipboardBackend) ReadImagePNG() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if !b.openWithRetry() {
		return nil, false
	}
	defer procCloseClipboard.Call()

	// 1. Prefer native "PNG" clipboard format when present
	if b.pngFmt != 0 {
		if avail, _, _ := procIsClipboardFormatAvailable.Call(b.pngFmt); avail != 0 {
			if data, ok := readGlobalBytes(b.pngFmt); ok && len(data) > 8 {
				return data, true
			}
		}
	}
	// 2. Fallback to CF_DIB and encode as PNG
	if avail, _, _ := procIsClipboardFormatAvailable.Call(cfDIB); avail != 0 {
		if dib, ok := readGlobalBytes(cfDIB); ok {
			if pngOut, err := dibToPNG(dib); err == nil {
				return pngOut, true
			}
		}
	}
	return nil, false
}

func (b *Win32ClipboardBackend) WriteImagePNG(pngData []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dib, err := pngToDIB(pngData)
	if err != nil {
		return ErrClipboardInvalidImage
	}
	if !b.openWithRetry() {
		return ErrClipboardWriteFailed
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	if b.pngFmt != 0 {
		_ = setGlobalBytes(b.pngFmt, pngData)
	}
	if !setGlobalBytes(cfDIB, dib) {
		return ErrClipboardWriteFailed
	}
	return nil
}

func readGlobalBytes(format uintptr) ([]byte, bool) {
	h, _, _ := procGetClipboardData.Call(format)
	if h == 0 {
		return nil, false
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return nil, false
	}
	defer procGlobalUnlock.Call(h)
	sz, _, _ := procGlobalSize.Call(h)
	if sz == 0 {
		return nil, false
	}
	src := unsafe.Slice((*byte)(uintptrToPtr(ptr)), int(sz))
	out := make([]byte, int(sz))
	copy(out, src)
	return out, true
}

func setGlobalBytes(format uintptr, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if hMem == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	dst := unsafe.Slice((*byte)(uintptrToPtr(ptr)), len(data))
	copy(dst, data)
	procGlobalUnlock.Call(hMem)

	r, _, _ := procSetClipboardData.Call(format, hMem)
	if r == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	return true
}

func uintptrToPtr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

// pngToDIB converts PNG bytes to a 32-bit bottom-up BITMAPINFOHEADER + BGRA DIB for CF_DIB.
func pngToDIB(pngData []byte) ([]byte, error) {
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		return nil, err
	}
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w <= 0 || h <= 0 {
		return nil, ErrClipboardInvalidImage
	}
	const hdrSize = 40
	dib := make([]byte, hdrSize+w*h*4)
	binary.LittleEndian.PutUint32(dib[0:4], hdrSize)
	binary.LittleEndian.PutUint32(dib[4:8], uint32(int32(w)))
	binary.LittleEndian.PutUint32(dib[8:12], uint32(int32(h))) // positive = bottom-up
	binary.LittleEndian.PutUint16(dib[12:14], 1)
	binary.LittleEndian.PutUint16(dib[14:16], 32)
	binary.LittleEndian.PutUint32(dib[16:20], 0) // BI_RGB
	binary.LittleEndian.PutUint32(dib[20:24], uint32(w*h*4))

	for y := 0; y < h; y++ {
		dstRow := hdrSize + (h-1-y)*w*4
		for x := 0; x < w; x++ {
			r, g, b, a := img.At(bounds.Min.X+x, bounds.Min.Y+y).RGBA()
			off := dstRow + x*4
			dib[off+0] = byte(b >> 8)
			dib[off+1] = byte(g >> 8)
			dib[off+2] = byte(r >> 8)
			dib[off+3] = byte(a >> 8)
		}
	}
	return dib, nil
}

// dibToPNG converts 24-bit or 32-bit BI_RGB / BI_BITFIELDS CF_DIB bytes into PNG.
func dibToPNG(dib []byte) ([]byte, error) {
	if len(dib) < 40 {
		return nil, ErrClipboardInvalidImage
	}
	hdrSize := int(binary.LittleEndian.Uint32(dib[0:4]))
	w := int(int32(binary.LittleEndian.Uint32(dib[4:8])))
	rawH := int(int32(binary.LittleEndian.Uint32(dib[8:12])))
	bpp := int(binary.LittleEndian.Uint16(dib[14:16]))
	comp := binary.LittleEndian.Uint32(dib[16:20])
	if hdrSize < 40 || w <= 0 || rawH == 0 || (bpp != 24 && bpp != 32) {
		return nil, ErrClipboardInvalidImage
	}
	topDown := rawH < 0
	h := rawH
	if h < 0 {
		h = -h
	}
	pixelOff := hdrSize
	if comp == 3 && hdrSize == 40 { // BI_BITFIELDS appends 12B masks
		pixelOff += 12
	}
	rowStride := ((w*bpp + 31) / 32) * 4
	if pixelOff+rowStride*h > len(dib) {
		return nil, ErrClipboardInvalidImage
	}
	rgba := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		srcY := h - 1 - y
		if topDown {
			srcY = y
		}
		rowOff := pixelOff + srcY*rowStride
		for x := 0; x < w; x++ {
			if bpp == 32 {
				off := rowOff + x*4
				rgba.SetRGBA(x, y, color.RGBA{R: dib[off+2], G: dib[off+1], B: dib[off+0], A: 255})
			} else {
				off := rowOff + x*3
				rgba.SetRGBA(x, y, color.RGBA{R: dib[off+2], G: dib[off+1], B: dib[off+0], A: 255})
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, rgba); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
