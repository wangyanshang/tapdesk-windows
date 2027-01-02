//go:build windows

package capture

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

var (
	modUser32Cap = syscall.NewLazyDLL("user32.dll")
	modGdi32Cap  = syscall.NewLazyDLL("gdi32.dll")
	modD3D11     = syscall.NewLazyDLL("d3d11.dll")

	procSetProcessDpiAwarenessContext = modUser32Cap.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware            = modUser32Cap.NewProc("SetProcessDPIAware")
	procGetSystemMetricsCap           = modUser32Cap.NewProc("GetSystemMetrics")
	procGetDC                         = modUser32Cap.NewProc("GetDC")
	procReleaseDC                     = modUser32Cap.NewProc("ReleaseDC")
	procGetCursorInfo                 = modUser32Cap.NewProc("GetCursorInfo")
	procGetIconInfo                   = modUser32Cap.NewProc("GetIconInfo")
	procDrawIconEx                    = modUser32Cap.NewProc("DrawIconEx")
	procMonitorFromPoint              = modUser32Cap.NewProc("MonitorFromPoint")
	procGetMonitorInfoWCap            = modUser32Cap.NewProc("GetMonitorInfoW")

	procCreateCompatibleDC     = modGdi32Cap.NewProc("CreateCompatibleDC")
	procDeleteDC               = modGdi32Cap.NewProc("DeleteDC")
	procCreateDIBSection       = modGdi32Cap.NewProc("CreateDIBSection")
	procSelectObject           = modGdi32Cap.NewProc("SelectObject")
	procDeleteObject           = modGdi32Cap.NewProc("DeleteObject")
	procBitBlt                 = modGdi32Cap.NewProc("BitBlt")

	procD3D11CreateDevice = modD3D11.NewProc("D3D11CreateDevice")
)

const (
	smCXScreen   = 0
	smCYScreen   = 1
	srccopy      = 0x00CC0020
	captureblt   = 0x40000000
	biRGB        = 0
	dibRGBColors = 0

	d3dDriverTypeHardware = 1
	d3d11SDKVersion       = 7
	d3d11UsageStaging     = 3
	d3d11CPUAccessRead    = 0x20000
	d3d11MapRead          = 1
	dxgiFormatB8G8R8A8    = 87

	dxgiErrorWaitTimeout = 0x887A0027
	dxgiErrorAccessLost  = 0x887A0026

	cursorShowing           = 0x00000001
	diNormal                = 0x0003
	monitorDefaultToPrimary = 1
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	iidIDXGIDevice     = guid{0x54ec77fa, 0x1377, 0x44e6, [8]byte{0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}}
	iidIDXGIOutput1    = guid{0x00cddea8, 0x939b, 0x4b83, [8]byte{0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc}}
	iidID3D11Texture2D = guid{0x6f15aaf2, 0xd208, 0x4e89, [8]byte{0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}}
)

type d3d11Texture2DDesc struct {
	Width          uint32
	Height         uint32
	MipLevels      uint32
	ArraySize      uint32
	Format         uint32
	SampleCount    uint32
	SampleQuality  uint32
	Usage          uint32
	BindFlags      uint32
	CPUAccessFlags uint32
	MiscFlags      uint32
}

type d3d11MappedSubresource struct {
	PData      uintptr
	RowPitch   uint32
	DepthPitch uint32
}

type dxgiOutduplFrameInfo struct {
	LastPresentTime           int64
	LastMouseUpdateTime       int64
	AccumulatedFrames         uint32
	RectsCoalesced            int32
	ProtectedContentMaskedOut int32
	PointerPositionX          int32
	PointerPositionY          int32
	PointerVisible            int32
	TotalMetadataBufferSize   uint32
	PointerShapeBufferSize    uint32
}

type dxgiOutputDesc struct {
	DeviceName        [32]uint16
	DesktopLeft       int32
	DesktopTop        int32
	DesktopRight      int32
	DesktopBottom     int32
	AttachedToDesktop int32
	Rotation          uint32
	Monitor           uintptr
}

type dxgiOutduplPointerShapeInfo struct {
	Type     uint32
	Width    uint32
	Height   uint32
	Pitch    uint32
	HotSpotX int32
	HotSpotY int32
}

type win32CursorInfo struct {
	cbSize  uint32
	flags   uint32
	hCursor uintptr
	ptX     int32
	ptY     int32
}

type win32IconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

type win32Rect struct {
	Left, Top, Right, Bottom int32
}

type win32MonitorInfo struct {
	cbSize    uint32
	rcMonitor win32Rect
	rcWork    win32Rect
	dwFlags   uint32
}

// Compile-time struct size assertions matching DXGI / WinUser.h layouts.
var (
	_ [24]byte                                                                  = [unsafe.Sizeof(dxgiOutduplPointerShapeInfo{})]byte{}
	_ [88 + unsafe.Sizeof(uintptr(0))]byte                                      = [unsafe.Sizeof(dxgiOutputDesc{})]byte{}
	_ [16 + unsafe.Sizeof(uintptr(0))]byte                                      = [unsafe.Sizeof(win32CursorInfo{})]byte{}
	_ [12 + (unsafe.Sizeof(uintptr(0)) - 4) + 2*unsafe.Sizeof(uintptr(0))]byte = [unsafe.Sizeof(win32IconInfo{})]byte{}
)

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
}

// EnablePerMonitorDPIAwareness enables PER_MONITOR_AWARE_V2 on Windows 10/11
// with fallback to SetProcessDPIAware on older builds.
func EnablePerMonitorDPIAwareness() {
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
	const perMonitorAwareV2 = ^uintptr(3)
	if procSetProcessDpiAwarenessContext.Find() == nil {
		r, _, _ := procSetProcessDpiAwarenessContext.Call(perMonitorAwareV2)
		if r != 0 {
			return
		}
	}
	if procSetProcessDPIAware.Find() == nil {
		procSetProcessDPIAware.Call()
	}
}

// WindowsCapturer prefers pure-Go DXGI Desktop Duplication via COM vtable calls,
// automatically falling back to GDI BitBlt if DXGI fails or loses access (e.g. RDP/UAC).
type WindowsCapturer struct {
	mu      sync.Mutex
	dxgi    *dxgiDuplicator
	gdi     *gdiCapturer
	last    *Frame
	useDXGI bool
}

// NewPlatformCapturer initializes DPI awareness and creates a DXGI+GDI hybrid capturer.
func NewPlatformCapturer() (Capturer, error) {
	EnablePerMonitorDPIAwareness()
	wc := &WindowsCapturer{
		gdi: &gdiCapturer{},
	}
	if d, err := newDXGIDuplicator(); err == nil {
		wc.dxgi = d
		wc.useDXGI = true
	}
	return wc, nil
}

func (wc *WindowsCapturer) BackendName() string {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	if wc.useDXGI && wc.dxgi != nil {
		return "dxgi"
	}
	return "gdi-bitblt"
}

func (wc *WindowsCapturer) Size() (int, int) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	if wc.last != nil {
		return wc.last.Width, wc.last.Height
	}
	w, _, _ := procGetSystemMetricsCap.Call(smCXScreen)
	h, _, _ := procGetSystemMetricsCap.Call(smCYScreen)
	if w == 0 || h == 0 {
		return 1920, 1080
	}
	return int(w), int(h)
}

func (wc *WindowsCapturer) Capture() (*Frame, error) {
	wc.mu.Lock()
	defer wc.mu.Unlock()

	if wc.useDXGI && wc.dxgi != nil {
		frame, timeout, err := wc.dxgi.captureFrame(16)
		if err == nil {
			if timeout {
				if wc.last != nil {
					return wc.last, nil
				}
				// No desktop change yet on first frame; capture initial frame via GDI so client isn't blank.
				if f, gerr := wc.gdi.capture(); gerr == nil {
					wc.last = f
					return f, nil
				}
			} else if frame != nil {
				wc.last = frame
				return frame, nil
			}
		} else {
			// DXGI access lost or device error: release DXGI and seamlessly fall back to GDI BitBlt.
			wc.dxgi.close()
			wc.dxgi = nil
			wc.useDXGI = false
		}
	}

	frame, err := wc.gdi.capture()
	if err != nil {
		return nil, err
	}
	wc.last = frame
	return frame, nil
}

func (wc *WindowsCapturer) Close() error {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	if wc.dxgi != nil {
		wc.dxgi.close()
		wc.dxgi = nil
	}
	wc.gdi.close()
	return nil
}

// --- Pure-Go COM vtable helpers ---

func uintptrToPtr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func comVTable(obj uintptr, index uintptr) uintptr {
	vtbl := *(*uintptr)(uintptrToPtr(obj))
	return *(*uintptr)(uintptrToPtr(vtbl + index*unsafe.Sizeof(uintptr(0))))
}

func comRelease(obj uintptr) {
	if obj == 0 {
		return
	}
	syscall.SyscallN(comVTable(obj, 2), obj)
}

func comQueryInterface(obj uintptr, iid *guid) (uintptr, error) {
	var out uintptr
	hr, _, _ := syscall.SyscallN(comVTable(obj, 0), obj, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))
	if int32(hr) < 0 {
		return 0, fmt.Errorf("QueryInterface failed: 0x%08X", uint32(hr))
	}
	return out, nil
}

type dxgiDuplicator struct {
	device  uintptr
	ctx     uintptr
	dupl    uintptr
	staging uintptr
	width   uint32
	height  uint32

	originX   int
	originY   int
	deskWidth int
	deskHeight int

	basePixels      []byte
	hasBasePixels   bool
	pointerShape    PointerShape
	hasPointerShape bool
	pointerPosX     int
	pointerPosY     int
	pointerVisible  bool
}

func newDXGIDuplicator() (*dxgiDuplicator, error) {
	if err := procD3D11CreateDevice.Find(); err != nil {
		return nil, err
	}
	featureLevels := [2]uint32{0xb100, 0xb000} // 11.1, 11.0
	var device, ctx uintptr
	var chosenLevel uint32
	hr, _, _ := procD3D11CreateDevice.Call(
		0,
		d3dDriverTypeHardware,
		0,
		0,
		uintptr(unsafe.Pointer(&featureLevels[0])),
		uintptr(len(featureLevels)),
		d3d11SDKVersion,
		uintptr(unsafe.Pointer(&device)),
		uintptr(unsafe.Pointer(&chosenLevel)),
		uintptr(unsafe.Pointer(&ctx)),
	)
	if int32(hr) < 0 || device == 0 || ctx == 0 {
		return nil, fmt.Errorf("D3D11CreateDevice failed: 0x%08X", uint32(hr))
	}

	dxgiDev, err := comQueryInterface(device, &iidIDXGIDevice)
	if err != nil {
		comRelease(ctx)
		comRelease(device)
		return nil, err
	}
	defer comRelease(dxgiDev)

	var adapter uintptr
	hr, _, _ = syscall.SyscallN(comVTable(dxgiDev, 7), dxgiDev, uintptr(unsafe.Pointer(&adapter)))
	if int32(hr) < 0 || adapter == 0 {
		comRelease(ctx)
		comRelease(device)
		return nil, fmt.Errorf("IDXGIDevice::GetAdapter failed: 0x%08X", uint32(hr))
	}
	defer comRelease(adapter)

	var output uintptr
	hr, _, _ = syscall.SyscallN(comVTable(adapter, 7), adapter, 0, uintptr(unsafe.Pointer(&output)))
	if int32(hr) < 0 || output == 0 {
		comRelease(ctx)
		comRelease(device)
		return nil, fmt.Errorf("IDXGIAdapter::EnumOutputs failed: 0x%08X", uint32(hr))
	}
	defer comRelease(output)

	var outDesc dxgiOutputDesc
	var originX, originY, deskW, deskH int
	hrDesc, _, _ := syscall.SyscallN(comVTable(output, 7), output, uintptr(unsafe.Pointer(&outDesc))) // IDXGIOutput::GetDesc
	if int32(hrDesc) >= 0 {
		originX = int(outDesc.DesktopLeft)
		originY = int(outDesc.DesktopTop)
		if dw := int(outDesc.DesktopRight - outDesc.DesktopLeft); dw > 0 {
			deskW = dw
		}
		if dh := int(outDesc.DesktopBottom - outDesc.DesktopTop); dh > 0 {
			deskH = dh
		}
	}

	output1, err := comQueryInterface(output, &iidIDXGIOutput1)
	if err != nil {
		comRelease(ctx)
		comRelease(device)
		return nil, err
	}
	defer comRelease(output1)

	var dupl uintptr
	hr, _, _ = syscall.SyscallN(comVTable(output1, 22), output1, device, uintptr(unsafe.Pointer(&dupl)))
	if int32(hr) < 0 || dupl == 0 {
		comRelease(ctx)
		comRelease(device)
		return nil, fmt.Errorf("IDXGIOutput1::DuplicateOutput failed: 0x%08X", uint32(hr))
	}

	return &dxgiDuplicator{
		device:     device,
		ctx:        ctx,
		dupl:       dupl,
		originX:    originX,
		originY:    originY,
		deskWidth:  deskW,
		deskHeight: deskH,
	}, nil
}

func (d *dxgiDuplicator) ensureStaging(w, h uint32) error {
	if d.staging != 0 && d.width == w && d.height == h {
		return nil
	}
	if d.staging != 0 {
		comRelease(d.staging)
		d.staging = 0
	}
	desc := d3d11Texture2DDesc{
		Width:          w,
		Height:         h,
		MipLevels:      1,
		ArraySize:      1,
		Format:         dxgiFormatB8G8R8A8,
		SampleCount:    1,
		Usage:          d3d11UsageStaging,
		CPUAccessFlags: d3d11CPUAccessRead,
	}
	var tex uintptr
	hr, _, _ := syscall.SyscallN(comVTable(d.device, 5), d.device, uintptr(unsafe.Pointer(&desc)), 0, uintptr(unsafe.Pointer(&tex)))
	if int32(hr) < 0 || tex == 0 {
		return fmt.Errorf("CreateTexture2D staging failed: 0x%08X", uint32(hr))
	}
	d.staging = tex
	d.width = w
	d.height = h
	d.basePixels = make([]byte, int(w)*int(h)*4)
	d.hasBasePixels = false
	return nil
}

func (d *dxgiDuplicator) captureFrame(timeoutMs uint32) (*Frame, bool, error) {
	var frameInfo dxgiOutduplFrameInfo
	var desktopRes uintptr
	hr, _, _ := syscall.SyscallN(
		comVTable(d.dupl, 8),
		d.dupl,
		uintptr(timeoutMs),
		uintptr(unsafe.Pointer(&frameInfo)),
		uintptr(unsafe.Pointer(&desktopRes)),
	)
	if uint32(hr) == dxgiErrorWaitTimeout {
		return nil, true, nil
	}
	if int32(hr) < 0 {
		return nil, false, fmt.Errorf("AcquireNextFrame failed: 0x%08X", uint32(hr))
	}
	defer syscall.SyscallN(comVTable(d.dupl, 14), d.dupl) // ReleaseFrame
	defer comRelease(desktopRes)

	if frameInfo.LastMouseUpdateTime != 0 {
		d.pointerPosX = int(frameInfo.PointerPositionX)
		d.pointerPosY = int(frameInfo.PointerPositionY)
		d.pointerVisible = frameInfo.PointerVisible != 0
	}
	if frameInfo.PointerShapeBufferSize > 0 {
		shapeBuf := make([]byte, frameInfo.PointerShapeBufferSize)
		var reqSize uint32
		var shapeInfo dxgiOutduplPointerShapeInfo
		hrShape, _, _ := syscall.SyscallN(
			comVTable(d.dupl, 11), // IDXGIOutputDuplication::GetFramePointerShape
			d.dupl,
			uintptr(len(shapeBuf)),
			uintptr(unsafe.Pointer(&shapeBuf[0])),
			uintptr(unsafe.Pointer(&reqSize)),
			uintptr(unsafe.Pointer(&shapeInfo)),
		)
		if int32(hrShape) >= 0 && reqSize <= uint32(len(shapeBuf)) && shapeInfo.Width > 0 && shapeInfo.Height > 0 {
			d.pointerShape = PointerShape{
				Type:     shapeInfo.Type,
				Width:    int(shapeInfo.Width),
				Height:   int(shapeInfo.Height),
				Pitch:    int(shapeInfo.Pitch),
				HotSpotX: int(shapeInfo.HotSpotX),
				HotSpotY: int(shapeInfo.HotSpotY),
				Data:     shapeBuf[:reqSize],
			}
			d.hasPointerShape = true
		}
	}

	if frameInfo.LastPresentTime != 0 || !d.hasBasePixels {
		tex, err := comQueryInterface(desktopRes, &iidID3D11Texture2D)
		if err != nil {
			return nil, false, err
		}
		defer comRelease(tex)

		var desc d3d11Texture2DDesc
		syscall.SyscallN(comVTable(tex, 10), tex, uintptr(unsafe.Pointer(&desc)))
		if desc.Width == 0 || desc.Height == 0 {
			return nil, false, errors.New("dxgi: empty desktop texture")
		}
		if err := d.ensureStaging(desc.Width, desc.Height); err != nil {
			return nil, false, err
		}

		// CopyResource(staging, tex)
		syscall.SyscallN(comVTable(d.ctx, 47), d.ctx, d.staging, tex)

		var mapped d3d11MappedSubresource
		hr, _, _ = syscall.SyscallN(comVTable(d.ctx, 14), d.ctx, d.staging, 0, d3d11MapRead, 0, uintptr(unsafe.Pointer(&mapped)))
		if int32(hr) < 0 || mapped.PData == 0 {
			return nil, false, fmt.Errorf("ID3D11DeviceContext::Map failed: 0x%08X", uint32(hr))
		}
		defer syscall.SyscallN(comVTable(d.ctx, 15), d.ctx, d.staging, 0)

		w := int(desc.Width)
		h := int(desc.Height)
		rowBytes := w * 4
		srcPitch := int(mapped.RowPitch)
		if srcPitch < rowBytes {
			return nil, false, fmt.Errorf("dxgi: invalid row pitch %d < %d", srcPitch, rowBytes)
		}
		srcAll := unsafe.Slice((*byte)(uintptrToPtr(mapped.PData)), h*srcPitch)
		if len(d.basePixels) != h*rowBytes {
			d.basePixels = make([]byte, h*rowBytes)
		}
		for y := 0; y < h; y++ {
			copy(d.basePixels[y*rowBytes:(y+1)*rowBytes], srcAll[y*srcPitch:y*srcPitch+rowBytes])
		}
		d.hasBasePixels = true
	}

	w := int(d.width)
	h := int(d.height)
	rowBytes := w * 4
	if !d.hasBasePixels || w <= 0 || h <= 0 || len(d.basePixels) < h*rowBytes {
		return nil, true, nil
	}
	// Composite cursor onto a fresh frame copy so DXGI staging texture and basePixels remain clean.
	pixels := make([]byte, h*rowBytes)
	copy(pixels, d.basePixels[:h*rowBytes])
	if d.hasPointerShape && d.pointerVisible {
		CompositePointerBGRA(pixels, w, h, rowBytes, d.pointerShape, d.pointerPosX, d.pointerPosY, true)
	}
	deskW := d.deskWidth
	if deskW <= 0 {
		deskW = w
	}
	deskH := d.deskHeight
	if deskH <= 0 {
		deskH = h
	}
	return &Frame{
		Width:    w,
		Height:   h,
		Stride:   rowBytes,
		Pixels:   pixels,
		OriginX:  d.originX,
		OriginY:  d.originY,
		DesktopW: deskW,
		DesktopH: deskH,
	}, false, nil
}

func (d *dxgiDuplicator) close() {
	if d.staging != 0 {
		comRelease(d.staging)
		d.staging = 0
	}
	if d.dupl != 0 {
		comRelease(d.dupl)
		d.dupl = 0
	}
	if d.ctx != 0 {
		comRelease(d.ctx)
		d.ctx = 0
	}
	if d.device != 0 {
		comRelease(d.device)
		d.device = 0
	}
}

// --- Pure-Go GDI BitBlt Fallback Capturer ---

type gdiCapturer struct {
	width  int
	height int
	memDC  uintptr
	hBmp   uintptr
	oldObj uintptr
	bits   uintptr
}

func (g *gdiCapturer) ensure(w, h int, screenDC uintptr) error {
	if g.memDC != 0 && g.width == w && g.height == h {
		return nil
	}
	g.close()
	memDC, _, err := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return fmt.Errorf("CreateCompatibleDC failed: %v", err)
	}
	bi := bitmapInfo{
		BmiHeader: bitmapInfoHeader{
			BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			BiWidth:       int32(w),
			BiHeight:      -int32(h), // negative => top-down BGRA32 DIB
			BiPlanes:      1,
			BiBitCount:    32,
			BiCompression: biRGB,
		},
	}
	var bits uintptr
	hBmp, _, err := procCreateDIBSection.Call(
		screenDC,
		uintptr(unsafe.Pointer(&bi)),
		dibRGBColors,
		uintptr(unsafe.Pointer(&bits)),
		0,
		0,
	)
	if hBmp == 0 || bits == 0 {
		procDeleteDC.Call(memDC)
		return fmt.Errorf("CreateDIBSection failed: %v", err)
	}
	oldObj, _, _ := procSelectObject.Call(memDC, hBmp)
	g.memDC = memDC
	g.hBmp = hBmp
	g.oldObj = oldObj
	g.bits = bits
	g.width = w
	g.height = h
	return nil
}

func (g *gdiCapturer) primaryMonitorRect(fallbackW, fallbackH int) (originX, originY, deskW, deskH int) {
	deskW, deskH = fallbackW, fallbackH
	if procMonitorFromPoint.Find() == nil && procGetMonitorInfoWCap.Find() == nil {
		hMon, _, _ := procMonitorFromPoint.Call(0, monitorDefaultToPrimary)
		if hMon != 0 {
			var mi win32MonitorInfo
			mi.cbSize = uint32(unsafe.Sizeof(mi))
			if r, _, _ := procGetMonitorInfoWCap.Call(hMon, uintptr(unsafe.Pointer(&mi))); r != 0 {
				originX = int(mi.rcMonitor.Left)
				originY = int(mi.rcMonitor.Top)
				if dw := int(mi.rcMonitor.Right - mi.rcMonitor.Left); dw > 0 {
					deskW = dw
				}
				if dh := int(mi.rcMonitor.Bottom - mi.rcMonitor.Top); dh > 0 {
					deskH = dh
				}
			}
		}
	}
	return originX, originY, deskW, deskH
}

func (g *gdiCapturer) drawCursor(originX, originY int) {
	if procGetCursorInfo.Find() != nil || procDrawIconEx.Find() != nil {
		return
	}
	var ci win32CursorInfo
	ci.cbSize = uint32(unsafe.Sizeof(ci))
	r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci)))
	if r == 0 || (ci.flags&cursorShowing) == 0 || ci.hCursor == 0 {
		return
	}
	drawX := int(ci.ptX) - originX
	drawY := int(ci.ptY) - originY
	if procGetIconInfo.Find() == nil {
		var ii win32IconInfo
		if ok, _, _ := procGetIconInfo.Call(ci.hCursor, uintptr(unsafe.Pointer(&ii))); ok != 0 {
			drawX -= int(ii.xHotspot)
			drawY -= int(ii.yHotspot)
			if ii.hbmMask != 0 {
				procDeleteObject.Call(ii.hbmMask)
			}
			if ii.hbmColor != 0 {
				procDeleteObject.Call(ii.hbmColor)
			}
		}
	}
	procDrawIconEx.Call(g.memDC, uintptr(int32(drawX)), uintptr(int32(drawY)), ci.hCursor, 0, 0, 0, 0, diNormal)
}

func (g *gdiCapturer) capture() (*Frame, error) {
	wRaw, _, _ := procGetSystemMetricsCap.Call(smCXScreen)
	hRaw, _, _ := procGetSystemMetricsCap.Call(smCYScreen)
	w, h := int(wRaw), int(hRaw)
	if w <= 0 || h <= 0 {
		return nil, errors.New("gdi: invalid screen dimensions")
	}
	originX, originY, deskW, deskH := g.primaryMonitorRect(w, h)
	screenDC, _, err := procGetDC.Call(0)
	if screenDC == 0 {
		return nil, fmt.Errorf("GetDC failed: %v", err)
	}
	defer procReleaseDC.Call(0, screenDC)

	if err := g.ensure(w, h, screenDC); err != nil {
		return nil, err
	}
	r, _, err := procBitBlt.Call(
		g.memDC,
		0, 0,
		uintptr(w), uintptr(h),
		screenDC,
		0, 0,
		srccopy|captureblt,
	)
	if r == 0 {
		return nil, fmt.Errorf("BitBlt failed: %v", err)
	}
	g.drawCursor(originX, originY)
	total := w * h * 4
	src := unsafe.Slice((*byte)(uintptrToPtr(g.bits)), total)
	pixels := make([]byte, total)
	copy(pixels, src)
	return &Frame{
		Width:    w,
		Height:   h,
		Stride:   w * 4,
		Pixels:   pixels,
		OriginX:  originX,
		OriginY:  originY,
		DesktopW: deskW,
		DesktopH: deskH,
	}, nil
}

func (g *gdiCapturer) close() {
	if g.memDC != 0 {
		if g.oldObj != 0 {
			procSelectObject.Call(g.memDC, g.oldObj)
			g.oldObj = 0
		}
		if g.hBmp != 0 {
			procDeleteObject.Call(g.hBmp)
			g.hBmp = 0
		}
		procDeleteDC.Call(g.memDC)
		g.memDC = 0
		g.bits = 0
	}
}
