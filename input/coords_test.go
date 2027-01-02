package input

import "testing"

func TestComputeVirtualDesktopAbsoluteSingleMonitorPixelCenter(t *testing.T) {
	const w, h = 1920, 1080
	for _, px := range []int{0, 1, 500, 959, 960, 1918, 1919} {
		for _, py := range []int{0, 1, 539, 540, 1078, 1079} {
			ax, ay := ComputeVirtualDesktopAbsolute(px, py, w, h, 0, 0, 0, 0, w, h)
			if ax < 0 || ax > 65535 || ay < 0 || ay > 65535 {
				t.Fatalf("out of range (%d,%d) -> (%d,%d)", px, py, ax, ay)
			}
			// Inverse Win32 pixel-center check: floor(abs * vDim / 65536) == px.
			gotX := int((int64(ax) * w) / 65536)
			gotY := int((int64(ay) * h) / 65536)
			if gotX != px || gotY != py {
				t.Fatalf("pixel-center roundtrip (%d,%d) -> abs(%d,%d) -> (%d,%d)", px, py, ax, ay, gotX, gotY)
			}
		}
	}
}

func TestComputeVirtualDesktopAbsoluteMultiMonitorAndNegativeOrigins(t *testing.T) {
	// Secondary 1920x1080 monitor positioned to the LEFT of primary (originX = -1920, vx = -1920, vw = 3840).
	ax0, ay0 := ComputeVirtualDesktopAbsolute(0, 0, 1920, 1080, -1920, 0, -1920, 0, 3840, 1080)
	if gotX := int((int64(ax0)*3840)/65536) - 1920; gotX != -1920 {
		t.Fatalf("negative-left x=0 mapped to desktop x=%d, want -1920 (abs=%d)", gotX, ax0)
	}
	if gotY := int((int64(ay0) * 1080) / 65536); gotY != 0 {
		t.Fatalf("negative-left y=0 mapped to desktop y=%d, want 0", gotY)
	}

	axEnd, _ := ComputeVirtualDesktopAbsolute(1919, 540, 1920, 1080, -1920, 0, -1920, 0, 3840, 1080)
	if gotX := int((int64(axEnd)*3840)/65536) - 1920; gotX != -1 {
		t.Fatalf("negative-left x=1919 mapped to desktop x=%d, want -1 (abs=%d)", gotX, axEnd)
	}

	// Negative-top monitor (1920x1080 stacked above primary 1920x1080: originY=-1080, vy=-1080, vh=2160).
	_, ayTop := ComputeVirtualDesktopAbsolute(100, 0, 1920, 1080, 0, -1080, 0, -1080, 1920, 2160)
	if gotY := int((int64(ayTop)*2160)/65536) - 1080; gotY != -1080 {
		t.Fatalf("negative-top y=0 mapped to desktop y=%d, want -1080", gotY)
	}
	_, ayMid := ComputeVirtualDesktopAbsolute(100, 1079, 1920, 1080, 0, -1080, 0, -1080, 1920, 2160)
	if gotY := int((int64(ayMid)*2160)/65536) - 1080; gotY != -1 {
		t.Fatalf("negative-top y=1079 mapped to desktop y=%d, want -1", gotY)
	}
}

func TestComputeVirtualDesktopAbsoluteMixedDPIScaling(t *testing.T) {
	// Capture framebuffer is 3840x2160 physical, desktop coordinate space is 1920x1080 logical (200% DPI).
	ax, ay := ComputeVirtualDesktopAbsoluteRect(1920, 1080, 3840, 2160, 0, 0, 1920, 1080, 0, 0, 1920, 1080)
	gotX := int((int64(ax) * 1920) / 65536)
	gotY := int((int64(ay) * 1080) / 65536)
	if gotX != 960 || gotY != 540 {
		t.Fatalf("200%% DPI center mapped to (%d,%d), want (960,540) (abs=%d,%d)", gotX, gotY, ax, ay)
	}

	// Capture framebuffer is 1920x1080, logical desktop rect is 1280x720 (150% DPI), offset at (1280, 0).
	ax2, ay2 := ComputeVirtualDesktopAbsoluteRect(960, 540, 1920, 1080, 1280, 0, 1280, 720, 0, 0, 2560, 720)
	gotX2 := int((int64(ax2) * 2560) / 65536)
	gotY2 := int((int64(ay2) * 720) / 65536)
	if gotX2 != 1920 || gotY2 != 360 {
		t.Fatalf("150%% DPI secondary center mapped to (%d,%d), want (1920,360) (abs=%d,%d)", gotX2, gotY2, ax2, ay2)
	}
}

func TestComputeVirtualDesktopAbsoluteBoundaryClamps(t *testing.T) {
	ax, ay := ComputeVirtualDesktopAbsolute(-500, -100, 1920, 1080, 0, 0, 0, 0, 1920, 1080)
	if ax != 0 || ay != 0 {
		t.Fatalf("negative overflow should clamp to (0,0), got (%d,%d)", ax, ay)
	}
	ax, ay = ComputeVirtualDesktopAbsolute(5000, 4000, 1920, 1080, 0, 0, 0, 0, 1920, 1080)
	if ax != 65535 || ay != 65535 {
		t.Fatalf("positive overflow should clamp to (65535,65535), got (%d,%d)", ax, ay)
	}
	// Zero/negative dimensions must not panic or divide by zero.
	ax, ay = ComputeVirtualDesktopAbsoluteRect(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if ax < 0 || ax > 65535 || ay < 0 || ay > 65535 {
		t.Fatalf("zero-dimension guard out of bounds: (%d,%d)", ax, ay)
	}
}
