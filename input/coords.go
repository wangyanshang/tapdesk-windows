package input

// ComputeVirtualDesktopAbsoluteRect maps an RFB coordinate (x, y) inside a framebuffer of size
// (fbW, fbH) onto the captured monitor desktop rectangle (originX, originY, capW, capH), then
// converts to Win32 SendInput MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK coordinates in [0, 65535]
// using pixel-center normalization: ((px - vx) * 65536 + 32768) / vw.
func ComputeVirtualDesktopAbsoluteRect(x, y, fbW, fbH, originX, originY, capW, capH, vx, vy, vw, vh int) (int32, int32) {
	if fbW <= 0 {
		fbW = 1
	}
	if fbH <= 0 {
		fbH = 1
	}
	if capW <= 0 {
		capW = fbW
	}
	if capH <= 0 {
		capH = fbH
	}
	if vw <= 0 {
		vw = capW
	}
	if vh <= 0 {
		vh = capH
	}

	scaleAxis := func(coord, fbDim, origin, capDim, vOrigin, vDim int) int32 {
		// Exact int64 pixel-center scaling:
		// ((origin - vOrigin)*2*fbDim + (2*coord + 1)*capDim) * 32768 / (fbDim * vDim)
		// Reduces algebraically to ((origin + coord - vOrigin)*65536 + 32768) / vDim when capDim == fbDim.
		num := (int64(origin-vOrigin)*2*int64(fbDim) + (2*int64(coord)+1)*int64(capDim)) * 32768
		den := int64(fbDim) * int64(vDim)
		if num <= 0 {
			return 0
		}
		val := num / den
		if val < 0 {
			return 0
		}
		if val > 65535 {
			return 65535
		}
		return int32(val)
	}

	return scaleAxis(x, fbW, originX, capW, vx, vw), scaleAxis(y, fbH, originY, capH, vy, vh)
}

// ComputeVirtualDesktopAbsolute maps an RFB coordinate (x, y) on a captured display whose
// virtual-desktop top-left is (originX, originY) and size matches (fbW, fbH) into [0, 65535].
func ComputeVirtualDesktopAbsolute(x, y, fbW, fbH, originX, originY, vx, vy, vw, vh int) (int32, int32) {
	return ComputeVirtualDesktopAbsoluteRect(x, y, fbW, fbH, originX, originY, fbW, fbH, vx, vy, vw, vh)
}
