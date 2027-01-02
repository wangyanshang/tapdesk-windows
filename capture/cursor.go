package capture

const (
	// DXGI_OUTDUPL_POINTER_SHAPE_TYPE values.
	PointerShapeTypeMonochrome  uint32 = 1
	PointerShapeTypeColor       uint32 = 2
	PointerShapeTypeMaskedColor uint32 = 4
)

// PointerShape describes a cached OS hardware cursor bitmap from DXGI Desktop Duplication.
type PointerShape struct {
	Type     uint32
	Width    int
	Height   int
	Pitch    int
	HotSpotX int
	HotSpotY int
	Data     []byte
}

// CompositePointerBGRA blends a DXGI PointerShape onto a top-down BGRA32 framebuffer in place.
// (posX, posY) is the cursor shape's top-left coordinate in frame space (matching
// DXGI_OUTDUPL_POINTER_POSITION.Position) and may be negative near screen edges.
func CompositePointerBGRA(frame []byte, frameW, frameH, stride int, shape PointerShape, posX, posY int, visible bool) {
	if !visible || len(frame) == 0 || frameW <= 0 || frameH <= 0 || stride < frameW*4 {
		return
	}
	if len(frame) < (frameH-1)*stride+frameW*4 {
		return
	}
	if shape.Width <= 0 || shape.Height <= 0 || shape.Pitch <= 0 || len(shape.Data) == 0 {
		return
	}

	switch shape.Type {
	case PointerShapeTypeMonochrome:
		curH := shape.Height / 2
		minPitch := (shape.Width + 7) / 8
		if curH <= 0 || shape.Pitch < minPitch || len(shape.Data) < 2*curH*shape.Pitch {
			return
		}
		for sy := 0; sy < curH; sy++ {
			dy := posY + sy
			if dy < 0 || dy >= frameH {
				continue
			}
			andRow := sy * shape.Pitch
			xorRow := (sy + curH) * shape.Pitch
			dstRow := dy * stride
			for sx := 0; sx < shape.Width; sx++ {
				dx := posX + sx
				if dx < 0 || dx >= frameW {
					continue
				}
				byteIdx := sx >> 3
				bitMask := byte(0x80 >> uint(sx&7))
				andBit := shape.Data[andRow+byteIdx] & bitMask
				xorBit := shape.Data[xorRow+byteIdx] & bitMask
				if andBit != 0 && xorBit == 0 {
					// Transparent.
					continue
				}
				off := dstRow + dx*4
				if andBit == 0 && xorBit == 0 {
					frame[off+0] = 0x00
					frame[off+1] = 0x00
					frame[off+2] = 0x00
					frame[off+3] = 0xFF
				} else if andBit == 0 && xorBit != 0 {
					frame[off+0] = 0xFF
					frame[off+1] = 0xFF
					frame[off+2] = 0xFF
					frame[off+3] = 0xFF
				} else {
					// andBit != 0 && xorBit != 0: invert screen pixel RGB.
					frame[off+0] ^= 0xFF
					frame[off+1] ^= 0xFF
					frame[off+2] ^= 0xFF
					frame[off+3] = 0xFF
				}
			}
		}

	case PointerShapeTypeColor:
		minPitch := shape.Width * 4
		if shape.Pitch < minPitch || len(shape.Data) < (shape.Height-1)*shape.Pitch+minPitch {
			return
		}
		for sy := 0; sy < shape.Height; sy++ {
			dy := posY + sy
			if dy < 0 || dy >= frameH {
				continue
			}
			srcRow := sy * shape.Pitch
			dstRow := dy * stride
			for sx := 0; sx < shape.Width; sx++ {
				dx := posX + sx
				if dx < 0 || dx >= frameW {
					continue
				}
				sOff := srcRow + sx*4
				a := uint32(shape.Data[sOff+3])
				if a == 0 {
					continue
				}
				dOff := dstRow + dx*4
				if a == 255 {
					frame[dOff+0] = shape.Data[sOff+0]
					frame[dOff+1] = shape.Data[sOff+1]
					frame[dOff+2] = shape.Data[sOff+2]
					frame[dOff+3] = 0xFF
					continue
				}
				invA := 255 - a
				frame[dOff+0] = byte((uint32(shape.Data[sOff+0])*a + uint32(frame[dOff+0])*invA + 127) / 255)
				frame[dOff+1] = byte((uint32(shape.Data[sOff+1])*a + uint32(frame[dOff+1])*invA + 127) / 255)
				frame[dOff+2] = byte((uint32(shape.Data[sOff+2])*a + uint32(frame[dOff+2])*invA + 127) / 255)
				frame[dOff+3] = 0xFF
			}
		}

	case PointerShapeTypeMaskedColor:
		minPitch := shape.Width * 4
		if shape.Pitch < minPitch || len(shape.Data) < (shape.Height-1)*shape.Pitch+minPitch {
			return
		}
		for sy := 0; sy < shape.Height; sy++ {
			dy := posY + sy
			if dy < 0 || dy >= frameH {
				continue
			}
			srcRow := sy * shape.Pitch
			dstRow := dy * stride
			for sx := 0; sx < shape.Width; sx++ {
				dx := posX + sx
				if dx < 0 || dx >= frameW {
					continue
				}
				sOff := srcRow + sx*4
				dOff := dstRow + dx*4
				if shape.Data[sOff+3] == 0 {
					frame[dOff+0] = shape.Data[sOff+0]
					frame[dOff+1] = shape.Data[sOff+1]
					frame[dOff+2] = shape.Data[sOff+2]
					frame[dOff+3] = 0xFF
				} else {
					frame[dOff+0] ^= shape.Data[sOff+0]
					frame[dOff+1] ^= shape.Data[sOff+1]
					frame[dOff+2] ^= shape.Data[sOff+2]
					frame[dOff+3] = 0xFF
				}
			}
		}
	}
}
