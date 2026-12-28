package pairing

import (
	"errors"
	"image"
	"image/color"
)

// QRCode represents a clean-room ISO/IEC 18004 QR Code (Byte mode, ECC Level M, Versions 1..18).
type QRCode struct {
	Version int
	Size    int
	Modules [][]bool // [y][x], true = dark module
}

type qrVersionSpec struct {
	version       int
	totalCodeword int
	ecPerBlock    int
	g1Blocks      int
	g1Data        int
	g2Blocks      int
	g2Data        int
	alignCenters  []int
}

// ISO/IEC 18004 Table 9 (ECC Level M) for Versions 1 through 18 (up to 528 UTF-8 bytes).
var qrSpecsM = []qrVersionSpec{
	{1, 26, 10, 1, 16, 0, 0, nil},
	{2, 44, 16, 1, 28, 0, 0, []int{6, 18}},
	{3, 70, 26, 1, 44, 0, 0, []int{6, 22}},
	{4, 100, 18, 2, 32, 0, 0, []int{6, 26}},
	{5, 134, 24, 2, 43, 0, 0, []int{6, 30}},
	{6, 172, 16, 4, 27, 0, 0, []int{6, 34}},
	{7, 196, 18, 4, 31, 0, 0, []int{6, 22, 38}},
	{8, 242, 22, 2, 38, 2, 39, []int{6, 24, 42}},
	{9, 292, 22, 3, 36, 2, 37, []int{6, 26, 46}},
	{10, 346, 26, 4, 43, 1, 44, []int{6, 28, 50}},
	{11, 404, 30, 1, 50, 4, 51, []int{6, 30, 54}},
	{12, 466, 22, 6, 36, 2, 37, []int{6, 32, 58}},
	{13, 532, 22, 8, 37, 1, 38, []int{6, 34, 62}},
	{14, 581, 24, 4, 40, 5, 41, []int{6, 26, 46, 66}},
	{15, 655, 24, 5, 41, 5, 42, []int{6, 26, 48, 70}},
	{16, 733, 28, 7, 45, 3, 46, []int{6, 26, 50, 74}},
	{17, 815, 28, 10, 46, 1, 47, []int{6, 30, 54, 78}},
	{18, 901, 26, 9, 43, 4, 44, []int{6, 30, 56, 82}},
}

func (s qrVersionSpec) dataCodewords() int {
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

func (s qrVersionSpec) charCountBits() int {
	if s.version <= 9 {
		return 8
	}
	return 16
}

// EncodeQR encodes data into an ISO/IEC 18004 Byte-mode ECC-M QR Code.
func EncodeQR(data []byte) (*QRCode, error) {
	var spec *qrVersionSpec
	for i := range qrSpecsM {
		s := &qrSpecsM[i]
		// Byte mode header: 4 bits mode + charCountBits + 8*len(data)
		neededBits := 4 + s.charCountBits() + len(data)*8
		if neededBits <= s.dataCodewords()*8 {
			spec = s
			break
		}
	}
	if spec == nil {
		return nil, errors.New("qr: data exceeds maximum supported capacity (version 18-M)")
	}

	// 1. Build data bit stream
	dataCap := spec.dataCodewords()
	var bits []byte
	appendBits := func(val uint32, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}
	appendBits(0b0100, 4) // Byte mode indicator
	appendBits(uint32(len(data)), spec.charCountBits())
	for _, b := range data {
		appendBits(uint32(b), 8)
	}
	// Terminator (up to 4 zero bits)
	capBits := dataCap * 8
	term := capBits - len(bits)
	if term > 4 {
		term = 4
	}
	for i := 0; i < term; i++ {
		bits = append(bits, 0)
	}
	// Pad to byte boundary
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	codewords := make([]byte, 0, dataCap)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		codewords = append(codewords, b)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(codewords) < dataCap; i++ {
		codewords = append(codewords, padBytes[i&1])
	}

	// 2. Split into RS blocks and compute EC codewords
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	gen := rsGenerator(spec.ecPerBlock)
	offset := 0
	maxDataLen := 0
	for b := 0; b < numBlocks; b++ {
		blen := spec.g1Data
		if b >= spec.g1Blocks {
			blen = spec.g2Data
		}
		if blen > maxDataLen {
			maxDataLen = blen
		}
		block := codewords[offset : offset+blen]
		offset += blen
		dataBlocks[b] = block
		ecBlocks[b] = rsRemainder(block, gen)
	}

	// 3. Interleave data and EC codewords
	finalBytes := make([]byte, 0, spec.totalCodeword)
	for i := 0; i < maxDataLen; i++ {
		for b := 0; b < numBlocks; b++ {
			if i < len(dataBlocks[b]) {
				finalBytes = append(finalBytes, dataBlocks[b][i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := 0; b < numBlocks; b++ {
			finalBytes = append(finalBytes, ecBlocks[b][i])
		}
	}

	// 4. Construct base matrix with function patterns
	size := 17 + 4*spec.version
	isFunc := make([][]bool, size)
	base := make([][]bool, size)
	for y := 0; y < size; y++ {
		isFunc[y] = make([]bool, size)
		base[y] = make([]bool, size)
	}

	setFunc := func(x, y int, dark bool) {
		if x >= 0 && x < size && y >= 0 && y < size {
			base[y][x] = dark
			isFunc[y][x] = true
		}
	}

	// Finder patterns + separators
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				dist := maxAbs(dx, dy)
				dark := dist != 2 && dist != 4
				setFunc(cx+dx, cy+dy, dark)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(size-4, 3)
	drawFinder(3, size-4)

	// Timing patterns
	for i := 8; i < size-8; i++ {
		setFunc(i, 6, i%2 == 0)
		setFunc(6, i, i%2 == 0)
	}

	// Alignment patterns
	for i, cy := range spec.alignCenters {
		for j, cx := range spec.alignCenters {
			// Skip corners occupied by finder patterns
			if (i == 0 && j == 0) ||
				(i == 0 && j == len(spec.alignCenters)-1) ||
				(i == len(spec.alignCenters)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := maxAbs(dx, dy)
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Dark module
	setFunc(8, size-8, true)

	// Reserve format info areas
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(size-1-i, 8, false)
	}
	for i := 0; i < 7; i++ {
		setFunc(8, size-7+i, false)
	}

	// Version info (versions >= 7)
	if spec.version >= 7 {
		vbits := qrVersionBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := ((vbits >> i) & 1) != 0
			a := size - 11 + (i % 3)
			b := i / 3
			setFunc(a, b, dark)
			setFunc(b, a, dark)
		}
	}

	// 5. Place data bits in upward/downward 2-column zigzag
	bitIdx := 0
	totalDataBits := len(finalBytes) * 8
	upward := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5 // skip vertical timing column
		}
		for vert := 0; vert < size; vert++ {
			y := vert
			if upward {
				y = size - 1 - vert
			}
			for j := 0; j < 2; j++ {
				x := right - j
				if !isFunc[y][x] {
					dark := false
					if bitIdx < totalDataBits {
						dark = ((finalBytes[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
					}
					base[y][x] = dark
					bitIdx++
				}
			}
		}
		upward = !upward
	}

	// 6. Evaluate all 8 mask patterns and pick lowest penalty
	bestPenalty := int(^uint(0) >> 1)
	var bestGrid [][]bool
	for mask := 0; mask < 8; mask++ {
		grid := cloneGrid(base)
		applyMask(grid, isFunc, mask)
		drawFormatBits(grid, mask)
		p := evaluatePenalty(grid)
		if p < bestPenalty {
			bestPenalty = p
			bestGrid = grid
		}
	}

	return &QRCode{
		Version: spec.version,
		Size:    size,
		Modules: bestGrid,
	}, nil
}

// ToImage renders the QR code as a crisp black-on-white RGBA image with the given quiet zone (in modules)
// and integer pixel scale per module.
func (q *QRCode) ToImage(scale, quietModules int) *image.RGBA {
	if scale < 1 {
		scale = 1
	}
	if quietModules < 0 {
		quietModules = 4
	}
	totalMods := q.Size + quietModules*2
	px := totalMods * scale
	img := image.NewRGBA(image.Rect(0, 0, px, px))
	white := color.RGBA{R: 255, G: 255, B: 255, A: 255}
	black := color.RGBA{R: 0, G: 0, B: 0, A: 255}

	for y := 0; y < px; y++ {
		my := y/scale - quietModules
		for x := 0; x < px; x++ {
			mx := x/scale - quietModules
			c := white
			if mx >= 0 && mx < q.Size && my >= 0 && my < q.Size && q.Modules[my][mx] {
				c = black
			}
			img.SetRGBA(x, y, c)
		}
	}
	return img
}

// ToBGRA32 renders the QR code as a top-down BGRA32 pixel buffer (suitable for Win32 StretchDIBits).
func (q *QRCode) ToBGRA32(scale, quietModules int) (pixels []byte, width int, height int) {
	if scale < 1 {
		scale = 1
	}
	if quietModules < 0 {
		quietModules = 4
	}
	totalMods := q.Size + quietModules*2
	dim := totalMods * scale
	buf := make([]byte, dim*dim*4)
	for y := 0; y < dim; y++ {
		my := y/scale - quietModules
		rowOff := y * dim * 4
		for x := 0; x < dim; x++ {
			mx := x/scale - quietModules
			v := byte(0xFF)
			if mx >= 0 && mx < q.Size && my >= 0 && my < q.Size && q.Modules[my][mx] {
				v = 0x00
			}
			off := rowOff + x*4
			buf[off] = v
			buf[off+1] = v
			buf[off+2] = v
			buf[off+3] = 0xFF
		}
	}
	return buf, dim, dim
}

// --- Reed-Solomon GF(256) with primitive polynomial 0x11D ---

func gfMul(a, b byte) byte {
	var res byte
	for i := 0; i < 8; i++ {
		if (b & 1) != 0 {
			res ^= a
		}
		hi := (a & 0x80) != 0
		a <<= 1
		if hi {
			a ^= 0x1D
		}
		b >>= 1
	}
	return res
}

func rsGenerator(degree int) []byte {
	poly := make([]byte, degree)
	poly[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			poly[j] = gfMul(poly[j], root)
			if j+1 < degree {
				poly[j] ^= poly[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return poly
}

func rsRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i, g := range gen {
			rem[i] ^= gfMul(g, factor)
		}
	}
	return rem
}

// --- Format & Version BCH Codes ---

// ECC Level M indicator is 0b00 (0). Format data = (0 << 3) | mask.
func qrFormatBits(mask int) int {
	data := mask & 7 // ECC M = 00
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrVersionBits(version int) int {
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	return (version << 12) | rem
}

func drawFormatBits(grid [][]bool, mask int) {
	size := len(grid)
	bits := qrFormatBits(mask)
	// First copy around top-left finder
	for i := 0; i <= 5; i++ {
		grid[i][8] = ((bits >> i) & 1) != 0
	}
	grid[7][8] = ((bits >> 6) & 1) != 0
	grid[8][8] = ((bits >> 7) & 1) != 0
	grid[8][7] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		grid[8][14-i] = ((bits >> i) & 1) != 0
	}
	// Second copy around top-right and bottom-left finders
	for i := 0; i < 8; i++ {
		grid[8][size-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		grid[size-15+i][8] = ((bits >> i) & 1) != 0
	}
	grid[size-8][8] = true
}

func applyMask(grid, isFunc [][]bool, mask int) {
	size := len(grid)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if isFunc[y][x] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (x/3+y/2)%2 == 0
			case 5:
				invert = (x*y)%2+(x*y)%3 == 0
			case 6:
				invert = ((x*y)%2+(x*y)%3)%2 == 0
			case 7:
				invert = ((x+y)%2+(x*y)%3)%2 == 0
			}
			if invert {
				grid[y][x] = !grid[y][x]
			}
		}
	}
}

func evaluatePenalty(grid [][]bool) int {
	size := len(grid)
	penalty := 0

	// Rule 1: adjacent modules in row/column
	for y := 0; y < size; y++ {
		runColor := grid[y][0]
		runLen := 1
		for x := 1; x < size; x++ {
			if grid[y][x] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += 3 + (runLen - 5)
				}
				runColor = grid[y][x]
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += 3 + (runLen - 5)
		}
	}
	for x := 0; x < size; x++ {
		runColor := grid[0][x]
		runLen := 1
		for y := 1; y < size; y++ {
			if grid[y][x] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += 3 + (runLen - 5)
				}
				runColor = grid[y][x]
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += 3 + (runLen - 5)
		}
	}

	// Rule 2: 2x2 blocks of same color
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := grid[y][x]
			if grid[y][x+1] == c && grid[y+1][x] == c && grid[y+1][x+1] == c {
				penalty += 3
			}
		}
	}

	// Rule 3: finder-like pattern 10111010000 or 00001011101
	pat1 := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	pat2 := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	for y := 0; y < size; y++ {
		for x := 0; x <= size-11; x++ {
			m1, m2 := true, true
			for k := 0; k < 11; k++ {
				if grid[y][x+k] != pat1[k] {
					m1 = false
				}
				if grid[y][x+k] != pat2[k] {
					m2 = false
				}
			}
			if m1 || m2 {
				penalty += 40
			}
		}
	}
	for x := 0; x < size; x++ {
		for y := 0; y <= size-11; y++ {
			m1, m2 := true, true
			for k := 0; k < 11; k++ {
				if grid[y+k][x] != pat1[k] {
					m1 = false
				}
				if grid[y+k][x] != pat2[k] {
					m2 = false
				}
			}
			if m1 || m2 {
				penalty += 40
			}
		}
	}

	// Rule 4: dark module ratio balance
	dark := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if grid[y][x] {
				dark++
			}
		}
	}
	total := size * size
	k := (absInt(dark*20-total*10) + total - 1) / total
	if k > 0 {
		penalty += (k - 1) * 10
	}
	return penalty
}

func cloneGrid(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for y := range src {
		dst[y] = make([]bool, len(src[y]))
		copy(dst[y], src[y])
	}
	return dst
}

func maxAbs(a, b int) int {
	aa, bb := absInt(a), absInt(b)
	if aa > bb {
		return aa
	}
	return bb
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
