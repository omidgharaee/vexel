// Package qrcode implements a self-contained ISO/IEC 18004 QR Code encoder (Byte mode,
// Error Correction Level L, Versions 1..20) that renders crisp offline SVG matrices with zero dependencies.
package qrcode

import (
	"errors"
	"fmt"
	"strings"
)

type versionSpec struct {
	ver            int
	totalCodewords int
	ecPerBlock     int
	g1Blocks       int
	g1Data         int
	g2Blocks       int
	g2Data         int
	align          []int
}

// ISO/IEC 18004 Table 9 — Error Correction Level L, Versions 1..20 (up to 858 bytes).
var levelLSpecs = []versionSpec{
	{1, 26, 7, 1, 19, 0, 0, nil},
	{2, 44, 10, 1, 34, 0, 0, []int{6, 18}},
	{3, 70, 15, 1, 55, 0, 0, []int{6, 22}},
	{4, 100, 20, 1, 80, 0, 0, []int{6, 26}},
	{5, 134, 26, 1, 108, 0, 0, []int{6, 30}},
	{6, 172, 18, 2, 68, 0, 0, []int{6, 34}},
	{7, 196, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{8, 242, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{9, 292, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{10, 346, 18, 2, 68, 2, 69, []int{6, 28, 50}},
	{11, 404, 20, 4, 81, 0, 0, []int{6, 30, 54}},
	{12, 466, 24, 2, 92, 2, 93, []int{6, 32, 58}},
	{13, 532, 26, 4, 107, 0, 0, []int{6, 34, 62}},
	{14, 581, 30, 3, 115, 1, 116, []int{6, 26, 46, 66}},
	{15, 655, 22, 5, 87, 1, 88, []int{6, 26, 48, 70}},
	{16, 733, 24, 5, 98, 1, 99, []int{6, 26, 50, 74}},
	{17, 815, 28, 1, 107, 5, 108, []int{6, 30, 54, 78}},
	{18, 901, 30, 5, 120, 1, 121, []int{6, 30, 56, 82}},
	{19, 991, 28, 3, 113, 4, 114, []int{6, 30, 58, 86}},
	{20, 1085, 28, 3, 107, 5, 108, []int{6, 34, 62, 90}},
}

// Version information bitstrings for versions 7..20 (18-bit Golay(18,6)).
var versionInfoBits = map[int]uint32{
	7: 0x07c94, 8: 0x085bc, 9: 0x09a99, 10: 0x0a4d3,
	11: 0x0bbf6, 12: 0x0c762, 13: 0x0d847, 14: 0x0e60d,
	15: 0x0f928, 16: 0x10b78, 17: 0x1145d, 18: 0x12a17,
	19: 0x13532, 20: 0x149a6,
}

// Format information bitstrings for EC Level L (01) and masks 0..7 (15-bit BCH(15,5) XOR 0x5412).
var formatInfoL = [8]uint16{
	0x77c4, 0x72f3, 0x7daa, 0x789d,
	0x662f, 0x6318, 0x6c41, 0x6976,
}

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x >= 256 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsRemainder(data []byte, degree int) []byte {
	// Generator polynomial: prod_{i=0..degree-1} (x - alpha^i)
	gen := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(gen)+1)
		factor := gfExp[i]
		for j, g := range gen {
			next[j] ^= g
			next[j+1] ^= gfMul(g, factor)
		}
		gen = next
	}
	rem := make([]byte, degree)
	for _, b := range data {
		coef := b ^ rem[0]
		copy(rem, rem[1:])
		rem[degree-1] = 0
		if coef != 0 {
			for j := 0; j < degree; j++ {
				rem[j] ^= gfMul(gen[j+1], coef)
			}
		}
	}
	return rem
}

// Encode encodes text in Byte mode (EC Level L) into a square boolean module matrix (true = dark).
func Encode(text string) ([][]bool, error) {
	payload := []byte(text)
	if len(payload) == 0 {
		return nil, errors.New("qr payload is empty")
	}

	var spec *versionSpec
	for i := range levelLSpecs {
		s := &levelLSpecs[i]
		capBytes := s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
		countBits := 8
		if s.ver >= 10 {
			countBits = 16
		}
		neededBits := 4 + countBits + len(payload)*8
		if neededBits <= capBytes*8 {
			spec = s
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("qr payload too large (%d bytes, max 858)", len(payload))
	}

	capBytes := spec.g1Blocks*spec.g1Data + spec.g2Blocks*spec.g2Data
	bits := make([]byte, 0, capBytes*8)
	appendBits := func(val uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>uint(i))&1))
		}
	}

	// Byte mode indicator (0100) + character count + raw bytes.
	appendBits(0x4, 4)
	if spec.ver >= 10 {
		appendBits(uint32(len(payload)), 16)
	} else {
		appendBits(uint32(len(payload)), 8)
	}
	for _, b := range payload {
		appendBits(uint32(b), 8)
	}

	// Terminator (up to 4 zero bits) and pad to byte boundary.
	remBits := capBytes*8 - len(bits)
	if remBits > 4 {
		remBits = 4
	}
	appendBits(0, remBits)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}

	dataCW := make([]byte, 0, capBytes)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for j := 0; j < 8; j++ {
			v = (v << 1) | bits[i+j]
		}
		dataCW = append(dataCW, v)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(dataCW) < capBytes; i++ {
		dataCW = append(dataCW, padBytes[i&1])
	}

	// Split into blocks, compute Reed-Solomon EC codewords, and interleave.
	var dataBlocks [][]byte
	var ecBlocks [][]byte
	offset := 0
	for b := 0; b < spec.g1Blocks; b++ {
		blk := dataCW[offset : offset+spec.g1Data]
		offset += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}
	for b := 0; b < spec.g2Blocks; b++ {
		blk := dataCW[offset : offset+spec.g2Data]
		offset += spec.g2Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}

	maxDataLen := spec.g1Data
	if spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}
	finalCW := make([]byte, 0, spec.totalCodewords)
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				finalCW = append(finalCW, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, blk := range ecBlocks {
			finalCW = append(finalCW, blk[i])
		}
	}

	size := 17 + 4*spec.ver
	modules := make([][]bool, size)
	isFunc := make([][]bool, size)
	for y := 0; y < size; y++ {
		modules[y] = make([]bool, size)
		isFunc[y] = make([]bool, size)
	}

	setFunc := func(x, y int, dark bool) {
		if x >= 0 && y >= 0 && x < size && y < size {
			modules[y][x] = dark
			isFunc[y][x] = true
		}
	}

	// Finder patterns + separators (top-left, top-right, bottom-left).
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				dist := absInt(dx)
				if ady := absInt(dy); ady > dist {
					dist = ady
				}
				dark := dist != 2 && dist != 4
				setFunc(x, y, dark)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(size-4, 3)
	drawFinder(3, size-4)

	// Alignment patterns.
	for i, ay := range spec.align {
		for j, ax := range spec.align {
			if (i == 0 && j == 0) || (i == 0 && j == len(spec.align)-1) || (i == len(spec.align)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := absInt(dx)
					if ady := absInt(dy); ady > dist {
						dist = ady
					}
					setFunc(ax+dx, ay+dy, dist != 1)
				}
			}
		}
	}

	// Timing patterns.
	for i := 8; i < size-8; i++ {
		if !isFunc[6][i] {
			setFunc(i, 6, i%2 == 0)
		}
		if !isFunc[i][6] {
			setFunc(6, i, i%2 == 0)
		}
	}

	// Reserve format info areas and dark module.
	for i := 0; i <= 8; i++ {
		if !isFunc[8][i] {
			setFunc(i, 8, false)
		}
		if !isFunc[i][8] {
			setFunc(8, i, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(size-1-i, 8, false)
		setFunc(8, size-1-i, false)
	}
	setFunc(8, size-8, true) // Dark module

	// Version info areas (versions >= 7).
	if vBits, ok := versionInfoBits[spec.ver]; ok {
		for i := 0; i < 18; i++ {
			dark := ((vBits >> uint(i)) & 1) != 0
			r := i / 3
			c := size - 11 + (i % 3)
			setFunc(c, r, dark)
			setFunc(r, c, dark)
		}
	}

	// Place interleaved data + EC bits in standard 2-column upward/downward zigzag.
	bitIdx := 0
	totalBits := len(finalCW) * 8
	upward := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := 0; step < size; step++ {
			y := step
			if upward {
				y = size - 1 - step
			}
			for col := 0; col < 2; col++ {
				x := right - col
				if isFunc[y][x] {
					continue
				}
				var dark bool
				if bitIdx < totalBits {
					dark = ((finalCW[bitIdx>>3] >> uint(7-(bitIdx&7))) & 1) != 0
					bitIdx++
				}
				modules[y][x] = dark
			}
		}
		upward = !upward
	}

	// Evaluate all 8 masks and pick the lowest penalty.
	bestMask := 0
	bestPenalty := 1 << 30
	var bestGrid [][]bool
	for mask := 0; mask < 8; mask++ {
		grid := cloneGrid(modules)
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				if !isFunc[y][x] && maskBit(mask, x, y) {
					grid[y][x] = !grid[y][x]
				}
			}
		}
		applyFormatBits(grid, formatInfoL[mask])
		p := penaltyScore(grid)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestGrid = grid
		}
	}
	_ = bestMask
	return bestGrid, nil
}

// RenderSVG encodes text into a crisp self-contained SVG string with a 4-module quiet zone.
func RenderSVG(text string) (string, error) {
	grid, err := Encode(text)
	if err != nil {
		return "", err
	}
	n := len(grid)
	quiet := 4
	dim := n + quiet*2
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#ffffff"/><path fill="#0b1220" d="`, dim, dim, dim, dim)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if grid[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	default:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
}

func applyFormatBits(grid [][]bool, fmtBits uint16) {
	size := len(grid)
	bit := func(i uint) bool { return ((fmtBits >> i) & 1) != 0 }

	// Around top-left finder
	for i := 0; i <= 5; i++ {
		grid[8][i] = bit(uint(14 - i))
	}
	grid[8][7] = bit(8)
	grid[8][8] = bit(7)
	grid[7][8] = bit(6)
	for i := 0; i <= 5; i++ {
		grid[5-i][8] = bit(uint(5 - i))
	}

	// Bottom-left & top-right copies
	for i := 0; i < 7; i++ {
		grid[size-1-i][8] = bit(uint(14 - i))
	}
	for i := 0; i < 8; i++ {
		grid[8][size-8+i] = bit(uint(7 - i))
	}
}

func penaltyScore(grid [][]bool) int {
	n := len(grid)
	score := 0

	// Rule 1: adjacent modules in row/col of same color
	for y := 0; y < n; y++ {
		runColor := grid[y][0]
		runLen := 1
		for x := 1; x < n; x++ {
			if grid[y][x] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					score += 3 + (runLen - 5)
				}
				runColor = grid[y][x]
				runLen = 1
			}
		}
		if runLen >= 5 {
			score += 3 + (runLen - 5)
		}
	}
	for x := 0; x < n; x++ {
		runColor := grid[0][x]
		runLen := 1
		for y := 1; y < n; y++ {
			if grid[y][x] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					score += 3 + (runLen - 5)
				}
				runColor = grid[y][x]
				runLen = 1
			}
		}
		if runLen >= 5 {
			score += 3 + (runLen - 5)
		}
	}

	// Rule 2: 2x2 blocks of same color
	darkCount := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if grid[y][x] {
				darkCount++
			}
			if x+1 < n && y+1 < n {
				c := grid[y][x]
				if grid[y][x+1] == c && grid[y+1][x] == c && grid[y+1][x+1] == c {
					score += 3
				}
			}
		}
	}

	// Rule 4: balance of dark vs light modules
	pct := (darkCount * 100) / (n * n)
	diff := absInt(pct - 50)
	score += (diff / 5) * 10
	return score
}

func cloneGrid(src [][]bool) [][]bool {
	out := make([][]bool, len(src))
	for i := range src {
		out[i] = append([]bool(nil), src[i]...)
	}
	return out
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
