package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

func main() {
	outPath := "cmd/tunnelrouter/icon.ico"
	if len(os.Args) > 1 {
		outPath = os.Args[1]
	}

	sizes := []int{16, 32, 48, 64, 128, 256}
	pngs := make([][]byte, 0, len(sizes))
	for _, sz := range sizes {
		img := renderIcon(sz)
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			panic(err)
		}
		pngs = append(pngs, buf.Bytes())
	}

	if err := writeICO(outPath, sizes, pngs); err != nil {
		panic(err)
	}
	if len(os.Args) > 2 && os.Args[2] != "" {
		_ = os.WriteFile(os.Args[2], pngs[len(pngs)-1], 0o644)
	}
	fmt.Printf("Generated %s (%d sizes)\n", outPath, len(sizes))
}

// renderIcon renders a supersampled (6x6 AA) crisp Vexel geometric monogram icon.
func renderIcon(size int) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	samples := 6
	if size >= 128 {
		samples = 4
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < samples; sy++ {
				for sx := 0; sx < samples; sx++ {
					u := (float64(x) + (float64(sx)+0.5)/float64(samples)) / float64(size)
					v := (float64(y) + (float64(sy)+0.5)/float64(samples)) / float64(size)
					r, g, b, a := samplePixel(u, v)
					rSum += r * a
					gSum += g * a
					bSum += b * a
					aSum += a
				}
			}
			aAvg := aSum / float64(samples*samples)
			if aAvg <= 0.001 {
				img.SetNRGBA(x, y, color.NRGBA{0, 0, 0, 0})
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: clampByte(rSum / aSum),
				G: clampByte(gSum / aSum),
				B: clampByte(bSum / aSum),
				A: clampByte(aAvg * 255.0),
			})
		}
	}
	return img
}

func samplePixel(u, v float64) (r, g, b, a float64) {
	// 1. Sleek rounded squircle container
	bgDist := sdRoundedBox(u-0.5, v-0.5, 0.455, 0.455, 0.165)
	if bgDist > 0 {
		return 0, 0, 0, 0
	}

	// Deep obsidian-to-indigo gradient base
	gradT := clamp01(0.40*u + 0.60*v)
	r = lerp(11, 18, gradT)
	g = lerp(18, 29, gradT)
	b = lerp(38, 62, gradT)
	a = 1.0

	// Ambient dual-tone volumetric glow behind the V prism
	dGlowL := math.Hypot((u-0.36)*1.15, (v-0.46)*1.15)
	glowL := math.Exp(-dGlowL * dGlowL * 7.5)
	r = lerp(r, 56, glowL*0.42)
	g = lerp(g, 130, glowL*0.42)
	b = lerp(b, 246, glowL*0.50)

	dGlowR := math.Hypot((u-0.66)*1.15, (v-0.42)*1.15)
	glowR := math.Exp(-dGlowR * dGlowR * 8.0)
	r = lerp(r, 34, glowR*0.35)
	g = lerp(g, 211, glowR*0.35)
	b = lerp(b, 238, glowR*0.40)

	// Top glass rim highlight & subtle crisp border
	if bgDist > -0.024 {
		topGloss := clamp01(1.15 - v*1.35)
		borderMix := lerp(0.18, 0.55, topGloss)
		r = lerp(r, 148, borderMix)
		g = lerp(g, 197, borderMix)
		b = lerp(b, 255, borderMix)
	}

	// 2. Vexel Geometric "V" Prism Mark (two intersecting faceted blades + top prism spark)
	//    Left blade:  (0.24, 0.27) -> (0.50, 0.77)  (Indigo -> Electric Blue -> Cyan)
	//    Right blade: (0.76, 0.27) -> (0.50, 0.77)  (Emerald -> Cyan -> Luminous White-Sky)
	const wingW = 0.068
	dLeft := sdSegment(u, v, 0.245, 0.28, 0.50, 0.765) - wingW
	dRight := sdSegment(u, v, 0.755, 0.28, 0.50, 0.765) - wingW

	// Subtle soft drop shadow beneath the V blades for 3D depth
	dShadowL := sdSegment(u, v-0.025, 0.245, 0.28, 0.50, 0.765) - wingW - 0.015
	dShadowR := sdSegment(u, v-0.025, 0.755, 0.28, 0.50, 0.765) - wingW - 0.015
	dShadow := math.Min(dShadowL, dShadowR)
	if dShadow < 0.06 {
		sh := clamp01(1.0 - math.Max(dShadow, 0)/0.06)
		r *= (1.0 - 0.50*sh)
		g *= (1.0 - 0.50*sh)
		b *= (1.0 - 0.50*sh)
	}

	// Render Left Blade (Electric Indigo -> Bright Azure)
	if dLeft <= 0 {
		lt := clamp01((v - 0.25) / 0.55)
		r = lerp(99, 59, lt)
		g = lerp(102, 130, lt)
		b = lerp(241, 246, lt)
		// Subtle specular edge highlight
		edge := clamp01(1.0 + dLeft/0.022)
		r = lerp(r, 199, edge*0.32)
		g = lerp(g, 210, edge*0.32)
		b = lerp(b, 254, edge*0.32)
	}

	// Render Right Blade on top (Bright Cyan -> Emerald-Aqua) with crisp fold shadow at overlap
	if dRight <= 0 {
		// Soft crease shadow where right blade crosses over left blade near apex
		if dLeft <= 0.03 {
			rt := clamp01((v - 0.25) / 0.55)
			r = lerp(52, 56, rt)
			g = lerp(211, 189, rt)
			b = lerp(153, 248, rt)
		} else {
			rt := clamp01((v - 0.25) / 0.55)
			r = lerp(186, 34, rt)
			g = lerp(245, 211, rt)
			b = lerp(255, 238, rt)
		}
		// Luminous inner core highlight along right blade
		core := clamp01(-dRight / wingW)
		r = lerp(r, 240, core*0.35)
		g = lerp(g, 253, core*0.35)
		b = lerp(b, 255, core*0.35)
	}

	// Crisp folded prism seam highlight at the bottom apex
	if dLeft <= 0 && dRight <= 0 {
		seam := clamp01(1.0 - math.Abs(u-0.50)/0.028)
		r = lerp(r, 255, seam*0.35)
		g = lerp(g, 255, seam*0.35)
		b = lerp(b, 255, seam*0.35)
	}

	// 3. Top center floating diamond ("Vexel" vector-pixel spark)
	dDiamond := (math.Abs(u-0.50) + math.Abs(v-0.315)) - 0.072
	if dDiamond < 0.05 && dDiamond > 0 {
		halo := clamp01(1.0 - dDiamond/0.05)
		r = lerp(r, 125, halo*0.45)
		g = lerp(g, 211, halo*0.45)
		b = lerp(b, 252, halo*0.45)
	}
	if dDiamond <= 0 {
		dt := clamp01((v - 0.24) / 0.15)
		r = lerp(255, 165, dt)
		g = lerp(255, 243, dt)
		b = lerp(255, 252, dt)
	}

	return r, g, b, a
}

func sdRoundedBox(px, py, bx, by, radius float64) float64 {
	qx := math.Abs(px) - bx + radius
	qy := math.Abs(py) - by + radius
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside + inside - radius
}

func sdSegment(px, py, ax, ay, bx, by float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	h := clamp01((pax*bax + pay*bay) / (bax*bax + bay*bay))
	return math.Hypot(pax-bax*h, pay-bay*h)
}

func sdCircle(px, py, cx, cy, r float64) float64 {
	return math.Hypot(px-cx, py-cy) - r
}

func lerp(a, b, t float64) float64 { return a + (b-a)*t }

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampByte(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(math.Round(v))
}

func writeICO(path string, sizes []int, pngs [][]byte) error {
	var out bytes.Buffer
	// ICONDIR header: reserved=0, type=1 (ICO), count=len(sizes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		dim := byte(sz)
		if sz >= 256 {
			dim = 0 // 0 means 256 in ICO spec
		}
		out.WriteByte(dim)                                           // width
		out.WriteByte(dim)                                           // height
		out.WriteByte(0)                                             // color count
		out.WriteByte(0)                                             // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))       // planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))      // bit count
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&out, binary.LittleEndian, offset)
		offset += uint32(len(pngs[i]))
	}
	for _, data := range pngs {
		out.Write(data)
	}
	return os.WriteFile(path, out.Bytes(), 0o644)
}
