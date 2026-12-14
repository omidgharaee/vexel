//go:build windows

package gui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"unsafe"
)

var (
	procCreateIconFromResourceEx = modUser32.NewProc("CreateIconFromResourceEx")
)

const smCxSmIcon = 49

// createTrayStatusIcon renders a DPI-aware Vexel tray icon with an embedded
// green (connected) or red (disconnected) status dot centered inside the "V".
func createTrayStatusIcon(connected bool) uintptr {
	size := 32
	if sm, _, _ := procGetSystemMetrics.Call(smCxSmIcon); sm >= 16 && sm <= 64 {
		// Render at least 32px or exact HiDPI small-icon size so 150%/200% taskbars stay sharp.
		if int(sm) > size {
			size = int(sm)
		}
	}
	img := renderTrayIconImage(size, connected)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return 0
	}
	raw := buf.Bytes()
	if len(raw) == 0 {
		return 0
	}
	hIcon, _, _ := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		1,          // fIcon = TRUE
		0x00030000, // version
		uintptr(size),
		uintptr(size),
		0, // LR_DEFAULTCOLOR
	)
	return hIcon
}

func renderTrayIconImage(size int, connected bool) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const samples = 4

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < samples; sy++ {
				for sx := 0; sx < samples; sx++ {
					u := (float64(x) + (float64(sx)+0.5)/float64(samples)) / float64(size)
					v := (float64(y) + (float64(sy)+0.5)/float64(samples)) / float64(size)
					r, g, b, a := sampleTrayPixel(u, v, connected)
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
				R: trayClampByte(rSum / aSum),
				G: trayClampByte(gSum / aSum),
				B: trayClampByte(bSum / aSum),
				A: trayClampByte(aAvg * 255.0),
			})
		}
	}
	return img
}

func sampleTrayPixel(u, v float64, connected bool) (r, g, b, a float64) {
	// Outer squircle badge
	bgDist := traySdRoundedBox(u-0.5, v-0.5, 0.46, 0.46, 0.17)
	if bgDist > 0 {
		return 0, 0, 0, 0
	}

	gradT := trayClamp01(0.40*u + 0.60*v)
	r = trayLerp(11, 18, gradT)
	g = trayLerp(18, 29, gradT)
	b = trayLerp(38, 62, gradT)
	a = 1.0

	if bgDist > -0.028 {
		r = trayLerp(r, 148, 0.35)
		g = trayLerp(g, 197, 0.35)
		b = trayLerp(b, 255, 0.35)
	}

	// Bold V monogram legs
	const wingW = 0.082
	dLeft := traySdSegment(u, v, 0.225, 0.25, 0.50, 0.80) - wingW
	dRight := traySdSegment(u, v, 0.775, 0.25, 0.50, 0.80) - wingW

	if dLeft <= 0 {
		lt := trayClamp01((v - 0.22) / 0.60)
		r = trayLerp(129, 59, lt)
		g = trayLerp(140, 130, lt)
		b = trayLerp(248, 246, lt)
	}
	if dRight <= 0 {
		rt := trayClamp01((v - 0.22) / 0.60)
		r = trayLerp(165, 34, rt)
		g = trayLerp(243, 211, rt)
		b = trayLerp(252, 238, rt)
	}

	// Status dot centered inside the upper V cavity: green when connected, red when disconnected.
	const dotX = 0.50
	const dotY = 0.32
	const dotR = 0.145
	distDot := math.Hypot(u-dotX, v-dotY)

	// Dark protective ring so the green/red dot contrasts sharply against the V arms
	if distDot <= dotR+0.042 && distDot > dotR {
		r = trayLerp(r, 9, 0.85)
		g = trayLerp(g, 15, 0.85)
		b = trayLerp(b, 30, 0.85)
	}
	if distDot <= dotR {
		hl := trayClamp01(1.0 - math.Hypot(u-(dotX-0.04), v-(dotY-0.04))/dotR)
		if connected {
			r = trayLerp(22, 134, hl*0.65)
			g = trayLerp(214, 255, hl*0.65)
			b = trayLerp(102, 178, hl*0.65)
		} else {
			r = trayLerp(239, 254, hl*0.65)
			g = trayLerp(58, 160, hl*0.65)
			b = trayLerp(68, 160, hl*0.65)
		}
	}

	return r, g, b, a
}

func traySdRoundedBox(px, py, bx, by, r float64) float64 {
	qx := math.Abs(px) - bx + r
	qy := math.Abs(py) - by + r
	return math.Min(math.Max(qx, qy), 0) + math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) - r
}

func traySdSegment(px, py, ax, ay, bx, by float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	den := bax*bax + bay*bay
	if den <= 1e-12 {
		return math.Hypot(pax, pay)
	}
	h := trayClamp01((pax*bax + pay*bay) / den)
	return math.Hypot(pax-bax*h, pay-bay*h)
}

func trayLerp(a, b, t float64) float64 { return a + (b-a)*t }

func trayClamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func trayClampByte(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(v + 0.5)
}
