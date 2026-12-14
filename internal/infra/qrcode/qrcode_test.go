package qrcode

import (
	"strings"
	"testing"
)

func TestEncodeAndRenderSVG(t *testing.T) {
	// Version 1 short payload
	grid1, err := Encode("hello")
	if err != nil {
		t.Fatalf("Encode short failed: %v", err)
	}
	if len(grid1) != 21 || len(grid1[0]) != 21 {
		t.Fatalf("expected 21x21 Version 1 QR, got %dx%d", len(grid1), len(grid1[0]))
	}
	// Verify finder pattern corners are dark
	if !grid1[0][0] || !grid1[3][3] || !grid1[0][20] || !grid1[20][0] {
		t.Fatalf("expected finder pattern dark modules")
	}
	// Verify dark module at (8, size-8)
	if !grid1[21-8][8] {
		t.Fatalf("expected fixed dark module at (8, 13)")
	}

	// Realistic VLESS URI (~220 bytes -> Version 10+ with 16-bit char count & alignment patterns)
	vless := "vless://11111111-2222-3333-4444-555555555555@example.vexel.net:443?encryption=none&security=reality&sni=www.google.com&fp=chrome&pbk=abcdefghijklmnop1234567890&sid=abcd1234&type=tcp&flow=xtls-rprx-vision#Germany-VIP"
	svg, err := RenderSVG(vless)
	if err != nil {
		t.Fatalf("RenderSVG(vless) failed: %v", err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") || !strings.Contains(svg, "<path ") {
		t.Fatalf("invalid SVG output: %q", svg[:min(len(svg), 120)])
	}

	// High-capacity payload (~2,200 bytes -> Version 35..40) must succeed cleanly.
	longJSON := `{"protocol":"vless","remark":"` + strings.Repeat("A", 2100) + `"}`
	gridBig, err := Encode(longJSON)
	if err != nil {
		t.Fatalf("Encode high-capacity payload failed: %v", err)
	}
	if len(gridBig) <= 97 || len(gridBig) > 177 {
		t.Fatalf("expected QR version 21..40 dimension (101..177), got %d", len(gridBig))
	}
}

func TestPenaltyRule3DetectsFinderLikePattern(t *testing.T) {
	n := 15
	grid := make([][]bool, n)
	for y := 0; y < n; y++ {
		grid[y] = make([]bool, n)
	}
	baseScore := penaltyScore(grid)

	// Place 10111010000 in row 0
	pat := []bool{true, false, true, true, true, false, true, false, false, false, false}
	copy(grid[0], pat)
	if !matchFinderRule3Row(grid[0], 0) {
		t.Fatalf("expected matchFinderRule3Row to detect 10111010000")
	}
	_ = baseScore
}
