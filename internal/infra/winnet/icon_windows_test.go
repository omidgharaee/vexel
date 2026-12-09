//go:build windows

package winnet

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"unsafe"
)

func TestIconStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(iconInfoW{}); got != 32 {
		t.Fatalf("sizeof(iconInfoW) = %d, want 32", got)
	}
	if got := unsafe.Sizeof(winBitmap{}); got != 32 {
		t.Fatalf("sizeof(winBitmap) = %d, want 32", got)
	}
	if got := unsafe.Sizeof(bitmapInfoHeader{}); got != 40 {
		t.Fatalf("sizeof(bitmapInfoHeader) = %d, want 40", got)
	}
}

func TestExtractExeIconPNG(t *testing.T) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	explorerPath := filepath.Join(sysRoot, "explorer.exe")

	ext := NewWindowsIconExtractor()
	data, err := ext.ExtractIconPNG(explorerPath)
	if err != nil {
		t.Fatalf("ExtractIconPNG(%s) failed: %v", explorerPath, err)
	}
	if !bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("expected PNG header, got %x", data[:min(8, len(data))])
	}
	t.Logf("Extracted %d bytes PNG icon from %s", len(data), explorerPath)
}
