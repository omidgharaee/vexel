//go:build windows

package winnet

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modShell32Icon     = windows.NewLazySystemDLL("shell32.dll")
	modUser32Icon      = windows.NewLazySystemDLL("user32.dll")
	modGdi32Icon       = windows.NewLazySystemDLL("gdi32.dll")
	procExtractIconExW = modShell32Icon.NewProc("ExtractIconExW")
	procDestroyIcon    = modUser32Icon.NewProc("DestroyIcon")
	procGetIconInfo    = modUser32Icon.NewProc("GetIconInfo")
	procGetDC          = modUser32Icon.NewProc("GetDC")
	procReleaseDC      = modUser32Icon.NewProc("ReleaseDC")
	procGetObjectW     = modGdi32Icon.NewProc("GetObjectW")
	procGetDIBits      = modGdi32Icon.NewProc("GetDIBits")
	procDeleteObjIcon  = modGdi32Icon.NewProc("DeleteObject")
)

type iconInfoW struct {
	Icon     int32
	HotspotX uint32
	HotspotY uint32
	_        uint32
	Mask     uintptr
	Color    uintptr
}

type winBitmap struct {
	Type       int32
	Width      int32
	Height     int32
	WidthBytes int32
	Planes     uint16
	BitsPixel  uint16
	Bits       uintptr
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

// WindowsIconExtractor implements ports.IconExtractor using Win32 ExtractIconExW + GetDIBits
// with an in-memory PNG cache.
type WindowsIconExtractor struct {
	mu    sync.RWMutex
	cache map[string][]byte
}

// NewWindowsIconExtractor constructs a WindowsIconExtractor instance.
func NewWindowsIconExtractor() *WindowsIconExtractor {
	return &WindowsIconExtractor{
		cache: make(map[string][]byte),
	}
}

// ExtractIconPNG extracts the 32x32 primary icon from exePath as PNG bytes.
func (e *WindowsIconExtractor) ExtractIconPNG(exePath string) ([]byte, error) {
	cleaned := strings.TrimSpace(strings.Trim(exePath, `"`))
	if cleaned == "" {
		return nil, errors.New("empty executable path")
	}
	key := strings.ToLower(cleaned)

	e.mu.RLock()
	if cached, ok := e.cache[key]; ok {
		e.mu.RUnlock()
		return cached, nil
	}
	e.mu.RUnlock()

	pngBytes, err := extractExeIconBytes(cleaned)
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	e.cache[key] = pngBytes
	e.mu.Unlock()
	return pngBytes, nil
}

func extractExeIconBytes(exePath string) ([]byte, error) {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}

	var hIcon uintptr
	count, _, _ := procExtractIconExW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		uintptr(unsafe.Pointer(&hIcon)),
		0,
		1,
	)
	if count == 0 || hIcon == 0 {
		return nil, errors.New("no icon found in executable")
	}
	defer procDestroyIcon.Call(hIcon)

	var ii iconInfoW
	ok, _, _ := procGetIconInfo.Call(hIcon, uintptr(unsafe.Pointer(&ii)))
	if ok == 0 {
		return nil, errors.New("GetIconInfo failed")
	}
	if ii.Mask != 0 {
		defer procDeleteObjIcon.Call(ii.Mask)
	}
	if ii.Color != 0 {
		defer procDeleteObjIcon.Call(ii.Color)
	}
	if ii.Color == 0 {
		return nil, errors.New("monochrome icon unsupported")
	}

	var bmp winBitmap
	if ret, _, _ := procGetObjectW.Call(ii.Color, unsafe.Sizeof(bmp), uintptr(unsafe.Pointer(&bmp))); ret == 0 {
		return nil, errors.New("GetObjectW failed")
	}
	w, h := int(bmp.Width), int(bmp.Height)
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return nil, errors.New("invalid icon bitmap dimensions")
	}

	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, hdc)

	bmi := bitmapInfoHeader{
		Size:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:    int32(w),
		Height:   -int32(h), // Top-down DIB
		Planes:   1,
		BitCount: 32,
	}

	pixels := make([]byte, w*h*4)
	lines, _, _ := procGetDIBits.Call(
		hdc,
		ii.Color,
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bmi)),
		0,
	)
	if lines == 0 {
		return nil, errors.New("GetDIBits color failed")
	}

	hasAlpha := false
	for i := 3; i < len(pixels); i += 4 {
		if pixels[i] != 0 {
			hasAlpha = true
			break
		}
	}

	var maskPixels []byte
	if !hasAlpha && ii.Mask != 0 {
		maskPixels = make([]byte, w*h*4)
		_, _, _ = procGetDIBits.Call(
			hdc,
			ii.Mask,
			0,
			uintptr(h),
			uintptr(unsafe.Pointer(&maskPixels[0])),
			uintptr(unsafe.Pointer(&bmi)),
			0,
		)
	}

	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			b, g, r, a := pixels[off], pixels[off+1], pixels[off+2], pixels[off+3]
			if !hasAlpha {
				if len(maskPixels) == len(pixels) && maskPixels[off] == 0 {
					a = 255
				} else if len(maskPixels) == 0 {
					a = 255
				}
			}
			img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
		}
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
