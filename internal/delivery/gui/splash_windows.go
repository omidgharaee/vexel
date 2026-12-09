//go:build windows

package gui

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsPopup           = 0x80000000
	wsExTopmost       = 0x00000008
	wsExToolWindow    = 0x00000080
	swShowNoActivate  = 4
	smCxScreen        = 0
	smCyScreen        = 1
	wmDestroy         = 0x0002
	wmPaint           = 0x000F
	wmClose           = 0x0010
	wmEraseBkgnd      = 0x0014
	wmTimer           = 0x0113
	dtCenter          = 0x00000001
	dtSingleLine      = 0x00000020
	dtVCenter         = 0x00000004
	dtNoPrefix        = 0x00000800
	dtRTLReading      = 0x00020000
	srcCopy           = 0x00CC0020
	transparentBkMode = 1
	diNormal          = 0x0003
	fwBold            = 700
	fwNormal          = 400
	cleartypeQuality  = 5
	defaultCharset    = 1
	splashWidth       = 420
	splashHeight      = 210
)

var (
	modKernel32               = windows.NewLazySystemDLL("kernel32.dll")
	modUser32                 = windows.NewLazySystemDLL("user32.dll")
	modGdi32                  = windows.NewLazySystemDLL("gdi32.dll")
	procGetModuleHandleW      = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW      = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW       = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW        = modUser32.NewProc("DefWindowProcW")
	procShowWindow            = modUser32.NewProc("ShowWindow")
	procUpdateWindow          = modUser32.NewProc("UpdateWindow")
	procGetMessageW           = modUser32.NewProc("GetMessageW")
	procTranslateMessage      = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW      = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage       = modUser32.NewProc("PostQuitMessage")
	procPostMessageW          = modUser32.NewProc("PostMessageW")
	procDestroyWindow         = modUser32.NewProc("DestroyWindow")
	procGetSystemMetrics      = modUser32.NewProc("GetSystemMetrics")
	procBeginPaint            = modUser32.NewProc("BeginPaint")
	procEndPaint              = modUser32.NewProc("EndPaint")
	procInvalidateRect        = modUser32.NewProc("InvalidateRect")
	procFillRect              = modUser32.NewProc("FillRect")
	procDrawTextW             = modUser32.NewProc("DrawTextW")
	procSetTimer              = modUser32.NewProc("SetTimer")
	procKillTimer             = modUser32.NewProc("KillTimer")
	procLoadIconW             = modUser32.NewProc("LoadIconW")
	procLoadImageW            = modUser32.NewProc("LoadImageW")
	procDestroyIcon           = modUser32.NewProc("DestroyIcon")
	procDrawIconEx            = modUser32.NewProc("DrawIconEx")
	procSetWindowRgn          = modUser32.NewProc("SetWindowRgn")
	procCreateSolidBrush      = modGdi32.NewProc("CreateSolidBrush")
	procCreatePen             = modGdi32.NewProc("CreatePen")
	procCreateFontW           = modGdi32.NewProc("CreateFontW")
	procCreateRoundRectRgn    = modGdi32.NewProc("CreateRoundRectRgn")
	procCreateCompatibleDC    = modGdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBmp   = modGdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject          = modGdi32.NewProc("SelectObject")
	procDeleteObject          = modGdi32.NewProc("DeleteObject")
	procDeleteDC              = modGdi32.NewProc("DeleteDC")
	procBitBlt                = modGdi32.NewProc("BitBlt")
	procRoundRect             = modGdi32.NewProc("RoundRect")
	procSetBkMode             = modGdi32.NewProc("SetBkMode")
	procSetTextColor          = modGdi32.NewProc("SetTextColor")
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type winRect struct {
	Left, Top, Right, Bottom int32
}

type paintStruct struct {
	HDC       uintptr
	Erase     int32
	Paint     winRect
	Restore   int32
	IncUpdate int32
	Reserved  [32]byte
}

type winMsg struct {
	HWND    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

// SplashScreen renders an instant, flicker-free native Win32 loading splash window
// while backend services and WebView2 initialize.
type SplashScreen struct {
	mu      sync.Mutex
	hwnd    uintptr
	closed  bool
	done    chan struct{}
	step    int32
	hIcon   uintptr
	fontLg  uintptr
	fontSm  uintptr
	title   string
	message string
}

var (
	splashRegistryMu sync.Mutex
	activeSplash     *SplashScreen
	splashClassOnce  sync.Once
	splashClassName  *uint16
)

// ShowSplash launches the native splash window immediately on its own UI thread.
func ShowSplash(title, message string, iconID uint) *SplashScreen {
	s := &SplashScreen{
		done:    make(chan struct{}),
		title:   title,
		message: message,
	}

	ready := make(chan struct{})
	go s.runLoop(iconID, ready)
	<-ready
	return s
}

// Close smoothly closes the splash window from any goroutine (safe to call multiple times).
func (s *SplashScreen) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	hwnd := s.hwnd
	s.mu.Unlock()

	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
	<-s.done
}

func (s *SplashScreen) runLoop(iconID uint, ready chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(s.done)

	hInst, _, _ := procGetModuleHandleW.Call(0)

	splashClassOnce.Do(func() {
		splashClassName, _ = windows.UTF16PtrFromString("VexelSplashWindow")
		wc := wndClassExW{
			Size:      uint32(unsafe.Sizeof(wndClassExW{})),
			WndProc:   syscall.NewCallback(splashWndProc),
			Instance:  hInst,
			ClassName: splashClassName,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})

	if iconID > 0 {
		const imageIcon = 1
		s.hIcon, _, _ = procLoadImageW.Call(hInst, uintptr(iconID), imageIcon, 64, 64, 0)
		if s.hIcon != 0 {
			defer func(ico uintptr) { procDestroyIcon.Call(ico) }(s.hIcon)
		} else {
			s.hIcon, _, _ = procLoadIconW.Call(hInst, uintptr(iconID))
		}
	}
	fontName, _ := windows.UTF16PtrFromString("Segoe UI")
	s.fontLg, _, _ = procCreateFontW.Call(
		i32ptr(-22), 0, 0, 0, fwBold, 0, 0, 0,
		defaultCharset, 0, 0, cleartypeQuality, 0, uintptr(unsafe.Pointer(fontName)),
	)
	s.fontSm, _, _ = procCreateFontW.Call(
		i32ptr(-14), 0, 0, 0, fwNormal, 0, 0, 0,
		defaultCharset, 0, 0, cleartypeQuality, 0, uintptr(unsafe.Pointer(fontName)),
	)
	defer func() {
		if s.fontLg != 0 {
			procDeleteObject.Call(s.fontLg)
		}
		if s.fontSm != 0 {
			procDeleteObject.Call(s.fontSm)
		}
	}()

	screenW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int32(screenW) - splashWidth) / 2
	posY := (int32(screenH) - splashHeight) / 2

	splashRegistryMu.Lock()
	activeSplash = s
	splashRegistryMu.Unlock()
	defer func() {
		splashRegistryMu.Lock()
		if activeSplash == s {
			activeSplash = nil
		}
		splashRegistryMu.Unlock()
	}()

	titlePtr, _ := windows.UTF16PtrFromString(s.title)
	hwnd, _, _ := procCreateWindowExW.Call(
		wsExTopmost|wsExToolWindow,
		uintptr(unsafe.Pointer(splashClassName)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsPopup,
		uintptr(posX), uintptr(posY),
		splashWidth, splashHeight,
		0, 0, hInst, 0,
	)

	s.mu.Lock()
	s.hwnd = hwnd
	alreadyClosed := s.closed
	s.mu.Unlock()

	close(ready)

	if hwnd == 0 || alreadyClosed {
		if hwnd != 0 {
			procDestroyWindow.Call(hwnd)
		}
		return
	}

	// Rounded corners
	rgn, _, _ := procCreateRoundRectRgn.Call(0, 0, splashWidth+1, splashHeight+1, 24, 24)
	if rgn != 0 {
		procSetWindowRgn.Call(hwnd, rgn, 1)
	}

	procSetTimer.Call(hwnd, 1, 28, 0)
	procShowWindow.Call(hwnd, swShowNoActivate)
	procUpdateWindow.Call(hwnd)

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func splashWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	splashRegistryMu.Lock()
	s := activeSplash
	splashRegistryMu.Unlock()

	switch msg {
	case wmEraseBkgnd:
		return 1
	case wmTimer:
		if s != nil {
			s.step = (s.step + 6) % (splashWidth + 140)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0
	case wmPaint:
		if s != nil {
			s.paint(hwnd)
			return 0
		}
	case wmClose:
		procKillTimer.Call(hwnd, 1)
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

func (s *SplashScreen) paint(hwnd uintptr) {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

	// Double-buffer in memory DC for zero flicker.
	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	defer procDeleteDC.Call(memDC)
	bmp, _, _ := procCreateCompatibleBmp.Call(hdc, splashWidth, splashHeight)
	defer procDeleteObject.Call(bmp)
	oldBmp, _, _ := procSelectObject.Call(memDC, bmp)
	defer procSelectObject.Call(memDC, oldBmp)

	// Background (#0b1120 -> BGR 0x20110B)
	bgBrush, _, _ := procCreateSolidBrush.Call(rgb(11, 17, 32))
	defer procDeleteObject.Call(bgBrush)
	fullRect := winRect{0, 0, splashWidth, splashHeight}
	procFillRect.Call(memDC, uintptr(unsafe.Pointer(&fullRect)), bgBrush)

	// Subtle rounded border (#2563eb)
	borderPen, _, _ := procCreatePen.Call(0, 2, rgb(37, 99, 235))
	defer procDeleteObject.Call(borderPen)
	oldPen, _, _ := procSelectObject.Call(memDC, borderPen)
	oldBrush, _, _ := procSelectObject.Call(memDC, bgBrush)
	procRoundRect.Call(memDC, 1, 1, splashWidth-1, splashHeight-1, 22, 22)
	procSelectObject.Call(memDC, oldPen)
	procSelectObject.Call(memDC, oldBrush)

	// Draw embedded 64x64 app icon 1:1 centered at top
	if s.hIcon != 0 {
		procDrawIconEx.Call(memDC, (splashWidth-64)/2, 20, s.hIcon, 64, 64, 0, 0, diNormal)
	}

	procSetBkMode.Call(memDC, transparentBkMode)

	// Title
	oldFont, _, _ := procSelectObject.Call(memDC, s.fontLg)
	procSetTextColor.Call(memDC, rgb(241, 245, 249))
	titleRect := winRect{20, 90, splashWidth - 20, 122}
	drawText(memDC, s.title, &titleRect, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

	// Status subtitle (only enable RTL reading order when message contains RTL characters)
	procSelectObject.Call(memDC, s.fontSm)
	procSetTextColor.Call(memDC, rgb(148, 163, 184))
	subRect := winRect{20, 124, splashWidth - 20, 150}
	subFlags := uintptr(dtCenter | dtSingleLine | dtVCenter | dtNoPrefix)
	if containsRTL(s.message) {
		subFlags |= dtRTLReading
	}
	drawText(memDC, s.message, &subRect, subFlags)
	procSelectObject.Call(memDC, oldFont)

	// Progress track
	const (
		trackL = 54
		trackT = 166
		trackR = splashWidth - 54
		trackB = 174
	)
	trackBrush, _, _ := procCreateSolidBrush.Call(rgb(30, 41, 59))
	defer procDeleteObject.Call(trackBrush)
	trackPen, _, _ := procCreatePen.Call(0, 1, rgb(36, 49, 74))
	defer procDeleteObject.Call(trackPen)
	p1, _, _ := procSelectObject.Call(memDC, trackPen)
	b1, _, _ := procSelectObject.Call(memDC, trackBrush)
	procRoundRect.Call(memDC, trackL, trackT, trackR, trackB, 8, 8)
	procSelectObject.Call(memDC, p1)
	procSelectObject.Call(memDC, b1)

	// Sliding animated progress bar (#38bdf8)
	barW := int32(96)
	barStart := int32(trackL) - barW + s.step
	if barStart < trackL {
		barStart = trackL
	}
	barEnd := int32(trackL) - barW + s.step + barW
	if barEnd > trackR {
		barEnd = trackR
	}
	if barEnd > barStart {
		barBrush, _, _ := procCreateSolidBrush.Call(rgb(56, 189, 248))
		defer procDeleteObject.Call(barBrush)
		barPen, _, _ := procCreatePen.Call(0, 1, rgb(56, 189, 248))
		defer procDeleteObject.Call(barPen)
		p2, _, _ := procSelectObject.Call(memDC, barPen)
		b2, _, _ := procSelectObject.Call(memDC, barBrush)
		procRoundRect.Call(memDC, uintptr(barStart), trackT, uintptr(barEnd), trackB, 8, 8)
		procSelectObject.Call(memDC, p2)
		procSelectObject.Call(memDC, b2)
	}

	procBitBlt.Call(hdc, 0, 0, splashWidth, splashHeight, memDC, 0, 0, srcCopy)
}

func containsRTL(s string) bool {
	for _, r := range s {
		if (r >= 0x0590 && r <= 0x08FF) || (r >= 0xFB50 && r <= 0xFDFF) || (r >= 0xFE70 && r <= 0xFEFF) {
			return true
		}
	}
	return false
}

func drawText(hdc uintptr, text string, rect *winRect, flags uintptr) {
	u16, err := windows.UTF16FromString(text)
	if err != nil || len(u16) == 0 {
		return
	}
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)-1), uintptr(unsafe.Pointer(rect)), flags)
}

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

func i32ptr(v int32) uintptr {
	return uintptr(uint32(v))
}
