//go:build windows

package gui

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

const spiGetWorkArea = 0x0030

var (
	procSystemParametersInfoW = modUser32.NewProc("SystemParametersInfoW")
	fallbackClassOnce         sync.Once
	fallbackClassName         *uint16
	fallbackWndProcOnce       sync.Once
	fallbackWndProcPtr        uintptr
)

// WindowConfig configures the native desktop GUI window.
type WindowConfig struct {
	Title     string
	URL       string
	Width     uint
	Height    uint
	IconID    uint
	Debug     bool
	Callbacks TrayCallbacks
}

// DesktopWindow wraps an Edge WebView2 native Windows window with System Tray support.
type DesktopWindow struct {
	cfg WindowConfig

	mu           sync.Mutex
	wv           webview2.WebView
	hwnd         uintptr
	tray         *trayManager
	initialState TrayState
}

// NewDesktopWindow constructs a DesktopWindow instance.
func NewDesktopWindow(cfg WindowConfig) *DesktopWindow {
	if cfg.Width == 0 {
		cfg.Width = 1180
	}
	if cfg.Height == 0 {
		cfg.Height = 780
	}
	return &DesktopWindow{cfg: cfg}
}

// HWND returns the native Win32 window handle (0 if not yet created or closed).
func (d *DesktopWindow) HWND() uintptr {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hwnd
}

// Run blocks on the UI thread until the application is explicitly exited or ctx is cancelled.
func (d *DesktopWindow) Run(ctx context.Context) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Persist WebView2 profile under private per-user LocalAppData cache instead of %TEMP%.
	dataPath := filepath.Join(os.TempDir(), "Vexel-WebView2")
	if cacheBase, err := os.UserCacheDir(); err == nil && cacheBase != "" {
		dataPath = filepath.Join(cacheBase, "Vexel", "WebView2")
	}

	// Vexel's UI is 100% locally served from 127.0.0.1 with embedded assets.
	// Bypass Windows System Proxy / WPAD auto-detect and background Chromium probes so
	// launching while another VPN/proxy (e.g. Happ, Clash, corporate PAC) is active is instant.
	ensureWebView2BrowserArgs("--no-proxy-server", "--disable-background-networking")

	initW, initH, minW, minH := computeInitialWindowSize(int(d.cfg.Width), int(d.cfg.Height))

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     d.cfg.Debug,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  d.cfg.Title,
			Width:  uint(initW),
			Height: uint(initH),
			IconId: d.cfg.IconID,
			Center: true,
		},
	})

	if w == nil {
		// Fallback gracefully to system default browser while keeping a System Tray icon
		// so the user can reopen the dashboard or exit cleanly without a zombie process.
		d.runBrowserFallbackWithTray(ctx)
		return
	}

	// Allow free resizing & maximizing while enforcing a clean minimum size.
	w.SetSize(minW, minH, webview2.HintMin)
	w.SetSize(initW, initH, webview2.HintNone)

	hwnd := uintptr(w.Window())
	if hwnd != 0 {
		procShowWindow.Call(hwnd, swHide)
	}
	d.mu.Lock()
	initState := d.initialState
	d.hwnd = hwnd
	d.mu.Unlock()
	tm := attachTray(hwnd, d.cfg.IconID, d.cfg.Title, initState, d.cfg.Callbacks, nil, func() {
		w.Terminate()
	})

	d.mu.Lock()
	d.wv = w
	d.tray = tm
	d.mu.Unlock()

	defer func() {
		if tm != nil {
			tm.removeIcon()
		}
		d.mu.Lock()
		d.wv = nil
		d.hwnd = 0
		d.tray = nil
		d.mu.Unlock()
		w.Destroy()
	}()

	go func() {
		<-ctx.Done()
		d.Close()
	}()

	w.Navigate(d.cfg.URL)
	w.Run()
}

func (d *DesktopWindow) runBrowserFallbackWithTray(ctx context.Context) {
	openInDefaultBrowser(d.cfg.URL)

	hInst, _, _ := procGetModuleHandleW.Call(0)
	fallbackWndProcOnce.Do(func() {
		fallbackWndProcPtr = syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
			if msg == wmDestroy {
				procPostQuitMessage.Call(0)
				return 0
			}
			ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
			return ret
		})
	})
	fallbackClassOnce.Do(func() {
		fallbackClassName, _ = windows.UTF16PtrFromString("VexelTrayFallbackWindow")
		wc := wndClassExW{
			Size:      uint32(unsafe.Sizeof(wndClassExW{})),
			WndProc:   fallbackWndProcPtr,
			Instance:  hInst,
			ClassName: fallbackClassName,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})

	titlePtr, _ := windows.UTF16PtrFromString(d.cfg.Title)
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(fallbackClassName)),
		uintptr(unsafe.Pointer(titlePtr)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		<-ctx.Done()
		return
	}

	d.mu.Lock()
	initState := d.initialState
	d.hwnd = hwnd
	d.mu.Unlock()

	tm := attachTray(hwnd, d.cfg.IconID, d.cfg.Title, initState, d.cfg.Callbacks, func() {
		openInDefaultBrowser(d.cfg.URL)
	}, func() {
		procDestroyWindow.Call(hwnd)
	})

	d.mu.Lock()
	d.tray = tm
	d.mu.Unlock()

	defer func() {
		if tm != nil {
			tm.removeIcon()
		}
		d.mu.Lock()
		d.hwnd = 0
		d.tray = nil
		d.mu.Unlock()
	}()

	go func() {
		<-ctx.Done()
		d.Close()
	}()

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

func openInDefaultBrowser(targetURL string) {
	if targetURL == "" {
		return
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
}

func computeInitialWindowSize(logicalW, logicalH int) (initW, initH, minW, minH int) {
	dpi := int(systemDPI())
	initW = (logicalW*dpi + 48) / 96
	initH = (logicalH*dpi + 48) / 96
	minW = (880*dpi + 48) / 96
	minH = (560*dpi + 48) / 96

	var work winRect
	if ret, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&work)), 0); ret != 0 {
		workW := int(work.Right - work.Left)
		workH := int(work.Bottom - work.Top)
		if workW > 320 && initW > workW-24 {
			initW = workW - 24
		}
		if workH > 240 && initH > workH-24 {
			initH = workH - 24
		}
	}
	if minW > initW {
		minW = initW
	}
	if minH > initH {
		minH = initH
	}
	return initW, initH, minW, minH
}

// SetConnected updates the System Tray Vexel icon status dot (green when connected, red when disconnected).
func (d *DesktopWindow) SetConnected(connected bool) {
	if d == nil {
		return
	}
	d.mu.Lock()
	st := d.initialState
	st.Connected = connected
	d.mu.Unlock()
	d.SetTrayState(st)
}

// SetTrayState updates the System Tray icon dot, tooltip, and menu state.
func (d *DesktopWindow) SetTrayState(st TrayState) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.initialState = st
	tm := d.tray
	d.mu.Unlock()

	if tm != nil {
		tm.setState(st)
	}
}

// Show restores and brings the main window to the foreground (including from the system tray).
func (d *DesktopWindow) Show() {
	d.mu.Lock()
	w := d.wv
	tm := d.tray
	d.mu.Unlock()

	if w != nil {
		w.Dispatch(func() {
			if tm != nil {
				tm.showWindow()
			}
		})
		return
	}
	if tm != nil {
		tm.showWindow()
	}
}

// Close forces a real exit (removing the tray icon and terminating the UI loop).
func (d *DesktopWindow) Close() {
	d.mu.Lock()
	w := d.wv
	tm := d.tray
	d.mu.Unlock()

	if tm != nil {
		tm.requestExit()
		return
	}
	if w != nil {
		w.Dispatch(func() {
			w.Terminate()
		})
	}
}

func ensureWebView2BrowserArgs(flags ...string) {
	cur := strings.TrimSpace(os.Getenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"))
	parts := strings.Fields(cur)
	existing := make(map[string]bool, len(parts))
	for _, p := range parts {
		existing[strings.ToLower(p)] = true
	}
	for _, f := range flags {
		if !existing[strings.ToLower(f)] {
			parts = append(parts, f)
			existing[strings.ToLower(f)] = true
		}
	}
	_ = os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", strings.Join(parts, " "))
}
