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

	"github.com/jchv/go-webview2"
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

// Run blocks on the UI thread until the application is explicitly exited or ctx is cancelled.
func (d *DesktopWindow) Run(ctx context.Context) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dataPath := filepath.Join(os.TempDir(), "Vexel-WebView2")

	// Vexel's UI is 100% locally served from 127.0.0.1 with embedded assets.
	// Bypass Windows System Proxy / WPAD auto-detect and background Chromium probes so
	// launching while another VPN/proxy (e.g. Happ, Clash, corporate PAC) is active is instant.
	ensureWebView2BrowserArgs("--no-proxy-server", "--disable-background-networking")

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     d.cfg.Debug,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  d.cfg.Title,
			Width:  d.cfg.Width,
			Height: d.cfg.Height,
			IconId: d.cfg.IconID,
			Center: true,
		},
	})

	if w == nil {
		// Fallback gracefully to system default browser if WebView2 runtime is unavailable.
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", d.cfg.URL).Start()
		<-ctx.Done()
		return
	}

	w.SetSize(int(d.cfg.Width), int(d.cfg.Height), webview2.HintFixed)

	hwnd := uintptr(w.Window())
	if hwnd != 0 {
		procShowWindow.Call(hwnd, swHide)
	}
	d.mu.Lock()
	initState := d.initialState
	d.mu.Unlock()
	tm := attachTray(hwnd, d.cfg.IconID, d.cfg.Title, initState, d.cfg.Callbacks, func() {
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
