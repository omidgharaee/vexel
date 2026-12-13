//go:build windows

package gui

import (
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/infra/crashlog"
)

const (
	wmUser                 = 0x0400
	wmTrayCallback         = wmUser + 101
	wmAppForceExit         = wmUser + 102
	wmLButtonUp            = 0x0202
	wmLButtonDblClk        = 0x0203
	wmRButtonUp            = 0x0205
	wmContextMenu          = 0x007B
	wmCommand              = 0x0111
	wmSize                 = 0x0005
	wmPowerBroadcast       = 0x0218
	pbtAPMResumeSuspend    = 0x0007
	pbtAPMResumeAutomatic  = 0x0012
	sizeMinimized          = 1
	swHide                 = 0
	swRestore              = 9
	nimAdd                 = 0x00000000
	nimModify              = 0x00000001
	nimDelete              = 0x00000002
	nifMessage             = 0x00000001
	nifIcon                = 0x00000002
	nifTip                 = 0x00000004
	tpmRightButton         = 0x0002
	tpmBottomAlign         = 0x0020
	tpmReturnCmd           = 0x0100
	mfString               = 0x00000000
	mfGrayed               = 0x00000001
	mfDisabled             = 0x00000002
	mfChecked              = 0x00000008
	mfSeparator            = 0x00000800
	trayMenuStatusID       = 1000
	trayMenuShowID         = 1001
	trayMenuExitID         = 1002
	trayMenuToggleID       = 1003
	trayMenuReselectID     = 1004
	trayMenuModeProxyID    = 1005
	trayMenuModeTunnelID   = 1006
	trayMenuModeHybridID   = 1007
	trayIconID             = 1
)

// TrayState describes live connection state reflected in the System Tray icon, tooltip, and menu.
type TrayState struct {
	Connected bool
	Mode      string
	NodeName  string
}

// TrayCallbacks wires interactive System Tray menu actions and Windows Sleep/Wake resume events.
type TrayCallbacks struct {
	OnToggleConnect func()
	OnSelectMode    func(mode string)
	OnReselectBest  func()
	OnSystemResume  func()
}

var (
	modShell32              = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIconW    = modShell32.NewProc("Shell_NotifyIconW")
	procSetWindowLongPtrW   = modUser32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW     = modUser32.NewProc("CallWindowProcW")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW         = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu      = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu         = modUser32.NewProc("DestroyMenu")
	procGetCursorPos        = modUser32.NewProc("GetCursorPos")
	procSendMessageW        = modUser32.NewProc("SendMessageW")
)

type winPoint struct {
	X, Y int32
}

type notifyIconDataW struct {
	Size              uint32
	_                 uint32
	HWND              uintptr
	ID                uint32
	Flags             uint32
	CallbackMessage   uint32
	_                 uint32
	Icon              uintptr
	Tip               [128]uint16
	State             uint32
	StateMask         uint32
	Info              [256]uint16
	TimeoutOrVersion  uint32
	InfoTitle         [64]uint16
	InfoFlags         uint32
	GUIDItem          windows.GUID
	BalloonIcon       uintptr
}

type trayManager struct {
	mu               sync.Mutex
	hwnd             uintptr
	prevWndProc      uintptr
	icon             uintptr
	iconConnected    uintptr
	iconDisconnected uintptr
	connected        bool
	mode             string
	nodeName         string
	tip              string
	allowExit        bool
	installed        bool
	callbacks        TrayCallbacks
	onShow           func()
	onExit           func()
}

var (
	trayRegistryMu sync.Mutex
	activeTray     *trayManager
)

func attachTray(hwnd uintptr, iconID uint, tip string, initialState TrayState, callbacks TrayCallbacks, onExit func()) *trayManager {
	if hwnd == 0 {
		return nil
	}
	hInst, _, _ := procGetModuleHandleW.Call(0)
	var fallbackIcon uintptr
	if iconID > 0 {
		fallbackIcon, _, _ = procLoadIconW.Call(hInst, uintptr(iconID))
	}
	iconConn := createTrayStatusIcon(true)
	iconDisc := createTrayStatusIcon(false)

	activeIcon := iconDisc
	if initialState.Connected {
		activeIcon = iconConn
	}
	if activeIcon == 0 {
		activeIcon = fallbackIcon
	}

	tm := &trayManager{
		hwnd:             hwnd,
		icon:             activeIcon,
		iconConnected:    iconConn,
		iconDisconnected: iconDisc,
		connected:        initialState.Connected,
		mode:             initialState.Mode,
		nodeName:         initialState.NodeName,
		tip:              tip,
		callbacks:        callbacks,
		onExit:           onExit,
	}

	trayRegistryMu.Lock()
	activeTray = tm
	trayRegistryMu.Unlock()

	gwlWndProc := -4
	prev, _, _ := procSetWindowLongPtrW.Call(hwnd, uintptr(gwlWndProc), syscall.NewCallback(traySubclassProc))
	tm.prevWndProc = prev

	tm.addIcon()
	return tm
}

func (tm *trayManager) trayTooltip(connected bool, nodeName string) string {
	base := tm.tip
	if base == "" {
		base = "Vexel"
	}
	if connected {
		if nodeName != "" {
			r := []rune(nodeName)
			if len(r) > 40 {
				nodeName = string(r[:40]) + "..."
			}
			return base + " • Connected (" + nodeName + ")"
		}
		return base + " • Connected"
	}
	return base + " • Disconnected"
}

func (tm *trayManager) setState(st TrayState) {
	if tm == nil || tm.hwnd == 0 {
		return
	}
	tm.mu.Lock()
	changedIconOrTip := tm.connected != st.Connected || tm.nodeName != st.NodeName
	tm.connected = st.Connected
	if st.Mode != "" {
		tm.mode = st.Mode
	}
	tm.nodeName = st.NodeName
	if !tm.installed || !changedIconOrTip {
		tm.mu.Unlock()
		return
	}
	nextIcon := tm.iconDisconnected
	if st.Connected {
		nextIcon = tm.iconConnected
	}
	if nextIcon == 0 {
		nextIcon = tm.icon
	} else {
		tm.icon = nextIcon
	}
	hwnd := tm.hwnd
	tip := tm.trayTooltip(st.Connected, st.NodeName)
	tm.mu.Unlock()

	nid := notifyIconDataW{
		Size:  uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWND:  hwnd,
		ID:    trayIconID,
		Flags: nifIcon | nifTip,
		Icon:  nextIcon,
	}
	copyUTF16(nid.Tip[:], tip)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (tm *trayManager) addIcon() {
	if tm == nil || tm.hwnd == 0 {
		return
	}
	tm.mu.Lock()
	tip := tm.trayTooltip(tm.connected, tm.nodeName)
	icon := tm.icon
	tm.mu.Unlock()

	nid := notifyIconDataW{
		Size:            uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWND:            tm.hwnd,
		ID:              trayIconID,
		Flags:           nifMessage | nifIcon | nifTip,
		CallbackMessage: wmTrayCallback,
		Icon:            icon,
	}
	copyUTF16(nid.Tip[:], tip)
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))

	tm.mu.Lock()
	tm.installed = true
	tm.mu.Unlock()
}

func (tm *trayManager) removeIcon() {
	if tm == nil || tm.hwnd == 0 {
		return
	}
	tm.mu.Lock()
	wasInstalled := tm.installed
	tm.installed = false
	icConn := tm.iconConnected
	icDisc := tm.iconDisconnected
	tm.iconConnected = 0
	tm.iconDisconnected = 0
	tm.mu.Unlock()

	if wasInstalled {
		nid := notifyIconDataW{
			Size: uint32(unsafe.Sizeof(notifyIconDataW{})),
			HWND: tm.hwnd,
			ID:   trayIconID,
		}
		procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	}
	if icConn != 0 {
		_, _, _ = procDestroyIcon.Call(icConn)
	}
	if icDisc != 0 {
		_, _, _ = procDestroyIcon.Call(icDisc)
	}
}

func (tm *trayManager) showWindow() {
	if tm == nil || tm.hwnd == 0 {
		return
	}
	procShowWindow.Call(tm.hwnd, swRestore)
	procSetForegroundWindow.Call(tm.hwnd)
}

func (tm *trayManager) hideWindow() {
	if tm == nil || tm.hwnd == 0 {
		return
	}
	procShowWindow.Call(tm.hwnd, swHide)
}

func (tm *trayManager) requestExit() {
	if tm == nil {
		return
	}
	tm.mu.Lock()
	tm.allowExit = true
	hwnd := tm.hwnd
	tm.mu.Unlock()

	tm.removeIcon()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppForceExit, 0, 0)
	}
}

func (tm *trayManager) showContextMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	tm.mu.Lock()
	connected := tm.connected
	mode := tm.mode
	nodeName := tm.nodeName
	cbs := tm.callbacks
	tm.mu.Unlock()

	appendItem := func(flags uintptr, id uintptr, label string) {
		p, _ := windows.UTF16PtrFromString(label)
		procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	}

	statusLabel := "Vexel — Disconnected"
	toggleLabel := "Connect VPN"
	if connected {
		if nodeName != "" {
			r := []rune(nodeName)
			if len(r) > 36 {
				nodeName = string(r[:36]) + "..."
			}
			statusLabel = "Connected: " + nodeName
		} else {
			statusLabel = "Vexel — Connected"
		}
		toggleLabel = "Disconnect VPN"
	}

	appendItem(mfString|mfGrayed|mfDisabled, trayMenuStatusID, statusLabel)
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	if cbs.OnToggleConnect != nil {
		appendItem(mfString, trayMenuToggleID, toggleLabel)
	}
	if cbs.OnReselectBest != nil {
		appendItem(mfString, trayMenuReselectID, "Re-select Best Server")
	}
	if cbs.OnSelectMode != nil {
		procAppendMenuW.Call(menu, mfSeparator, 0, 0)
		proxyFlags := uintptr(mfString)
		tunFlags := uintptr(mfString)
		hybridFlags := uintptr(mfString)
		switch mode {
		case "proxy":
			proxyFlags |= mfChecked
		case "tunnel":
			tunFlags |= mfChecked
		case "hybrid":
			hybridFlags |= mfChecked
		}
		appendItem(proxyFlags, trayMenuModeProxyID, "Mode: Proxy Only")
		appendItem(tunFlags, trayMenuModeTunnelID, "Mode: System TUN VPN")
		appendItem(hybridFlags, trayMenuModeHybridID, "Mode: Hybrid (TUN + Proxy)")
	}
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	appendItem(mfString, trayMenuShowID, "Show Vexel")
	appendItem(mfString, trayMenuExitID, "Exit Vexel")

	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(tm.hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		tm.hwnd,
		0,
	)

	switch cmd {
	case trayMenuToggleID:
		if cbs.OnToggleConnect != nil {
			crashlog.Go("tray-toggle", cbs.OnToggleConnect)
		}
	case trayMenuReselectID:
		if cbs.OnReselectBest != nil {
			crashlog.Go("tray-reselect", cbs.OnReselectBest)
		}
	case trayMenuModeProxyID:
		if cbs.OnSelectMode != nil {
			crashlog.Go("tray-mode-proxy", func() { cbs.OnSelectMode("proxy") })
		}
	case trayMenuModeTunnelID:
		if cbs.OnSelectMode != nil {
			crashlog.Go("tray-mode-tunnel", func() { cbs.OnSelectMode("tunnel") })
		}
	case trayMenuModeHybridID:
		if cbs.OnSelectMode != nil {
			crashlog.Go("tray-mode-hybrid", func() { cbs.OnSelectMode("hybrid") })
		}
	case trayMenuShowID:
		tm.showWindow()
	case trayMenuExitID:
		tm.mu.Lock()
		tm.allowExit = true
		tm.mu.Unlock()
		tm.removeIcon()
		if tm.onExit != nil {
			tm.onExit()
		}
	}
}

func traySubclassProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	trayRegistryMu.Lock()
	tm := activeTray
	trayRegistryMu.Unlock()

	if tm != nil && tm.hwnd == hwnd {
		switch msg {
		case wmTrayCallback:
			switch lParam {
			case wmLButtonUp, wmLButtonDblClk:
				tm.showWindow()
			case wmRButtonUp, wmContextMenu:
				tm.showContextMenu()
			}
			return 0

		case wmPowerBroadcast:
			if wParam == pbtAPMResumeAutomatic || wParam == pbtAPMResumeSuspend {
				tm.mu.Lock()
				resumeFn := tm.callbacks.OnSystemResume
				tm.mu.Unlock()
				if resumeFn != nil {
					crashlog.Go("power-resume", resumeFn)
				}
			}

		case wmSize:
			if wParam == sizeMinimized {
				tm.hideWindow()
				return 0
			}

		case wmClose:
			tm.mu.Lock()
			exitAllowed := tm.allowExit
			tm.mu.Unlock()
			if !exitAllowed {
				tm.hideWindow()
				return 0
			}
			tm.removeIcon()

		case wmAppForceExit:
			tm.removeIcon()
			if tm.onExit != nil {
				tm.onExit()
			}
			return 0

		case wmDestroy:
			tm.removeIcon()
		}

		if tm.prevWndProc != 0 {
			ret, _, _ := procCallWindowProcW.Call(tm.prevWndProc, hwnd, msg, wParam, lParam)
			return ret
		}
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

func copyUTF16(dst []uint16, s string) {
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u16)
	if n > len(dst) {
		n = len(dst)
		u16[n-1] = 0
	}
	copy(dst[:n], u16[:n])
}
