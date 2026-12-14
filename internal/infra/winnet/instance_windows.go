//go:build windows

package winnet

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

const (
	instanceMutexName      = `Local\Vexel-SingleInstanceMutex`
	instanceShowEventName  = `Local\Vexel-ShowExistingWindow`
	instanceCloseEventName = `Local\Vexel-ClosePreviousInstance`
)

var (
	modUser32Instance             = windows.NewLazySystemDLL("user32.dll")
	procAllowSetForegroundWindow  = modUser32Instance.NewProc("AllowSetForegroundWindow")
)

// InstanceGuard ensures only one TunnelRouter instance runs at a time.
// Normal secondary launches bring the existing window to the foreground and exit immediately.
// Elevated relaunches (--replace-instance) signal the previous instance to close gracefully.
type InstanceGuard struct {
	mutex      windows.Handle
	closeEvent windows.Handle
	showEvent  windows.Handle
}

// AcquireSingleInstance enforces a single running instance of TunnelRouter.
// If another instance is already running and --replace-instance was not passed, it signals
// the existing instance to restore/focus its window and returns alreadyRunning = true.
func AcquireSingleInstance(ctx context.Context, onCloseRequested func(), onShowRequested func()) (*InstanceGuard, bool) {
	replaceInstance := false
	for _, arg := range os.Args[1:] {
		if arg == "--replace-instance" {
			replaceInstance = true
			break
		}
	}

	mutexPtr, err := windows.UTF16PtrFromString(instanceMutexName)
	if err != nil {
		return &InstanceGuard{}, false
	}

	hMutex, mutexErr := windows.CreateMutex(nil, true, mutexPtr)
	if hMutex == 0 {
		return &InstanceGuard{}, false
	}

	if mutexErr == windows.ERROR_ALREADY_EXISTS {
		if !replaceInstance {
			// Grant foreground permission to the existing process and ask it to show its window.
			_, _, _ = procAllowSetForegroundWindow.Call(^uintptr(0)) // ASFW_ANY
			if showPtr, pErr := windows.UTF16PtrFromString(instanceShowEventName); pErr == nil {
				if hShow, _ := windows.CreateEvent(nil, 0, 0, showPtr); hShow != 0 {
					_ = windows.SetEvent(hShow)
					_ = windows.CloseHandle(hShow)
				}
			}
			_ = windows.CloseHandle(hMutex)
			return &InstanceGuard{}, true
		}

		// Elevated relaunch: ask the previous instance to exit cleanly and WAIT until it releases
		// the single-instance mutex (preventing old StopAll defers from deleting new routes/proxy).
		if closePtr, pErr := windows.UTF16PtrFromString(instanceCloseEventName); pErr == nil {
			if hClose, _ := windows.CreateEvent(nil, 1, 0, closePtr); hClose != 0 {
				_ = windows.SetEvent(hClose)
				_, _ = windows.WaitForSingleObject(hMutex, 6000)
				_ = windows.ResetEvent(hClose)
				_ = windows.CloseHandle(hClose)
			}
		}
	}

	var hClose, hShow windows.Handle
	if closePtr, pErr := windows.UTF16PtrFromString(instanceCloseEventName); pErr == nil {
		hClose, _ = windows.CreateEvent(nil, 1, 0, closePtr)
		if hClose != 0 {
			_ = windows.ResetEvent(hClose)
		}
	}
	if showPtr, pErr := windows.UTF16PtrFromString(instanceShowEventName); pErr == nil {
		// Auto-reset event so each secondary launch triggers exactly one foreground restore.
		hShow, _ = windows.CreateEvent(nil, 0, 0, showPtr)
	}

	guard := &InstanceGuard{
		mutex:      hMutex,
		closeEvent: hClose,
		showEvent:  hShow,
	}

	if hClose != 0 || hShow != 0 {
		go func() {
			var handles []windows.Handle
			closeIdx := -1
			showIdx := -1
			if hClose != 0 {
				closeIdx = len(handles)
				handles = append(handles, hClose)
			}
			if hShow != 0 {
				showIdx = len(handles)
				handles = append(handles, hShow)
			}

			for {
				if ctx.Err() != nil {
					return
				}
				waitRes, err := windows.WaitForMultipleObjects(handles, false, 400)
				if err != nil {
					return
				}
				if closeIdx >= 0 && waitRes == windows.WAIT_OBJECT_0+uint32(closeIdx) {
					if onCloseRequested != nil {
						onCloseRequested()
					}
					return
				}
				if showIdx >= 0 && waitRes == windows.WAIT_OBJECT_0+uint32(showIdx) {
					if onShowRequested != nil {
						onShowRequested()
					}
				}
			}
		}()
	}

	return guard, false
}

// SignalRunningInstanceExit asks any running Vexel GUI instance to shut down cleanly
// (running all StopAll cleanup defers) and waits up to timeout for it to release its mutex.
func SignalRunningInstanceExit(timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	mutexPtr, err := windows.UTF16PtrFromString(instanceMutexName)
	if err != nil {
		return false
	}
	hMutex, mutexErr := windows.CreateMutex(nil, true, mutexPtr)
	if hMutex == 0 {
		return false
	}
	defer func() {
		_ = windows.ReleaseMutex(hMutex)
		_ = windows.CloseHandle(hMutex)
	}()
	if mutexErr != windows.ERROR_ALREADY_EXISTS {
		return false
	}
	if closePtr, pErr := windows.UTF16PtrFromString(instanceCloseEventName); pErr == nil {
		if hClose, _ := windows.CreateEvent(nil, 1, 0, closePtr); hClose != 0 {
			_ = windows.SetEvent(hClose)
			_, _ = windows.WaitForSingleObject(hMutex, uint32(timeout.Milliseconds()))
			_ = windows.ResetEvent(hClose)
			_ = windows.CloseHandle(hClose)
		}
	}
	return true
}

// Close releases the underlying Windows synchronization handles.
func (g *InstanceGuard) Close() {
	if g == nil {
		return
	}
	if g.showEvent != 0 {
		_ = windows.CloseHandle(g.showEvent)
		g.showEvent = 0
	}
	if g.closeEvent != 0 {
		_ = windows.CloseHandle(g.closeEvent)
		g.closeEvent = 0
	}
	if g.mutex != 0 {
		_ = windows.ReleaseMutex(g.mutex)
		_ = windows.CloseHandle(g.mutex)
		g.mutex = 0
	}
}
