//go:build windows

package winnet

import (
	"context"
	"log"
	"os"
	"runtime"
	"slices"
	"time"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

var (
	modUser32Instance            = windows.NewLazySystemDLL("user32.dll")
	procAllowSetForegroundWindow = modUser32Instance.NewProc("AllowSetForegroundWindow")

	vexelInstance = instanceNames{
		mutex: `Local\Vexel-SingleInstanceMutex`,
		show:  `Local\Vexel-ShowExistingWindow`,
		close: `Local\Vexel-ClosePreviousInstance`,
	}
)

type instanceNames struct {
	mutex, show, close string
}

// InstanceGuard owns the GUI mutex until shutdown and network cleanup finish.
type InstanceGuard struct {
	mutex      windows.Handle
	closeEvent windows.Handle
	showEvent  windows.Handle
	cancel     context.CancelFunc
	done       chan struct{}
}

// AcquireSingleInstance returns alreadyRunning if this launch must exit.
// The caller must defer Close on the same goroutine that acquired the guard.
func AcquireSingleInstance(ctx context.Context, onCloseRequested, onShowRequested func()) (*InstanceGuard, bool) {
	return vexelInstance.acquire(ctx, domain.AppVersion, slices.Contains(os.Args[1:], "--replace-instance"),
		runningInstanceVersion, onCloseRequested, onShowRequested)
}

func (names instanceNames) acquire(ctx context.Context, version string, replace bool,
	runningVersion func() string, onClose, onShow func()) (*InstanceGuard, bool) {
	// Win32 mutexes belong to a thread, not a process or Go goroutine.
	runtime.LockOSThread()
	mutex, err := windows.CreateMutex(nil, true, windows.StringToUTF16Ptr(names.mutex))
	if mutex == 0 {
		runtime.UnlockOSThread()
		log.Printf("Cannot acquire Vexel instance mutex: %v", err)
		return nil, true
	}
	if err == windows.ERROR_ALREADY_EXISTS {
		if !replace {
			replace = newerInstanceVersion(version, runningVersion())
		}
		if !replace || !names.requestExit(mutex, 10*time.Second) {
			if replace {
				log.Print("Vexel handoff did not complete; skipping second launch")
			}
			_, _, _ = procAllowSetForegroundWindow.Call(^uintptr(0))
			signalInstanceEvent(names.show)
			_ = windows.CloseHandle(mutex)
			runtime.UnlockOSThread()
			return nil, true
		}
	}

	g := &InstanceGuard{mutex: mutex}
	g.closeEvent, err = windows.CreateEvent(nil, 1, 0, windows.StringToUTF16Ptr(names.close))
	if g.closeEvent != 0 {
		_ = windows.ResetEvent(g.closeEvent)
		g.showEvent, err = windows.CreateEvent(nil, 0, 0, windows.StringToUTF16Ptr(names.show))
	}
	if g.closeEvent == 0 || g.showEvent == 0 {
		log.Printf("Cannot initialize Vexel instance events: %v", err)
		g.Close()
		return nil, true
	}
	ctx, g.cancel = context.WithCancel(ctx)
	g.done = make(chan struct{})
	go g.listen(ctx, onClose, onShow)
	return g, false
}

func (g *InstanceGuard) listen(ctx context.Context, onClose, onShow func()) {
	defer close(g.done)
	handles := []windows.Handle{g.closeEvent, g.showEvent}
	for ctx.Err() == nil {
		result, err := windows.WaitForMultipleObjects(handles, false, 400)
		if err != nil || ctx.Err() != nil {
			return
		}
		switch result {
		case windows.WAIT_OBJECT_0:
			if onClose != nil {
				onClose()
			}
			return
		case windows.WAIT_OBJECT_0 + 1:
			if onShow != nil {
				onShow()
			}
		}
	}
}

func signalInstanceEvent(name string) bool {
	event, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, windows.StringToUTF16Ptr(name))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(event)
	return windows.SetEvent(event) == nil
}

// Only the waiter that actually obtained the mutex may start the next GUI.
// A timeout must never allow two instances to manage the same network state.
func (names instanceNames) requestExit(mutex windows.Handle, timeout time.Duration) bool {
	if !signalInstanceEvent(names.close) {
		return false
	}
	result, err := windows.WaitForSingleObject(mutex, uint32(timeout.Milliseconds()))
	return err == nil && (result == windows.WAIT_OBJECT_0 || result == windows.WAIT_ABANDONED)
}

// SignalRunningInstanceExit asks the running GUI to shut down for uninstall.
func SignalRunningInstanceExit(timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	mutex, err := windows.OpenMutex(windows.SYNCHRONIZE|windows.MUTEX_MODIFY_STATE, false, windows.StringToUTF16Ptr(vexelInstance.mutex))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(mutex)
	if !vexelInstance.requestExit(mutex, timeout) {
		return false
	}
	_ = windows.ReleaseMutex(mutex)
	return true
}

// Close stops the listener before closing its handles and releases the mutex last.
func (g *InstanceGuard) Close() {
	if g == nil || g.mutex == 0 {
		return
	}
	if g.cancel != nil {
		g.cancel()
		_ = windows.SetEvent(g.showEvent)
		<-g.done
	}
	if g.showEvent != 0 {
		_ = windows.CloseHandle(g.showEvent)
	}
	if g.closeEvent != 0 {
		_ = windows.CloseHandle(g.closeEvent)
	}
	_ = windows.ReleaseMutex(g.mutex)
	_ = windows.CloseHandle(g.mutex)
	g.mutex = 0
	runtime.UnlockOSThread()
}
