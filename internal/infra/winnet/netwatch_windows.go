//go:build windows

package winnet

import (
	"context"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/infra/crashlog"
)

var (
	procNotifyAddrChange  = modIPHlpAPI.NewProc("NotifyAddrChange")
	procNotifyRouteChange = modIPHlpAPI.NewProc("NotifyRouteChange")
	procCancelIPChange    = modIPHlpAPI.NewProc("CancelIPChangeNotify")
)

// WatchNetworkChanges invokes onChange (debounced without dropping trailing DHCP/gateway events)
// whenever Windows interface addresses OR IP routing table entries change. Blocks until ctx is cancelled.
func WatchNetworkChanges(ctx context.Context, onChange func()) {
	if onChange == nil {
		return
	}
	defer crashlog.Recover("netwatch")

	evAddr, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(evAddr) }()

	evRoute, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(evRoute) }()

	evStop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(evStop) }()

	go func() {
		<-ctx.Done()
		_ = windows.SetEvent(evStop)
	}()

	handles := []windows.Handle{evStop, evAddr, evRoute}
	var lastFire time.Time

	for {
		if ctx.Err() != nil {
			return
		}
		_ = windows.ResetEvent(evAddr)
		_ = windows.ResetEvent(evRoute)

		var ovAddr, ovRoute windows.Overlapped
		ovAddr.HEvent = evAddr
		ovRoute.HEvent = evRoute
		var hAddr, hRoute windows.Handle

		retAddr, _, _ := procNotifyAddrChange.Call(
			uintptr(unsafe.Pointer(&hAddr)),
			uintptr(unsafe.Pointer(&ovAddr)),
		)
		retRoute, _, _ := procNotifyRouteChange.Call(
			uintptr(unsafe.Pointer(&hRoute)),
			uintptr(unsafe.Pointer(&ovRoute)),
		)
		addrArmed := retAddr == 0 || retAddr == uintptr(windows.ERROR_IO_PENDING)
		routeArmed := retRoute == 0 || retRoute == uintptr(windows.ERROR_IO_PENDING)
		if !addrArmed && !routeArmed {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}

		waitRes, waitErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)

		// Cancel whichever overlapped notification is still pending and briefly drain before ov goes out of scope.
		if addrArmed && waitRes != windows.WAIT_OBJECT_0+1 {
			_, _, _ = procCancelIPChange.Call(uintptr(unsafe.Pointer(&ovAddr)))
			_, _ = windows.WaitForSingleObject(evAddr, 100)
		}
		if routeArmed && waitRes != windows.WAIT_OBJECT_0+2 {
			_, _, _ = procCancelIPChange.Call(uintptr(unsafe.Pointer(&ovRoute)))
			_, _ = windows.WaitForSingleObject(evRoute, 100)
		}
		runtime.KeepAlive(&ovAddr)
		runtime.KeepAlive(&ovRoute)

		if waitErr != nil || waitRes == windows.WAIT_OBJECT_0 {
			return
		}
		if waitRes == windows.WAIT_OBJECT_0+1 || waitRes == windows.WAIT_OBJECT_0+2 {
			// Debounce rapid bursts of DHCP/interface events.
			select {
			case <-ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
			// Never drop trailing events (e.g. DHCP IP assignment arriving right after link-up);
			// instead delay until the minimum cooldown elapses so the final state is always synced.
			if rem := 2*time.Second - time.Since(lastFire); rem > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(rem):
				}
			}
			lastFire = time.Now()
			func() {
				defer crashlog.Recover("netwatch-callback")
				onChange()
			}()
		}
	}
}
