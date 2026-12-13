//go:build windows

package winnet

import (
	"context"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/infra/crashlog"
)

var (
	procNotifyAddrChange = modIPHlpAPI.NewProc("NotifyAddrChange")
	procCancelIPChange   = modIPHlpAPI.NewProc("CancelIPChangeNotify")
)

// WatchNetworkChanges invokes onChange (debounced) whenever Windows IPv4/IPv6 interface addresses
// or routes change (e.g. Wi-Fi <-> Ethernet switch, hotspot connect, DHCP renewal, wake from Sleep).
// Blocks until ctx is cancelled.
func WatchNetworkChanges(ctx context.Context, onChange func()) {
	if onChange == nil {
		return
	}
	defer crashlog.Recover("netwatch")

	evChange, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(evChange) }()

	evStop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(evStop) }()

	go func() {
		<-ctx.Done()
		_ = windows.SetEvent(evStop)
	}()

	handles := []windows.Handle{evStop, evChange}
	var lastFire time.Time

	for {
		if ctx.Err() != nil {
			return
		}
		_ = windows.ResetEvent(evChange)
		var ov windows.Overlapped
		ov.HEvent = evChange
		var handle windows.Handle
		ret, _, _ := procNotifyAddrChange.Call(
			uintptr(unsafe.Pointer(&handle)),
			uintptr(unsafe.Pointer(&ov)),
		)
		if ret != 0 && ret != uintptr(windows.ERROR_IO_PENDING) {
			// Fallback short sleep if NotifyAddrChange temporarily fails.
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}

		waitRes, waitErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if waitErr != nil || waitRes == windows.WAIT_OBJECT_0 {
			_, _, _ = procCancelIPChange.Call(uintptr(unsafe.Pointer(&ov)))
			return
		}
		if waitRes == windows.WAIT_OBJECT_0+1 {
			// Debounce rapid bursts of DHCP/interface events (e.g. Wintun startup itself triggers one).
			select {
			case <-ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
			if time.Since(lastFire) < 2*time.Second {
				continue
			}
			lastFire = time.Now()
			func() {
				defer crashlog.Recover("netwatch-callback")
				onChange()
			}()
		}
	}
}
