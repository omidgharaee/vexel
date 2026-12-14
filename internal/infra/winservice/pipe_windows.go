//go:build windows

package winservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	defaultPipeName = `\\.\pipe\VexelServiceIPC`

	// pipeSDDL grants SYSTEM and Administrators full control and Interactive Users (IU) read/write,
	// excluding network logons, anonymous, guests, and non-interactive accounts.
	pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

	pipeAccessDuplex         = 0x00000003
	pipeTypeByte             = 0x00000000
	pipeReadModeByte         = 0x00000000
	pipeWait                 = 0x00000000
	pipeRejectRemoteClients  = 0x00000008
	pipeUnlimitedInstances   = 255
	pipeBufferSize           = 64 * 1024
	securityMandatoryMedium  = 0x00002000
	tokenIntegrityLevelClass = 25
)

var (
	modKernel32IPC               = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientPID    = modKernel32IPC.NewProc("GetNamedPipeClientProcessId")
	procWaitNamedPipeW           = modKernel32IPC.NewProc("WaitNamedPipeW")
	procDisconnectNamedPipe      = modKernel32IPC.NewProc("DisconnectNamedPipe")
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeClientVerifier func(pid uint32) error

type pipeListener struct {
	name       string
	sd         *windows.SECURITY_DESCRIPTOR
	verify     pipeClientVerifier
	closed     atomic.Bool
	closeEvent windows.Handle

	mu            sync.Mutex
	pendingHandle windows.Handle
}

func listenNamedPipe(pipeName string, verify pipeClientVerifier) (*pipeListener, error) {
	if pipeName == "" {
		pipeName = defaultPipeName
	}
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return nil, fmt.Errorf("invalid pipe SDDL: %w", err)
	}
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateEvent failed: %w", err)
	}
	l := &pipeListener{
		name:       pipeName,
		sd:         sd,
		verify:     verify,
		closeEvent: closeEv,
	}
	// Pre-create the first pipe instance synchronously so clients can connect immediately.
	h, err := l.createInstance()
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		return nil, err
	}
	l.pendingHandle = h
	return l, nil
}

func (l *pipeListener) createInstance() (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: l.sd,
		InheritHandle:      0,
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		pipeAccessDuplex|windows.FILE_FLAG_OVERLAPPED,
		pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemoteClients,
		pipeUnlimitedInstances,
		pipeBufferSize,
		pipeBufferSize,
		0,
		&sa,
	)
	runtime.KeepAlive(sa)
	runtime.KeepAlive(l.sd)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return h, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}

		l.mu.Lock()
		h := l.pendingHandle
		l.pendingHandle = 0
		l.mu.Unlock()

		var err error
		if h == 0 || h == windows.InvalidHandle {
			h, err = l.createInstance()
			if err != nil {
				if l.closed.Load() {
					return nil, net.ErrClosed
				}
				return nil, err
			}
		}

		if err := l.waitConnect(h); err != nil {
			_ = windows.CloseHandle(h)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			// Client disconnected before Accept completed; recycle cleanly.
			if errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_BROKEN_PIPE) {
				continue
			}
			return nil, err
		}

		// Verify caller process integrity & executable identity before handing to HTTP server.
		if l.verify != nil {
			pid, pErr := getNamedPipeClientPID(h)
			if pErr != nil || l.verify(pid) != nil {
				_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
				_ = windows.CloseHandle(h)
				continue
			}
		}

		// Immediately prepare the next listening instance so concurrent dials never see ERROR_FILE_NOT_FOUND.
		if !l.closed.Load() {
			if next, nErr := l.createInstance(); nErr == nil {
				l.mu.Lock()
				if !l.closed.Load() && l.pendingHandle == 0 {
					l.pendingHandle = next
				} else {
					_ = windows.CloseHandle(next)
				}
				l.mu.Unlock()
			}
		}

		return newPipeConn(h, l.name, true)
	}
}

func (l *pipeListener) waitConnect(h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)

	ov := windows.Overlapped{HEvent: ev}
	err = windows.ConnectNamedPipe(h, &ov)
	if err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}

	handles := []windows.Handle{ev, l.closeEvent}
	waitRes, wErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
	if wErr != nil {
		_ = windows.CancelIoEx(h, &ov)
		var n uint32
		_ = windows.GetOverlappedResult(h, &ov, &n, true)
		return wErr
	}
	if waitRes == windows.WAIT_OBJECT_0+1 {
		_ = windows.CancelIoEx(h, &ov)
		var n uint32
		_ = windows.GetOverlappedResult(h, &ov, &n, true)
		return net.ErrClosed
	}

	var transferred uint32
	if err := windows.GetOverlappedResult(h, &ov, &transferred, false); err != nil {
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			return nil
		}
		return err
	}
	return nil
}

func (l *pipeListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = windows.SetEvent(l.closeEvent)
	l.mu.Lock()
	if l.pendingHandle != 0 && l.pendingHandle != windows.InvalidHandle {
		_ = windows.CloseHandle(l.pendingHandle)
		l.pendingHandle = 0
	}
	l.mu.Unlock()
	_ = windows.CloseHandle(l.closeEvent)
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return pipeAddr(l.name)
}

func dialNamedPipe(ctx context.Context, pipeName string) (net.Conn, error) {
	if pipeName == "" {
		pipeName = defaultPipeName
	}
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(3 * time.Second)
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION,
			0,
		)
		if err == nil {
			return newPipeConn(h, pipeName, false)
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		waitMs := uint32(rem.Milliseconds())
		if waitMs > 250 {
			waitMs = 250
		}
		if waitMs < 10 {
			waitMs = 10
		}
		_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(waitMs))
		runtime.KeepAlive(namePtr)
	}
}

type pipeConn struct {
	handle     windows.Handle
	name       string
	isServer   bool
	closed     atomic.Bool
	closeEvent windows.Handle

	dlMu          sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	readCancelEv  windows.Handle
	writeCancelEv windows.Handle
}

func newPipeConn(h windows.Handle, name string, isServer bool) (*pipeConn, error) {
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	rEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(rEv)
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &pipeConn{
		handle:        h,
		name:          name,
		isServer:      isServer,
		closeEvent:    closeEv,
		readCancelEv:  rEv,
		writeCancelEv: wEv,
	}, nil
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.dlMu.Lock()
	dl := c.readDeadline
	_ = windows.ResetEvent(c.readCancelEv)
	c.dlMu.Unlock()

	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	ov := windows.Overlapped{HEvent: ev}
	var done uint32
	err = windows.ReadFile(c.handle, p, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return 0, io.EOF
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}

	n, waitErr := c.waitOverlapped(&ov, ev, c.readCancelEv, dl)
	runtime.KeepAlive(p)
	if waitErr != nil {
		if errors.Is(waitErr, windows.ERROR_BROKEN_PIPE) || errors.Is(waitErr, windows.ERROR_PIPE_NOT_CONNECTED) {
			return int(n), io.EOF
		}
		return int(n), waitErr
	}
	if n == 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

func (c *pipeConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.dlMu.Lock()
	dl := c.writeDeadline
	_ = windows.ResetEvent(c.writeCancelEv)
	c.dlMu.Unlock()

	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	ov := windows.Overlapped{HEvent: ev}
	var done uint32
	err = windows.WriteFile(c.handle, p, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}

	n, waitErr := c.waitOverlapped(&ov, ev, c.writeCancelEv, dl)
	runtime.KeepAlive(p)
	return int(n), waitErr
}

func (c *pipeConn) waitOverlapped(ov *windows.Overlapped, ioEv, cancelEv windows.Handle, dl time.Time) (uint32, error) {
	waitMs := uint32(windows.INFINITE)
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			_ = windows.CancelIoEx(c.handle, ov)
			var n uint32
			_ = windows.GetOverlappedResult(c.handle, ov, &n, true)
			return n, os.ErrDeadlineExceeded
		}
		ms := rem.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		waitMs = uint32(ms)
	}

	handles := []windows.Handle{ioEv, c.closeEvent, cancelEv}
	waitRes, wErr := windows.WaitForMultipleObjects(handles, false, waitMs)
	if wErr != nil {
		_ = windows.CancelIoEx(c.handle, ov)
		var n uint32
		_ = windows.GetOverlappedResult(c.handle, ov, &n, true)
		return n, wErr
	}

	switch waitRes {
	case windows.WAIT_OBJECT_0:
		var n uint32
		err := windows.GetOverlappedResult(c.handle, ov, &n, false)
		return n, err
	case windows.WAIT_OBJECT_0 + 1:
		_ = windows.CancelIoEx(c.handle, ov)
		var n uint32
		_ = windows.GetOverlappedResult(c.handle, ov, &n, true)
		return n, net.ErrClosed
	case windows.WAIT_OBJECT_0 + 2, uint32(windows.WAIT_TIMEOUT):
		_ = windows.CancelIoEx(c.handle, ov)
		var n uint32
		_ = windows.GetOverlappedResult(c.handle, ov, &n, true)
		return n, os.ErrDeadlineExceeded
	default:
		_ = windows.CancelIoEx(c.handle, ov)
		var n uint32
		_ = windows.GetOverlappedResult(c.handle, ov, &n, true)
		return n, fmt.Errorf("unexpected pipe wait state: %d", waitRes)
	}
}

func (c *pipeConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = windows.SetEvent(c.closeEvent)
	_ = windows.CancelIoEx(c.handle, nil)
	if c.isServer {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(c.handle))
	}
	err := windows.CloseHandle(c.handle)
	_ = windows.CloseHandle(c.readCancelEv)
	_ = windows.CloseHandle(c.writeCancelEv)
	_ = windows.CloseHandle(c.closeEvent)
	return err
}

func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.name) }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.name) }

func (c *pipeConn) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	if !t.IsZero() && !time.Now().Before(t) {
		_ = windows.SetEvent(c.readCancelEv)
		_ = windows.SetEvent(c.writeCancelEv)
	}
	c.dlMu.Unlock()
	return nil
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	if !t.IsZero() && !time.Now().Before(t) {
		_ = windows.SetEvent(c.readCancelEv)
	}
	c.dlMu.Unlock()
	return nil
}

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDeadline = t
	if !t.IsZero() && !time.Now().Before(t) {
		_ = windows.SetEvent(c.writeCancelEv)
	}
	c.dlMu.Unlock()
	return nil
}

func getNamedPipeClientPID(h windows.Handle) (uint32, error) {
	var pid uint32
	r, _, err := procGetNamedPipeClientPID.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	if r == 0 {
		return 0, err
	}
	return pid, nil
}

// verifyAuthorizedVexelClient checks that the IPC client process runs at >= Medium integrity
// (rejecting Low-Integrity / AppContainer browser sandboxes) and is a Vexel binary.
func verifyAuthorizedVexelClient(pid uint32) error {
	if pid == 0 {
		return errors.New("invalid client pid")
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open client process %d: %w", pid, err)
	}
	defer windows.CloseHandle(hProc)

	// 1. Verify process integrity level >= Medium (blocks sandboxed browser renderers/AppContainers).
	var tok windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("open client token: %w", err)
	}
	defer tok.Close()

	rid, err := tokenIntegrityRID(tok)
	if err != nil || rid < securityMandatoryMedium {
		return fmt.Errorf("client integrity level too low (0x%x)", rid)
	}

	// 2. Verify executable image name belongs to Vexel.
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(hProc, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("query client image path: %w", err)
	}
	base := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:n])))
	switch base {
	case "vexel.exe", "vexelservice.exe", "tunnelrouter.exe":
		return nil
	default:
		return fmt.Errorf("unauthorized IPC client binary %q", base)
	}
}

type tokenMandatoryLabel struct {
	Label windows.SIDAndAttributes
}

func tokenIntegrityRID(tok windows.Token) (uint32, error) {
	var needed uint32
	_ = windows.GetTokenInformation(tok, tokenIntegrityLevelClass, nil, 0, &needed)
	if needed == 0 {
		return 0, errors.New("failed to query token integrity size")
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(tok, tokenIntegrityLevelClass, &buf[0], needed, &needed); err != nil {
		return 0, err
	}
	tml := (*tokenMandatoryLabel)(unsafe.Pointer(&buf[0]))
	if tml.Label.Sid == nil {
		return 0, errors.New("nil integrity SID")
	}
	count := tml.Label.Sid.SubAuthorityCount()
	if count == 0 {
		return 0, errors.New("empty integrity SID")
	}
	rid := tml.Label.Sid.SubAuthority(uint32(count - 1))
	runtime.KeepAlive(buf)
	return rid, nil
}
