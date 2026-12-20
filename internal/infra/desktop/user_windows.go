//go:build windows

// Package desktop binds per-user operations to the shell in this GUI's session.
package desktop

import (
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/windows"
)

// User holds a fixed identity for the lifetime of a GUI, including RDP reconnects.
// Never select the active console or an arbitrary Explorer from another session.
type User struct {
	mu                     sync.RWMutex
	primary, impersonation windows.Token
}

func OpenShell() (*User, error) {
	hwnd := windows.GetShellWindow()
	if hwnd == 0 {
		return nil, errors.New("no desktop shell in this Windows session")
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil {
		return nil, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(process)
	var current, shell uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &current); err != nil {
		return nil, err
	}
	if err := windows.ProcessIdToSessionId(pid, &shell); err != nil {
		return nil, err
	}
	if current != shell || windows.GetShellWindow() != hwnd {
		return nil, errors.New("desktop shell changed or belongs to another Windows session")
	}
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &token); err != nil {
		return nil, fmt.Errorf("open desktop user token: %w", err)
	}
	defer token.Close()
	return duplicateUser(token)
}

func duplicateUser(token windows.Token) (*User, error) {
	u := &User{}
	const rights = windows.TOKEN_QUERY | windows.TOKEN_DUPLICATE
	if err := windows.DuplicateTokenEx(token, rights|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &u.impersonation); err != nil {
		return nil, err
	}
	if err := windows.DuplicateTokenEx(token, rights|windows.TOKEN_ASSIGN_PRIMARY, nil,
		windows.SecurityImpersonation, windows.TokenPrimary, &u.primary); err != nil {
		u.impersonation.Close()
		return nil, err
	}
	return u, nil
}

func (u *User) Close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.primary != 0 {
		u.primary.Close()
		u.impersonation.Close()
		u.primary, u.impersonation = 0, 0
	}
}

func (u *User) AppData() (local, roaming string, err error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.impersonation == 0 {
		return "", "", os.ErrClosed
	}
	local, localErr := u.impersonation.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_DONT_VERIFY)
	roaming, roamingErr := u.impersonation.KnownFolderPath(windows.FOLDERID_RoamingAppData, windows.KF_FLAG_DONT_VERIFY)
	if local == "" && roaming == "" {
		return "", "", fmt.Errorf("resolve desktop AppData: %w", errors.Join(localErr, roamingErr))
	}
	return local, roaming, nil
}

// Do scopes synchronous filesystem and DPAPI calls to one OS thread. The process
// token (network operations and service installation) is never replaced.
func (u *User) Do(fn func() error) error {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.impersonation == 0 {
		return os.ErrClosed
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, u.impersonation); err != nil {
		return fmt.Errorf("use desktop user identity: %w", err)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			// A thread with the wrong identity must never return to Go's scheduler.
			log.Fatalf("cannot restore process identity: %v", err)
		}
	}()
	return fn()
}
