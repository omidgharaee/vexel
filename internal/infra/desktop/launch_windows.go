//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var createProcessWithToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW")

// Start launches a child selected by a per-user rule with the desktop user's
// privileges and environment. Never retry a failed launch as the administrator.
func (u *User) Start(exe string, args []string, envOverride func([]string) []string, hidden bool) (windows.Handle, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.primary == 0 {
		return 0, os.ErrClosed
	}
	var elevated, size uint32
	if err := windows.GetTokenInformation(u.primary, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &size); err != nil {
		return 0, err
	}
	if elevated != 0 {
		return 0, errors.New("cannot launch an application with an elevated desktop token")
	}
	if !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Ext(exe), ".exe") {
		return 0, errors.New("select an absolute .exe path to launch from an elevated session")
	}
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	cmd, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return 0, err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return 0, err
	}
	env, err := u.primary.Environ(false)
	if err != nil {
		return 0, err
	}
	if envOverride != nil {
		env = envOverride(env)
	}
	sort.Slice(env, func(i, j int) bool { return strings.ToUpper(env[i]) < strings.ToUpper(env[j]) })
	for _, entry := range env {
		if strings.ContainsRune(entry, 0) {
			return 0, errors.New("invalid environment variable")
		}
	}
	block := utf16.Encode([]rune(strings.Join(env, "\x00") + "\x00\x00"))
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	if hidden {
		si.Flags = windows.STARTF_USESHOWWINDOW
		si.ShowWindow = windows.SW_HIDE
	}
	var pi windows.ProcessInformation
	ok, _, callErr := createProcessWithToken.Call(
		uintptr(u.primary), 0, uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(cmd)),
		windows.CREATE_UNICODE_ENVIRONMENT, uintptr(unsafe.Pointer(&block[0])), uintptr(unsafe.Pointer(dir)),
		uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if ok == 0 {
		return 0, fmt.Errorf("start application as desktop user: %w", callErr)
	}
	windows.CloseHandle(pi.Thread)
	return pi.Process, nil
}
