//go:build windows

package winnet

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// WindowsPrivilegeManager checks and requests Windows UAC elevation (only for Transparent Session Mode).
type WindowsPrivilegeManager struct{}

// NewWindowsPrivilegeManager creates a WindowsPrivilegeManager.
func NewWindowsPrivilegeManager() *WindowsPrivilegeManager {
	return &WindowsPrivilegeManager{}
}

// IsCurrentProcessAdmin returns true if the current process belongs to the Administrators group.
func IsCurrentProcessAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)

	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

// IsAdmin returns true if the current process belongs to the Administrators group.
func (p *WindowsPrivilegeManager) IsAdmin() bool {
	return IsCurrentProcessAdmin()
}

// ElevateSelf relaunches the current executable via UAC ("runas").
func (p *WindowsPrivilegeManager) ElevateSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to resolve executable path: %w", err)
	}
	cwd, _ := os.Getwd()

	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args := make([]string, 0, len(os.Args))
	hasReplace := false
	for _, a := range os.Args[1:] {
		if a == "--replace-instance" {
			hasReplace = true
		}
		args = append(args, syscall.EscapeArg(a))
	}
	if !hasReplace {
		args = append(args, "--replace-instance")
	}
	argsPtr, err := windows.UTF16PtrFromString(strings.Join(args, " "))
	if err != nil {
		return err
	}
	cwdPtr, err := windows.UTF16PtrFromString(cwd)
	if err != nil {
		return err
	}

	if err := windows.ShellExecute(0, verbPtr, exePtr, argsPtr, cwdPtr, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("UAC elevation cancelled or failed: %w", err)
	}
	return nil
}
