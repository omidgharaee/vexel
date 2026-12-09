//go:build windows

package storage

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

func isProcessAdmin() bool {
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

// ensureSharedWritableACL grants BUILTIN\Users Modify rights on C:\ProgramData\Vexel
// when running elevated so subsequent non-admin launches can still update vexel-config.json.
func ensureSharedWritableACL(dir string) {
	if !isProcessAdmin() {
		return
	}
	cmd := exec.Command("icacls.exe", dir, "/grant", "*S-1-5-32-545:(OI)(CI)M", "/T", "/Q")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}
