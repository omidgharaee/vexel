//go:build windows

package crashlog

import (
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

var (
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procRegisterApplicationRestart = kernel32.NewProc("RegisterApplicationRestart")
)

// RegisterAppRestart asks Windows Error Reporting to automatically relaunch this process
// (with cmdArgs) if it crashes or hangs after running for at least 60 seconds.
func RegisterAppRestart(cmdArgs string) {
	if procRegisterApplicationRestart.Find() != nil {
		return
	}
	var argPtr *uint16
	if cmdArgs != "" {
		argPtr, _ = syscall.UTF16PtrFromString(cmdArgs)
	}
	// Flags 0 = restart on crash, hang, patch and reboot.
	_, _, _ = procRegisterApplicationRestart.Call(uintptr(unsafe.Pointer(argPtr)), 0)
}

// RelaunchSelf starts a fresh detached copy of the current executable with args.
func RelaunchSelf(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200} // CREATE_NEW_PROCESS_GROUP
	return cmd.Start()
}
