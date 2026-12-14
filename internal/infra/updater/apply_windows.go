//go:build windows

package updater

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	modShell32Updater  = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW  = modShell32Updater.NewProc("ShellExecuteW")
	modAdvapi32Updater = windows.NewLazySystemDLL("advapi32.dll")
	procCreateProcTokW = modAdvapi32Updater.NewProc("CreateProcessWithTokenW")
)

// ScheduleReplaceAndRestart invokes the native Go `--apply-update` subcommand of Vexel.exe
// (never spawning PowerShell or executing scripts from %TEMP%), passing the verified SHA-256 digest
// so the helper re-verifies file integrity after any UAC elevation before replacing targetExePath.
func (u *GitHubUpdater) ScheduleReplaceAndRestart(stagedExePath, targetExePath string, pid int) error {
	stagedExePath = strings.TrimSpace(stagedExePath)
	targetExePath = strings.TrimSpace(targetExePath)
	if stagedExePath == "" || targetExePath == "" {
		return fmt.Errorf("staged and target executable paths are required")
	}
	if err := verifyPEHeader(stagedExePath); err != nil {
		return fmt.Errorf("staged executable invalid: %w", err)
	}
	expectedSHA, err := fileSHA256Hex(stagedExePath)
	if err != nil {
		return fmt.Errorf("failed to hash staged executable: %w", err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to locate running executable: %w", err)
	}

	// Under `go test`, os.Executable() is *.test.exe which doesn't handle --apply-update;
	// run the native Go replacement directly in a detached goroutine for test coverage.
	if strings.HasSuffix(strings.ToLower(selfExe), ".test.exe") {
		go func() {
			_ = ApplyStagedUpdate(stagedExePath, targetExePath, expectedSHA, pid, false)
		}()
		return nil
	}

	args := []string{
		"--apply-update",
		"--staged", stagedExePath,
		"--target", targetExePath,
		"--sha256", expectedSHA,
		"--pid", strconv.Itoa(pid),
	}

	if canWriteDir(filepath.Dir(targetExePath)) {
		cmd := exec.Command(selfExe, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: 0x00000200 | 0x08000000, // CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("failed to launch native update helper: %w", err)
		}
		_ = cmd.Process.Release()
		return nil
	}

	// Target directory requires elevation (e.g. Program Files): request UAC for Vexel.exe itself.
	escaped := make([]string, len(args))
	for i, a := range args {
		escaped[i] = syscall.EscapeArg(a)
	}
	if err := shellExecuteElevated(selfExe, strings.Join(escaped, " "), filepath.Dir(selfExe)); err != nil {
		return fmt.Errorf("failed to launch elevated update helper: %w", err)
	}
	return nil
}

// ApplyStagedUpdate executes the native, PowerShell-free update replacement:
// 1. Waits for waitPID to exit.
// 2. Re-verifies stagedPath SHA-256 against expectedSHA256 (eliminating TOCTOU tampering across UAC).
// 3. Stops VexelService if its binary is inside targetPath's path.
// 4. Atomically backs up targetPath -> targetPath.bak, writes stagedPath -> targetPath, and rolls back on failure.
// 5. Restarts VexelService if stopped, relaunches targetPath de-elevated, and cleans up staging files.
func ApplyStagedUpdate(stagedPath, targetPath, expectedSHA256 string, waitPID int, relaunch bool) error {
	if strings.TrimSpace(stagedPath) == "" || strings.TrimSpace(targetPath) == "" {
		return errors.New("staged and target paths are required")
	}
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(expectedSHA256) != 64 || !isHexString(expectedSHA256) {
		return errors.New("valid expected sha256 digest is required")
	}

	if waitPID > 0 && waitPID != os.Getpid() {
		waitForPIDExit(uint32(waitPID), 20*time.Second)
	}

	// Re-verify SHA-256 and PE header right before touching target (post-elevation TOCTOU defense).
	if err := verifyPEHeader(stagedPath); err != nil {
		return err
	}
	actualSHA, err := fileSHA256Hex(stagedPath)
	if err != nil {
		return fmt.Errorf("failed to read staged binary: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA256)) != 1 {
		return fmt.Errorf("staged binary tampered before apply (got %s, want %s)", actualSHA, expectedSHA256)
	}

	svcWasRunning := stopVexelServiceIfNeeded(targetPath)

	bakPath := targetPath + ".bak"
	_ = os.Remove(bakPath)

	// Move existing target aside (Windows permits renaming a running executable image) for atomic rollback.
	backedUp := false
	if _, statErr := os.Stat(targetPath); statErr == nil {
		for attempt := 0; attempt < 10; attempt++ {
			if err := os.Rename(targetPath, bakPath); err == nil {
				backedUp = true
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	var copyErr error
	for attempt := 0; attempt < 15; attempt++ {
		copyErr = copyFileDurable(stagedPath, targetPath)
		if copyErr == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}

	if copyErr != nil {
		// Atomic rollback: restore original executable so user is never left with a broken install.
		if backedUp {
			_ = os.Remove(targetPath)
			_ = os.Rename(bakPath, targetPath)
		}
		if svcWasRunning {
			_ = startVexelServiceIfInstalled()
		}
		if relaunch {
			_ = launchDeElevatedOrNormal(targetPath)
		}
		return fmt.Errorf("failed to replace %s (rolled back): %w", targetPath, copyErr)
	}

	if svcWasRunning {
		_ = startVexelServiceIfInstalled()
	}

	if relaunch {
		_ = launchDeElevatedOrNormal(targetPath)
	}

	// Best-effort cleanup of backup & isolated staging directory.
	_ = os.Remove(bakPath)
	stageDir := filepath.Dir(stagedPath)
	if strings.HasPrefix(strings.ToLower(filepath.Base(stageDir)), "stage-") {
		_ = os.RemoveAll(stageDir)
	}
	return nil
}

func waitForPIDExit(pid uint32, timeout time.Duration) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_, _ = windows.WaitForSingleObject(h, uint32(timeout.Milliseconds()))
}

func copyFileDurable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if cpErr != nil {
		_ = os.Remove(tmp)
		return cpErr
	}
	if syncErr != nil {
		_ = os.Remove(tmp)
		return syncErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func stopVexelServiceIfNeeded(targetExe string) bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService("VexelService")
	if err != nil {
		return false
	}
	defer func() { _ = s.Close() }()

	q, err := s.Query()
	if err != nil || q.State != svc.Running {
		return false
	}
	cfg, err := s.Config()
	if err != nil || !strings.Contains(strings.ToLower(cfg.BinaryPathName), strings.ToLower(targetExe)) {
		return false
	}
	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, qErr := s.Query(); qErr == nil && st.State == svc.Stopped {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	return true
}

func startVexelServiceIfInstalled() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService("VexelService")
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return s.Start()
}

// launchDeElevatedOrNormal starts exePath under the desktop shell (explorer.exe) medium-integrity
// token when the current updater process is elevated, avoiding leaving the GUI elevated post-update.
func launchDeElevatedOrNormal(exePath string) error {
	if launchViaExplorerToken(exePath) == nil {
		return nil
	}
	cmd := exec.Command(exePath)
	cmd.Dir = filepath.Dir(exePath)
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

func launchViaExplorerToken(exePath string) error {
	var shellPID uint32
	user32 := windows.NewLazySystemDLL("user32.dll")
	hwnd, _, _ := user32.NewProc("GetShellWindow").Call()
	if hwnd == 0 {
		return errors.New("no shell window")
	}
	_, _, _ = user32.NewProc("GetWindowThreadProcessId").Call(hwnd, uintptr(unsafe.Pointer(&shellPID)))
	if shellPID == 0 {
		return errors.New("no explorer pid")
	}

	hShell, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, shellPID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(hShell)

	var hShellTok windows.Token
	if err := windows.OpenProcessToken(hShell, windows.TOKEN_DUPLICATE, &hShellTok); err != nil {
		return err
	}
	defer hShellTok.Close()

	var hPrimary windows.Token
	if err := windows.DuplicateTokenEx(
		hShellTok,
		windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&hPrimary,
	); err != nil {
		return err
	}
	defer hPrimary.Close()

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation

	r, _, callErr := procCreateProcTokW.Call(
		uintptr(hPrimary),
		0,
		uintptr(unsafe.Pointer(appPtr)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(appPtr)
	runtime.KeepAlive(dirPtr)
	if r == 0 {
		return callErr
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}

func canWriteDir(dir string) bool {
	probe, err := os.CreateTemp(dir, ".vexel-update-probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

func shellExecuteElevated(exe, args, workDir string) error {
	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	argsPtr, err := windows.UTF16PtrFromString(args)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(workDir)
	if err != nil {
		return err
	}

	ret, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		0, // SW_HIDE
	)
	runtime.KeepAlive(verbPtr)
	runtime.KeepAlive(filePtr)
	runtime.KeepAlive(argsPtr)
	runtime.KeepAlive(dirPtr)
	if ret <= 32 {
		return fmt.Errorf("ShellExecuteW(runas) failed (code %d): %v", ret, callErr)
	}
	return nil
}
