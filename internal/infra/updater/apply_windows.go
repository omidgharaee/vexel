//go:build windows

package updater

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// ScheduleReplaceAndRestart spawns a detached hidden PowerShell script that waits for the
// current Vexel process (pid) to exit, temporarily stops VexelService if it locks targetExePath,
// atomically replaces targetExePath with stagedExePath, restarts VexelService if it was running,
// launches the updated Vexel.exe, and cleans up temporary staging files.
func (u *GitHubUpdater) ScheduleReplaceAndRestart(stagedExePath, targetExePath string, pid int) error {
	if strings.TrimSpace(stagedExePath) == "" || strings.TrimSpace(targetExePath) == "" {
		return fmt.Errorf("staged and target executable paths are required")
	}
	if _, err := os.Stat(stagedExePath); err != nil {
		return fmt.Errorf("staged executable missing: %w", err)
	}

	stageDir := filepath.Dir(stagedExePath)
	scriptPath := filepath.Join(stageDir, "apply-update.ps1")
	psScript := buildApplyScript(stagedExePath, targetExePath, stageDir, pid)
	if err := os.WriteFile(scriptPath, []byte(psScript), 0o600); err != nil {
		return fmt.Errorf("failed to write update script: %w", err)
	}

	if canWriteDir(filepath.Dir(targetExePath)) {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: 0x00000200 | 0x08000000, // CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("failed to launch update helper: %w", err)
		}
		return nil
	}

	// Target directory requires elevation (e.g. Program Files): request UAC once for replacement.
	args := fmt.Sprintf(`-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "%s"`, scriptPath)
	if err := shellExecuteElevated("powershell.exe", args, stageDir); err != nil {
		return fmt.Errorf("failed to launch elevated update helper: %w", err)
	}
	return nil
}

func buildApplyScript(stagedExe, targetExe, stageDir string, pid int) string {
	esc := func(s string) string {
		return strings.ReplaceAll(s, "'", "''")
	}
	return fmt.Sprintf(`$ErrorActionPreference = 'SilentlyContinue'
$pidToWait = %d
$staged = '%s'
$target = '%s'
$stageDir = '%s'

if ($pidToWait -gt 0) {
  for ($i = 0; $i -lt 80; $i++) {
    $p = Get-Process -Id $pidToWait -ErrorAction SilentlyContinue
    if (-not $p) { break }
    Start-Sleep -Milliseconds 250
  }
}

$svcRestart = $false
$svc = Get-Service -Name 'VexelService' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
  $wmi = Get-CimInstance Win32_Service -Filter "Name='VexelService'" -ErrorAction SilentlyContinue
  if ($wmi -and $wmi.PathName -and $wmi.PathName.ToLower().Contains($target.ToLower())) {
    Stop-Service -Name 'VexelService' -Force -ErrorAction SilentlyContinue
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
    $svcRestart = $true
  }
}

$replaced = $false
for ($try = 0; $try -lt 20; $try++) {
  try {
    Copy-Item -LiteralPath $staged -Destination $target -Force -ErrorAction Stop
    $replaced = $true
    break
  } catch {
    Start-Sleep -Milliseconds 350
  }
}

if ($svcRestart) {
  Start-Service -Name 'VexelService' -ErrorAction SilentlyContinue
}

if ($replaced) {
  Start-Process -FilePath $target -WorkingDirectory (Split-Path -Parent $target)
}

Start-Sleep -Milliseconds 500
Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
`, pid, esc(stagedExe), esc(targetExe), esc(stageDir))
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
	shell32 := syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW := shell32.NewProc("ShellExecuteW")

	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	argsPtr, err := syscall.UTF16PtrFromString(args)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(workDir)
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
	if ret <= 32 {
		return fmt.Errorf("ShellExecuteW(runas) failed (code %d): %v", ret, callErr)
	}
	return nil
}
