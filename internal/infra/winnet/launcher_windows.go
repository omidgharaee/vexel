//go:build windows

package winnet

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/infra/desktop"
)

// WindowsAppLauncher implements ports.AppLauncher, starting an executable with proxy
// environment variables and Chromium --proxy-server flags without altering OS settings.
type WindowsAppLauncher struct{ user *desktop.User }

// NewWindowsAppLauncher constructs a WindowsAppLauncher instance.
func NewWindowsAppLauncher(user *desktop.User) *WindowsAppLauncher {
	return &WindowsAppLauncher{user: user}
}

// LaunchWithProxy starts exePath configured to send its traffic through proxyURL.
func (l *WindowsAppLauncher) LaunchWithProxy(exePath string, proxyURL string) error {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return fmt.Errorf("executable path is required to launch app")
	}

	var args []string
	base := strings.ToLower(filepath.Base(exePath))
	if isChromiumOrElectronApp(base) {
		args = append(args, "--proxy-server="+proxyURL)
	}

	if l.user != nil {
		handle, err := l.user.Start(exePath, args, func(env []string) []string {
			return mergeProxyEnv(env, proxyURL)
		}, false)
		if err != nil {
			return err
		}
		return windows.CloseHandle(handle)
	}
	cmd := exec.Command(exePath, args...)
	cmd.Env = mergeProxyEnv(os.Environ(), proxyURL)
	if dir := filepath.Dir(exePath); dir != "" && dir != "." {
		cmd.Dir = dir
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to launch %s: %w", base, err)
	}
	_ = cmd.Process.Release()
	return nil
}

var blockedTerminateExes = map[string]bool{
	"explorer.exe": true,
	"svchost.exe":  true,
	"lsass.exe":    true,
	"csrss.exe":    true,
	"winlogon.exe": true,
	"services.exe": true,
	"smss.exe":     true,
	"wininit.exe":  true,
	"dwm.exe":      true,
}

// TerminateByExeName closes running instances matching exeName gracefully first (WM_CLOSE),
// then falls back to forced process-tree termination if still running.
func (l *WindowsAppLauncher) TerminateByExeName(exeName string) error {
	base := strings.TrimSpace(filepath.Base(exeName))
	if !strings.HasSuffix(strings.ToLower(base), ".exe") || strings.ContainsAny(base, "*?/\\:") || strings.HasPrefix(base, "-") {
		return fmt.Errorf("executable name is required")
	}
	if blockedTerminateExes[strings.ToLower(base)] {
		return fmt.Errorf("refusing to terminate protected Windows system process %s", base)
	}
	if selfPath, err := os.Executable(); err == nil {
		if strings.EqualFold(base, filepath.Base(selfPath)) {
			return fmt.Errorf("refusing to terminate self process")
		}
	}

	// Termination must use the same restricted identity as launch.
	if err := l.taskkill("/IM", base); err == nil {
		time.Sleep(600 * time.Millisecond)
	}
	if err := l.taskkill("/F", "/T", "/IM", base); err != nil {
		return fmt.Errorf("failed to close %s: %w", base, err)
	}
	time.Sleep(350 * time.Millisecond)
	return nil
}

func (l *WindowsAppLauncher) taskkill(args ...string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	exe := filepath.Join(system, "taskkill.exe")
	if l.user != nil {
		handle, err := l.user.Start(exe, args, nil, true)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(handle)
		result, err := windows.WaitForSingleObject(handle, 15000)
		if err != nil {
			return err
		}
		if result != windows.WAIT_OBJECT_0 {
			return fmt.Errorf("taskkill timed out")
		}
		var code uint32
		if err := windows.GetExitCodeProcess(handle, &code); err != nil {
			return err
		}
		if code != 0 && code != 128 {
			return fmt.Errorf("taskkill exited with code %d", code)
		}
		return nil
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Exit code 128 from taskkill means no running process matched; treat as already closed.
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 128 {
			return nil
		}
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isChromiumOrElectronApp(baseLower string) bool {
	switch baseLower {
	case "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe",
		"chromium.exe", "code.exe", "cursor.exe", "antigravity.exe", "windsurf.exe",
		"postman.exe", "slack.exe", "discord.exe":
		return true
	default:
		return false
	}
}

func mergeProxyEnv(base []string, proxyURL string) []string {
	overrideKeys := map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"ALL_PROXY":   proxyURL,
		"NO_PROXY":    "localhost,127.0.0.1,::1",
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
		"all_proxy":   proxyURL,
		"no_proxy":    "localhost,127.0.0.1,::1",
	}

	out := make([]string, 0, len(base)+len(overrideKeys))
	for _, kv := range base {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			if _, skip := overrideKeys[kv[:eq]]; skip {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrideKeys {
		out = append(out, k+"="+v)
	}
	return out
}
