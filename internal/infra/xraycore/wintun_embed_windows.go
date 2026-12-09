//go:build windows

package xraycore

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

//go:embed embed/wintun.dll
var embeddedWintunDLL []byte

var wintunOnce sync.Mutex

// EnsureWintunDLL writes the embedded signed WireGuard Wintun DLL alongside the executable
// (where golang.zx2c4.com/wintun LoadLibraryEx searches first) if missing or outdated.
func EnsureWintunDLL() (string, error) {
	wintunOnce.Lock()
	defer wintunOnce.Unlock()

	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path for wintun.dll: %w", err)
	}
	target := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if existing, rErr := os.ReadFile(target); rErr == nil && bytes.Equal(existing, embeddedWintunDLL) {
		return target, nil
	}

	if wErr := os.WriteFile(target, embeddedWintunDLL, 0o644); wErr == nil {
		return target, nil
	}

	// Fallback: if executable directory is read-only (e.g. non-admin Program Files), try System32 when elevated.
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sysTarget := filepath.Join(sysRoot, "System32", "wintun.dll")
	if existing, rErr := os.ReadFile(sysTarget); rErr == nil && len(existing) > 0 {
		return sysTarget, nil
	}
	if wErr := os.WriteFile(sysTarget, embeddedWintunDLL, 0o644); wErr == nil {
		return sysTarget, nil
	}
	return "", fmt.Errorf("failed to deploy wintun.dll next to %s (run as Administrator or place wintun.dll beside Vexel.exe)", exe)
}
