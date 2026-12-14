//go:build windows && amd64

package xraycore

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

//go:embed embed/wintun.dll
var embeddedWintunDLL []byte

var (
	wintunOnce       sync.Mutex
	embeddedWintunSH = sha256.Sum256(embeddedWintunDLL)
)

// EnsureWintunDLL writes the embedded signed WireGuard Wintun DLL (amd64) alongside the executable
// (where golang.zx2c4.com/wintun LoadLibraryEx searches first) after verifying exact SHA-256 parity.
// It never writes to or trusts unverified copies in C:\Windows\System32.
func EnsureWintunDLL() (string, error) {
	wintunOnce.Lock()
	defer wintunOnce.Unlock()

	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path for wintun.dll: %w", err)
	}
	target := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if existing, rErr := os.ReadFile(target); rErr == nil {
		if sha256.Sum256(existing) == embeddedWintunSH && bytes.Equal(existing, embeddedWintunDLL) {
			return target, nil
		}
	}

	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, embeddedWintunDLL, 0o644); err != nil {
		return "", fmt.Errorf("failed to stage wintun.dll next to %s (run as Administrator or install VexelService): %w", exe, err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		// If another handle locked an identical wintun.dll concurrently, verify exact digest before accepting.
		if existing, rErr := os.ReadFile(target); rErr == nil && sha256.Sum256(existing) == embeddedWintunSH {
			return target, nil
		}
		return "", fmt.Errorf("failed to deploy wintun.dll next to %s: %w", exe, err)
	}
	return target, nil
}
