//go:build windows && !amd64

package xraycore

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// EnsureWintunDLL locates an architecture-matched signed wintun.dll (e.g. arm64) placed alongside
// the executable so non-amd64 Windows builds (such as Windows 11 ARM64) never attempt to load an
// incompatible x64 Wintun driver binary.
func EnsureWintunDLL() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path for wintun.dll: %w", err)
	}
	target := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 {
		return target, nil
	}
	return "", fmt.Errorf("wintun.dll for windows/%s not found next to %s; place the signed %s wintun.dll beside the executable", runtime.GOARCH, exe, runtime.GOARCH)
}
