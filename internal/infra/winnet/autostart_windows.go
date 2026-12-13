//go:build windows

package winnet

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	autoStartRunKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoStartValueName  = "Vexel"
)

// WindowsAutoStartManager manages HKCU\...\Run\Vexel without requiring Administrator privileges.
type WindowsAutoStartManager struct{}

// NewWindowsAutoStartManager constructs a WindowsAutoStartManager.
func NewWindowsAutoStartManager() *WindowsAutoStartManager {
	return &WindowsAutoStartManager{}
}

// SetEnabled enables or removes the per-user Windows startup entry for the current executable.
func (m *WindowsAutoStartManager) SetEnabled(enabled bool, minimized bool) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, autoStartRunKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("failed to open Windows startup registry key: %w", err)
	}
	defer func() { _ = key.Close() }()

	if !enabled {
		err := key.DeleteValue(autoStartValueName)
		if err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf(`"%s"`, exe)
	if minimized {
		cmd += " --minimized"
	}
	return key.SetStringValue(autoStartValueName, cmd)
}

// IsEnabled reports whether a Vexel startup entry currently exists in HKCU Run.
func (m *WindowsAutoStartManager) IsEnabled() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, autoStartRunKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer func() { _ = key.Close() }()
	val, _, err := key.GetStringValue(autoStartValueName)
	return err == nil && strings.TrimSpace(val) != ""
}
