//go:build windows

package winnet

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsRegPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var (
	modWininet            = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")
)

type prevSystemProxy struct {
	Captured      bool   `json:"captured"`
	OwnedAddress  string `json:"ownedAddress,omitempty"`
	ProxyEnable   uint32 `json:"proxyEnable"`
	HasEnable     bool   `json:"hasEnable"`
	ProxyServer   string `json:"proxyServer,omitempty"`
	HasServer     bool   `json:"hasServer"`
	ProxyOverride string `json:"proxyOverride,omitempty"`
	HasOverride   bool   `json:"hasOverride"`
}

// WindowsSystemProxyManager applies and restores per-user Windows Internet Settings proxy cleanly,
// persisting the pre-Vexel state to disk so crashes, BSODs, or forced kills can be recovered cleanly.
type WindowsSystemProxyManager struct {
	mu        sync.Mutex
	active    bool
	prev      prevSystemProxy
	statePath string
}

// NewWindowsSystemProxyManager creates a WindowsSystemProxyManager instance.
func NewWindowsSystemProxyManager() *WindowsSystemProxyManager {
	return &WindowsSystemProxyManager{
		statePath: defaultSysProxyStatePath(),
	}
}

func defaultSysProxyStatePath() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "Vexel", "sysproxy-state.json")
	}
	return filepath.Join(os.TempDir(), "vexel-sysproxy-state.json")
}

// RestoreOrphaned checks if a previous crashed Vexel instance left HKCU System Proxy enabled
// pointing to Vexel's proxy address, and restores the saved pre-Vexel Windows proxy settings.
func (m *WindowsSystemProxyManager) RestoreOrphaned() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	saved, ok := m.loadPersistedState()
	if !ok || !saved.Captured {
		return nil
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()

	curServer, _, _ := k.GetStringValue("ProxyServer")
	curEnable, _, _ := k.GetIntegerValue("ProxyEnable")

	// Only touch HKCU if Windows is still pointing to the address Vexel itself enabled.
	if curEnable == 1 && (saved.OwnedAddress == "" || strings.EqualFold(strings.TrimSpace(curServer), strings.TrimSpace(saved.OwnedAddress))) {
		applyPrevSystemProxy(k, saved)
		notifyWinINetChanged()
	}
	m.clearPersistedState()
	return nil
}

// Enable sets the user Windows HTTP/HTTPS/SOCKS proxy to proxyAddr and notifies WinINet listeners.
func (m *WindowsSystemProxyManager) Enable(proxyAddr string) error {
	if proxyAddr == "" {
		return fmt.Errorf("system proxy address is empty")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("failed to open Internet Settings registry key: %w", err)
	}
	defer func() { _ = k.Close() }()

	if !m.prev.Captured {
		// If a crashed session already persisted the true pre-Vexel state, preserve it rather than
		// overwriting it with Vexel's own crashed 127.0.0.1:port address!
		if saved, ok := m.loadPersistedState(); ok && saved.Captured {
			m.prev = saved
		} else {
			m.prev = capturePrevSystemProxy(k)
		}
	}
	m.prev.OwnedAddress = proxyAddr
	m.savePersistedState(m.prev)

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("failed to enable Windows system proxy: %w", err)
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return fmt.Errorf("failed to set Windows ProxyServer: %w", err)
	}
	override := "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
	_ = k.SetStringValue("ProxyOverride", override)

	notifyWinINetChanged()
	m.active = true
	return nil
}

// Restore reverts Windows Internet Settings back to the values recorded before Enable was called.
func (m *WindowsSystemProxyManager) Restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.active {
		return nil
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		m.active = false
		return err
	}
	defer func() { _ = k.Close() }()

	applyPrevSystemProxy(k, m.prev)
	notifyWinINetChanged()
	m.active = false
	m.prev = prevSystemProxy{}
	m.clearPersistedState()
	return nil
}

// IsActive returns whether Vexel is currently holding Windows system proxy enabled.
func (m *WindowsSystemProxyManager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

func applyPrevSystemProxy(k registry.Key, prev prevSystemProxy) {
	if prev.Captured {
		if prev.HasEnable {
			_ = k.SetDWordValue("ProxyEnable", prev.ProxyEnable)
		} else {
			_ = k.SetDWordValue("ProxyEnable", 0)
		}
		if prev.HasServer {
			_ = k.SetStringValue("ProxyServer", prev.ProxyServer)
		} else {
			_ = k.DeleteValue("ProxyServer")
		}
		if prev.HasOverride {
			_ = k.SetStringValue("ProxyOverride", prev.ProxyOverride)
		} else {
			_ = k.DeleteValue("ProxyOverride")
		}
	} else {
		_ = k.SetDWordValue("ProxyEnable", 0)
	}
}

func capturePrevSystemProxy(k registry.Key) prevSystemProxy {
	p := prevSystemProxy{Captured: true}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		p.ProxyEnable = uint32(v)
		p.HasEnable = true
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		p.ProxyServer = v
		p.HasServer = true
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		p.ProxyOverride = v
		p.HasOverride = true
	}
	return p
}

func (m *WindowsSystemProxyManager) savePersistedState(p prevSystemProxy) {
	if m.statePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(m.statePath), 0o700)
	if raw, err := json.Marshal(p); err == nil {
		_ = os.WriteFile(m.statePath, raw, 0o600)
	}
}

func (m *WindowsSystemProxyManager) loadPersistedState() (prevSystemProxy, bool) {
	if m.statePath == "" {
		return prevSystemProxy{}, false
	}
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		return prevSystemProxy{}, false
	}
	var p prevSystemProxy
	if err := json.Unmarshal(raw, &p); err != nil {
		return prevSystemProxy{}, false
	}
	return p, true
}

func (m *WindowsSystemProxyManager) clearPersistedState() {
	if m.statePath != "" {
		_ = os.Remove(m.statePath)
	}
}

func notifyWinINetChanged() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
