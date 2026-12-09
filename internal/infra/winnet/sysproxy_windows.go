//go:build windows

package winnet

import (
	"fmt"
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
	captured      bool
	proxyEnable   uint32
	hasEnable     bool
	proxyServer   string
	hasServer     bool
	proxyOverride string
	hasOverride   bool
}

// WindowsSystemProxyManager applies and restores per-user Windows Internet Settings proxy cleanly.
type WindowsSystemProxyManager struct {
	mu     sync.Mutex
	active bool
	prev   prevSystemProxy
}

// NewWindowsSystemProxyManager creates a WindowsSystemProxyManager instance.
func NewWindowsSystemProxyManager() *WindowsSystemProxyManager {
	return &WindowsSystemProxyManager{}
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

	if !m.prev.captured {
		m.prev = capturePrevSystemProxy(k)
	}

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

	if m.prev.captured {
		if m.prev.hasEnable {
			_ = k.SetDWordValue("ProxyEnable", m.prev.proxyEnable)
		} else {
			_ = k.SetDWordValue("ProxyEnable", 0)
		}
		if m.prev.hasServer {
			_ = k.SetStringValue("ProxyServer", m.prev.proxyServer)
		} else {
			_ = k.DeleteValue("ProxyServer")
		}
		if m.prev.hasOverride {
			_ = k.SetStringValue("ProxyOverride", m.prev.proxyOverride)
		} else {
			_ = k.DeleteValue("ProxyOverride")
		}
	} else {
		_ = k.SetDWordValue("ProxyEnable", 0)
	}

	notifyWinINetChanged()
	m.active = false
	m.prev = prevSystemProxy{}
	return nil
}

// IsActive returns whether TunnelRouter is currently holding Windows system proxy enabled.
func (m *WindowsSystemProxyManager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

func capturePrevSystemProxy(k registry.Key) prevSystemProxy {
	p := prevSystemProxy{captured: true}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		p.proxyEnable = uint32(v)
		p.hasEnable = true
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		p.proxyServer = v
		p.hasServer = true
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		p.proxyOverride = v
		p.hasOverride = true
	}
	return p
}

func notifyWinINetChanged() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
