package ports

import "tunnelrouter/internal/domain"

// ProcessInspector enumerates running OS processes and IPv4 TCP socket ownership read-only.
type ProcessInspector interface {
	ListProcesses() ([]domain.ProcessInfo, error)
	ListTCPConnections() ([]domain.TCPConnectionInfo, error)
}

// AppLauncher launches or restarts a Windows application pre-configured to route traffic through TunnelRouter's local proxy.
type AppLauncher interface {
	LaunchWithProxy(exePath string, proxyURL string) error
	TerminateByExeName(exeName string) error
}

// FilePicker opens a native OS file selection dialog for choosing an executable.
type FilePicker interface {
	PickExecutable() (string, error)
}

// ProxyDiscovery discovers active local SOCKS5/HTTP proxy listeners and Windows system proxy settings.
type ProxyDiscovery interface {
	ListActiveProxies() ([]domain.ActiveProxyInfo, error)
}

// IconExtractor extracts an application's embedded icon as PNG bytes.
type IconExtractor interface {
	ExtractIconPNG(exePath string) ([]byte, error)
}
