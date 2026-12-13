package ports

import (
	"context"
	"net"

	"tunnelrouter/internal/domain"
)

// AdapterDiscovery enumerates host network interfaces in read-only mode.
type AdapterDiscovery interface {
	ListAdapters() ([]domain.NetworkAdapter, error)
}

// OutboundDialer establishes TCP connections bound to a specific network interface
// or optional upstream proxy without altering OS routing tables.
type OutboundDialer interface {
	DialInterface(ctx context.Context, adapter domain.NetworkAdapter, address string) (net.Conn, error)
	DialUpstreamProxy(ctx context.Context, proxyURL string, address string) (net.Conn, error)
}

// ConnectionRouter is invoked by the middle-layer proxy for every incoming connection.
type ConnectionRouter interface {
	DialForTarget(ctx context.Context, clientAddr string, host string, port string) (net.Conn, domain.RouteDecision, error)
}

// ProxyServer represents the local middle-layer network listener lifecycle.
type ProxyServer interface {
	Start(listenAddr string, router ConnectionRouter) error
	Stop(ctx context.Context) error
	IsRunning() bool
	ListenAddr() string
}

// ExternalTunnelController detects active third-party VPN tunnels or system proxies
// outside Vexel and disconnects them cleanly.
type ExternalTunnelController interface {
	DetectExternal(
		adapters []domain.NetworkAdapter,
		vexelTunActive bool,
		vexelTunName string,
		vexelProxyActive bool,
		vexelListenAddr string,
	) *domain.ExternalTunnelInfo
	ClearExternalSystemProxy() error
	DisconnectExternal(ctx context.Context, info domain.ExternalTunnelInfo) error
}
