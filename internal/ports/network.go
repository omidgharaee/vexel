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
