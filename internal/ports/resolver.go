package ports

import (
	"context"
	"net/netip"

	"tunnelrouter/internal/domain"
)

// HostResolver resolves domain names to IPv4 addresses via system DNS.
type HostResolver interface {
	ResolveIPv4(ctx context.Context, host string) ([]netip.Addr, error)
}

// InterfaceResolver resolves domain names strictly through a specific network adapter's DNS
// using per-socket interface binding so tunnel DNS hijacking cannot break direct/internal domains.
type InterfaceResolver interface {
	ResolveIPv4ViaAdapter(ctx context.Context, host string, adapter domain.NetworkAdapter, customDNS string) ([]netip.Addr, error)
}

