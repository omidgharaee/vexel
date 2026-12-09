package ports

import (
	"context"
	"net/netip"

	"tunnelrouter/internal/domain"
)

// ActiveDirectoryDiscovery inspects Windows domain join status and cached Domain Controller info read-only.
type ActiveDirectoryDiscovery interface {
	Discover() domain.ActiveDirectoryInfo
}

// SessionDNSManager installs and cleans up temporary, non-permanent Windows NRPT policies
// for Direct/CustomIP domains and Active Directory domains while Transparent Session Mode is active.
type SessionDNSManager interface {
	ApplyDirectDomains(domains []string, dnsServers []string) error
	ApplyADDomain(adDomain string, dnsServers []string) error
	Revert() error
	ActiveNamespaces() []string
}

// LocalDNSLookupFunc dynamically resolves a domain name to IPv4 addresses (e.g. via Direct DoH over Ethernet).
type LocalDNSLookupFunc func(ctx context.Context, domainName string) ([]netip.Addr, error)

// LocalDNSServer runs an in-memory loopback DNS responder (e.g. 127.0.0.53:53) used by Windows NRPT
// to serve CustomIP static mappings and Direct DoH resolutions without touching the hosts file.
type LocalDNSServer interface {
	EnsureRunning(staticRecords map[string]netip.Addr, fallback LocalDNSLookupFunc) (string, error)
	Stop() error
	ListenIP() string
}
