package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"
)

// SystemResolver implements ports.HostResolver using the OS DNS resolver.
type SystemResolver struct {
	resolver *net.Resolver
	timeout  time.Duration
}

// NewSystemResolver creates a new SystemResolver with a sensible lookup timeout.
func NewSystemResolver(timeout time.Duration) *SystemResolver {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &SystemResolver{
		resolver: net.DefaultResolver,
		timeout:  timeout,
	}
}

// ResolveIPv4 resolves a domain name to a deduplicated, sorted list of IPv4 addresses.
func (r *SystemResolver) ResolveIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	ips, err := r.resolver.LookupIP(lookupCtx, "ip4", host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup for %q failed: %w", host, err)
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	result := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
		if _, exists := seen[addr]; !exists {
			seen[addr] = struct{}{}
			result = append(result, addr)
		}
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Less(result[j])
	})

	if len(result) == 0 {
		return nil, fmt.Errorf("no IPv4 addresses found for %q", host)
	}
	return result, nil
}
