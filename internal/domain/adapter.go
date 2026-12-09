package domain

import "net/netip"

// AdapterKind classifies a host network interface for outbound socket binding.
type AdapterKind string

const (
	AdapterKindPhysical AdapterKind = "physical"
	AdapterKindTunnel   AdapterKind = "tunnel"
	AdapterKindLoopback AdapterKind = "loopback"
	AdapterKindOther    AdapterKind = "other"
)

// NetworkAdapter represents an OS network interface discovered read-only on the host.
type NetworkAdapter struct {
	Index       uint32      `json:"index"`
	LUID        uint64      `json:"luid"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Kind        AdapterKind `json:"kind"`
	IsUp        bool        `json:"isUp"`
	IPv4Addrs   []string    `json:"ipv4Addrs"`
	Gateways    []string    `json:"gateways"`
	DNSServers  []string    `json:"dnsServers,omitempty"`
	Metric      uint32      `json:"metric"`
}

// PrimaryIPv4 returns the first valid IPv4 unicast address assigned to this adapter.
func (a NetworkAdapter) PrimaryIPv4() (netip.Addr, bool) {
	for _, raw := range a.IPv4Addrs {
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4() && !addr.IsUnspecified() {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// PrimaryGateway returns the first valid IPv4 gateway assigned to this adapter.
func (a NetworkAdapter) PrimaryGateway() (netip.Addr, bool) {
	for _, raw := range a.Gateways {
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4() && !addr.IsUnspecified() {
			return addr, true
		}
	}
	return netip.Addr{}, false
}
