//go:build windows

package winnet

import (
	"testing"
)

func TestReadOnlyAdapterDiscovery(t *testing.T) {
	disc := NewWindowsAdapterDiscovery()
	adapters, err := disc.ListAdapters()
	if err != nil {
		t.Fatalf("ListAdapters failed: %v", err)
	}
	if len(adapters) == 0 {
		t.Fatal("expected at least one network adapter on Windows")
	}
	for _, a := range adapters {
		if a.IsUp {
			t.Logf("UP adapter: idx=%d name=%q kind=%s ips=%v gws=%v dns=%v",
				a.Index, a.Name, a.Kind, a.IPv4Addrs, a.Gateways, a.DNSServers)
		}
	}

	ad := NewWindowsADDiscovery().Discover()
	t.Logf("AD Discovery: joined=%v domain=%q netbios=%q dc=%q dcIP=%q",
		ad.Joined, ad.DomainName, ad.NetBIOSName, ad.DCName, ad.DCAddress)
}
