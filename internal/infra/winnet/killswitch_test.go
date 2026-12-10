//go:build windows

package winnet

import (
	"net/netip"
	"testing"
	"unsafe"

	"tunnelrouter/internal/domain"
)

func TestMIBTCPRowStructSize(t *testing.T) {
	if sz := unsafe.Sizeof(mibTCPRow{}); sz != 20 {
		t.Fatalf("expected MIB_TCPROW size 20 bytes, got %d", sz)
	}
}

func TestComputeKillSwitchBlockedRangesExcludesLANAndServerIP(t *testing.T) {
	ad := domain.NetworkAdapter{
		Name:       "Ethernet",
		IsUp:       true,
		IPv4Addrs:  []string{"192.168.70.123"},
		Gateways:   []string{"192.168.70.1"},
		DNSServers: []string{"192.168.70.1"},
	}
	serverIP := netip.MustParseAddr("194.1.155.51")
	rules := []domain.Rule{
		{Enabled: true, Action: domain.ActionDirect, TargetKind: domain.TargetIP, Target: "87.248.145.245"},
	}
	excl := buildKillSwitchExclusions(&ad, []netip.Addr{serverIP}, rules, true, domain.ActiveDirectoryInfo{})
	ranges := computeKillSwitchBlockedRanges(excl)
	if len(ranges) == 0 {
		t.Fatalf("expected non-empty blocked ranges")
	}

	contains := func(ipStr string) bool {
		ip := ipv4ToUint32(netip.MustParseAddr(ipStr))
		for _, rng := range ranges {
			var a, b string
			for i := 0; i < len(rng); i++ {
				if rng[i] == '-' {
					a, b = rng[:i], rng[i+1:]
					break
				}
			}
			lo := ipv4ToUint32(netip.MustParseAddr(a))
			hi := ipv4ToUint32(netip.MustParseAddr(b))
			if ip >= lo && ip <= hi {
				return true
			}
		}
		return false
	}

	// Must ALLOW VPN server, LAN, loopback, and Direct rule IP (i.e. NOT inside blocked ranges).
	for _, allowed := range []string{"194.1.155.51", "192.168.70.1", "10.0.0.5", "172.20.0.1", "127.0.0.1", "87.248.145.245"} {
		if contains(allowed) {
			t.Fatalf("expected %s to be excluded from Kill-Switch block ranges, got %v", allowed, ranges)
		}
	}
	// Must BLOCK arbitrary public internet IPs on Ethernet (e.g. Google/X/Instagram).
	for _, blocked := range []string{"142.251.157.119", "172.66.0.227", "57.144.244.34", "1.1.1.1"} {
		if !contains(blocked) {
			t.Fatalf("expected public IP %s to be blocked on Ethernet by Kill-Switch, got %v", blocked, ranges)
		}
	}
}
