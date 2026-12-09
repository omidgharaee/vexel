package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLocalUDPServerStaticAndFallbackResolution(t *testing.T) {
	srv := NewLocalUDPServerOnPort("127.0.0.53", 0)
	defer func() { _ = srv.Stop() }()

	_, err := srv.EnsureRunning(
		map[string]netip.Addr{
			"app.internal.local": netip.MustParseAddr("192.168.1.50"),
		},
		func(_ context.Context, domainName string) ([]netip.Addr, error) {
			if domainName == "google.com" {
				return []netip.Addr{netip.MustParseAddr("142.250.185.14")}, nil
			}
			return nil, nil
		},
	)
	if err != nil {
		t.Fatalf("EnsureRunning failed: %v", err)
	}

	addr := srv.ListenAddr()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp4", addr)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Static CustomIP record resolves in 0ms without touching hosts file.
	ips, err := resolver.LookupIP(ctx, "ip4", "app.internal.local")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.168.1.50" {
		t.Fatalf("expected 192.168.1.50 for app.internal.local, got ips=%v err=%v", ips, err)
	}

	// 2. Fallback (Direct DoH) record resolves cleanly.
	ips2, err := resolver.LookupIP(ctx, "ip4", "google.com")
	if err != nil || len(ips2) != 1 || ips2[0].String() != "142.250.185.14" {
		t.Fatalf("expected 142.250.185.14 for google.com, got ips=%v err=%v", ips2, err)
	}
}
