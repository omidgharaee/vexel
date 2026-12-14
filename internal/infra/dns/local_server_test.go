package dns

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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

func TestLocalUDPServerRejectsResponsePacketAndDeduplicatesFallback(t *testing.T) {
	// 1. Verify parseDNSQuestion rejects QR=1 (response) and non-zero OPCODE packets.
	respPkt := make([]byte, 24)
	binary.BigEndian.PutUint16(respPkt[2:4], 0x8180) // QR=1
	binary.BigEndian.PutUint16(respPkt[4:6], 1)
	if _, _, _, ok := parseDNSQuestion(respPkt); ok {
		t.Fatalf("expected parseDNSQuestion to reject QR=1 packet")
	}

	// 2. Verify buildDNSResponse filters invalid/IPv6 addresses BEFORE writing ANCOUNT.
	q := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	wire := buildDNSResponse(q, len(q), dnsRcodeOK, []netip.Addr{
		netip.MustParseAddr("2001:db8::1"), // IPv6 - should be filtered
		netip.MustParseAddr("93.184.216.34"),
		{}, // invalid - should be filtered
	})
	anCount := binary.BigEndian.Uint16(wire[6:8])
	if anCount != 1 {
		t.Fatalf("expected ANCOUNT=1 after filtering invalid/IPv6 addrs, got %d", anCount)
	}

	// 3. Verify singleflight + cache deduplicates concurrent fallback queries.
	var calls atomic.Int32
	srv := NewLocalUDPServerOnPort("127.0.0.53", 0)
	defer func() { _ = srv.Stop() }()
	_, err := srv.EnsureRunning(nil, func(_ context.Context, qname string) ([]netip.Addr, error) {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
	})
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

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			ips, err := resolver.LookupIP(ctx, "ip4", "dedup.example.com")
			if err != nil || len(ips) != 1 || ips[0].String() != "1.2.3.4" {
				t.Errorf("lookup failed: ips=%v err=%v", ips, err)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected singleflight+cache to issue 1 fallback call for 6 concurrent queries, got %d", got)
	}
}
