//go:build windows

package xraycore

import (
	"testing"

	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingSession "github.com/xtls/xray-core/features/routing/session"

	"tunnelrouter/internal/domain"
)

func TestTunCountryRoutingAfterSniffing(t *testing.T) {
	cfgs, err := NewParser().ParseInput("vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?type=tcp&security=tls#Test", "test")
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("parse test config: %v", err)
	}
	// The standalone boundary expands country allocations into CIDR rules.
	rules := []domain.Rule{
		{Enabled: true, TargetKind: domain.TargetCIDR, Target: "2.144.0.0/14", Action: domain.ActionDirect},
		{Enabled: true, TargetKind: domain.TargetDomain, Target: "tunnel.test", Action: domain.ActionTunnel},
		{Enabled: true, TargetKind: domain.TargetIP, Target: "192.0.2.1", Action: domain.ActionBlock},
		{Enabled: false, TargetKind: domain.TargetCIDR, Target: "2.148.0.0/16", Action: domain.ActionDirect},
	}
	pb, tags, err := buildStandaloneTunCoreConfig(cfgs[0], "Vexel-VPN", "", "", rules, nil, false, domain.ActiveDirectoryInfo{})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	// Do not start Wintun or open any network connections.
	h, err := createClosableTunHandler(inst, "tun-in", "Vexel-VPN", 1400, rules, nil, tags, true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	router := inst.GetFeature(routing.RouterType()).(routing.Router)
	for _, tc := range []struct {
		name, ip, host, tag string
		port                xrayNet.Port
		udp, routeOnly      bool
		want                string
	}{
		{"tls", "2.144.0.1", "example.test", "tun-in", 443, false, true, "direct"},
		{"quic", "2.147.255.255", "example.test", "tun-in", 443, true, true, "direct"},
		{"domain override", "2.144.0.1", "tunnel.test", "tun-in", 443, false, true, "proxy"},
		{"blocked IP", "192.0.2.1", "example.test", "tun-in", 80, false, true, "block"},
		{"outside", "2.148.0.1", "example.test", "tun-in", 443, false, false, "proxy"},
		{"app override", "2.144.0.1", "example.test", "tun-proxy", 443, false, false, "proxy"},
		{"dns", "2.144.0.1", "", "tun-in", 53, true, false, "dns-out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := xrayNet.TCPDestination(xrayNet.ParseAddress(tc.ip), tc.port)
			if tc.udp {
				dst.Network = xrayNet.Network_UDP
			}
			req := h.sniffingRequest(tc.tag, dst)
			if !req.Enabled || req.RouteOnly != tc.routeOnly {
				t.Fatalf("unexpected sniffing policy %+v", req)
			}
			// Model the two destination fields Xray's dispatcher passes to its router.
			ob := &session.Outbound{OriginalTarget: dst, Target: dst}
			if tc.host != "" {
				sniffed := dst
				sniffed.Address = xrayNet.DomainAddress(tc.host)
				if req.RouteOnly {
					ob.RouteTarget = sniffed
				} else {
					ob.Target = sniffed
				}
			}
			route, err := router.PickRoute(&routingSession.Context{
				Inbound: &session.Inbound{Tag: tc.tag}, Outbound: ob, Content: &session.Content{SniffingRequest: req},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := route.GetOutboundTag(); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}
