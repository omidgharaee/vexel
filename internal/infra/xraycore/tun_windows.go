//go:build windows

package xraycore

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/winnet"
)

const (
	tunAdapterName  = "Vexel-VPN"
	// Use RFC 2544 benchmarking range (198.18.x.x) instead of 172.20.x.x to avoid collisions
	// with Docker Desktop, WSL2/Hyper-V dynamic subnets, and corporate RFC 1918 VPNs.
	tunIPv4Addr     = "198.18.0.1"
	tunIPv4Mask     = "255.255.255.252"
	tunIPv6Addr     = "fdfe:dcba:9876::1/64"
	tunDNSServer    = "1.1.1.1"
	tunDNSSecondary = "8.8.8.8"
)

type windowsTunConfigurator struct {
	mu            sync.Mutex
	adapters      *winnet.WindowsAdapterDiscovery
	sessionRoutes *winnet.WindowsSessionRouteTable
	installed     []domain.SessionRoute
	directAdapter *domain.NetworkAdapter
	activeAdapter string
	activeIP      string
	activeTunLUID uint64
	ipv6Guarded   bool
	nrptApplied   bool
}

func newWindowsTunConfigurator() *windowsTunConfigurator {
	return &windowsTunConfigurator{
		adapters:      winnet.NewWindowsAdapterDiscovery(),
		sessionRoutes: winnet.NewWindowsSessionRouteTable(),
	}
}

func (c *windowsTunConfigurator) Configure(
	adapterName string,
	directAdapter *domain.NetworkAdapter,
	serverIPs []netip.Addr,
	bypassLocal bool,
	blockIPv6 bool,
	ad domain.ActiveDirectoryInfo,
	directDomains []string,
	rules []domain.Rule,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if adapterName == "" {
		adapterName = tunAdapterName
	}
	// Wait briefly for Wintun to register the Windows network interface.
	var tunAd *domain.NetworkAdapter
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list, err := c.adapters.ListAdapters()
		if err == nil {
			for i := range list {
				if strings.EqualFold(list[i].Name, adapterName) {
					cp := list[i]
					tunAd = &cp
					break
				}
			}
		}
		if tunAd != nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if tunAd == nil {
		return fmt.Errorf("Wintun interface %q did not appear in Windows", adapterName)
	}

	assignedIP := ""
	for _, p := range tunAd.IPv4Addrs {
		if p == tunIPv4Addr || strings.HasPrefix(p, "198.18.") {
			assignedIP = p
			break
		}
	}
	if assignedIP == "" {
		var lastErr error
		// Locale-independent fallback: try successive non-colliding /30 subnets inside 198.18.x.1
		// without matching English-only "already exists" netsh text!
		for octet := 0; octet <= 50; octet++ {
			candidate := fmt.Sprintf("198.18.%d.1", octet)
			err := runNetsh("interface", "ipv4", "set", "address", "name="+adapterName, "source=static", "address="+candidate, "mask="+tunIPv4Mask, "store=active")
			if err == nil {
				assignedIP = candidate
				lastErr = nil
				break
			}
			lastErr = err
		}
		if lastErr != nil {
			return fmt.Errorf("failed to assign IP to %s: %w", adapterName, lastErr)
		}
	}
	// Align Windows interface MTU with gVisor's 1400 MTU (avoids WireGuard/Hy2 PMTUD stalls) and prefer TUN metric.
	_ = runNetsh("interface", "ipv4", "set", "subinterface", adapterName, fmt.Sprintf("mtu=%d", tunDefaultMTU), "store=active")
	_ = runNetsh("interface", "ipv4", "set", "interface", adapterName, "metric=1", "store=active")
	_ = runNetsh("interface", "ipv4", "set", "dnsservers", "name="+adapterName, "source=static", "address="+tunDNSServer, "register=none", "validate=no")
	_ = runNetsh("interface", "ipv4", "add", "dnsservers", "name="+adapterName, "address="+tunDNSSecondary, "index=2", "validate=no")

	// Install both a true 0.0.0.0/0 default route (Metric 0 + InterfaceMetric 1 => effective metric 1,
	// so Windows NLA recognizes Vexel-VPN as the primary Internet adapter) and /1 split routes
	// (0.0.0.0/1 + 128.0.0.0/1) for longest-prefix guarantee over any physical adapter.
	var routes []domain.SessionRoute
	onLink := netip.MustParseAddr("0.0.0.0")
	routes = append(routes,
		domain.SessionRoute{
			InterfaceIndex: tunAd.Index,
			InterfaceLUID:  tunAd.LUID,
			InterfaceName:  tunAd.Name,
			Destination:    netip.MustParsePrefix("0.0.0.0/0"),
			NextHop:        onLink,
			Metric:         0,
		},
		domain.SessionRoute{
			InterfaceIndex: tunAd.Index,
			InterfaceLUID:  tunAd.LUID,
			InterfaceName:  tunAd.Name,
			Destination:    netip.MustParsePrefix("0.0.0.0/1"),
			NextHop:        onLink,
			Metric:         1,
		},
		domain.SessionRoute{
			InterfaceIndex: tunAd.Index,
			InterfaceLUID:  tunAd.LUID,
			InterfaceName:  tunAd.Name,
			Destination:    netip.MustParsePrefix("128.0.0.0/1"),
			NextHop:        onLink,
			Metric:         1,
		},
	)

	// Belt-and-suspenders anti-loop & LAN/AD routes over physical Direct adapter.
	if directAdapter != nil && directAdapter.IsUp {
		if gw, ok := directAdapter.PrimaryGateway(); ok {
			for _, ip := range serverIPs {
				if ip.Is4() {
					routes = append(routes, domain.SessionRoute{
						InterfaceIndex: directAdapter.Index,
						InterfaceLUID:  directAdapter.LUID,
						InterfaceName:  directAdapter.Name,
						Destination:    netip.PrefixFrom(ip, 32),
						NextHop:        gw,
						Metric:         1,
					})
				}
			}
			if bypassLocal {
				for _, lan := range domain.LocalLANPrefixes() {
					routes = append(routes, domain.SessionRoute{
						InterfaceIndex: directAdapter.Index,
						InterfaceLUID:  directAdapter.LUID,
						InterfaceName:  directAdapter.Name,
						Destination:    lan.Masked(),
						NextHop:        gw,
						Metric:         2,
					})
				}
				if ad.DCAddress != "" {
					if dcIP, pErr := netip.ParseAddr(ad.DCAddress); pErr == nil && dcIP.Is4() {
						routes = append(routes, domain.SessionRoute{
							InterfaceIndex: directAdapter.Index,
							InterfaceLUID:  directAdapter.LUID,
							InterfaceName:  directAdapter.Name,
							Destination:    netip.PrefixFrom(dcIP, 32),
							NextHop:        gw,
							Metric:         1,
						})
					}
				}
				for _, dnsStr := range ad.DNSServers {
					if dIP, pErr := netip.ParseAddr(dnsStr); pErr == nil && dIP.Is4() && !dIP.IsLoopback() {
						routes = append(routes, domain.SessionRoute{
							InterfaceIndex: directAdapter.Index,
							InterfaceLUID:  directAdapter.LUID,
							InterfaceName:  directAdapter.Name,
							Destination:    netip.PrefixFrom(dIP, 32),
							NextHop:        gw,
							Metric:         1,
						})
					}
				}
			}
			// Always keep the physical adapter's own DNS servers reachable directly so
			// Xray's "localhost" DNS client for Direct/internal domains never loops into TUN.
			for _, dnsStr := range directAdapter.DNSServers {
				if dIP, pErr := netip.ParseAddr(dnsStr); pErr == nil && dIP.Is4() && !dIP.IsLoopback() {
					routes = append(routes, domain.SessionRoute{
						InterfaceIndex: directAdapter.Index,
						InterfaceLUID:  directAdapter.LUID,
						InterfaceName:  directAdapter.Name,
						Destination:    netip.PrefixFrom(dIP, 32),
						NextHop:        gw,
						Metric:         1,
					})
				}
			}
		}
	}

	c.cleanupLocked()
	if directAdapter != nil {
		cp := *directAdapter
		c.directAdapter = &cp
	}
	c.activeAdapter = adapterName
	c.activeIP = assignedIP
	c.activeTunLUID = tunAd.LUID
	for _, r := range routes {
		if err := c.sessionRoutes.AddIPv4Route(r); err != nil {
			c.cleanupLocked()
			return err
		}
		c.installed = append(c.installed, r)
	}
	if err := c.applyTunNRPT(directAdapter, directDomains, ad); err != nil {
		c.cleanupLocked()
		return fmt.Errorf("configure TUN DNS policy: %w", err)
	}
	c.nrptApplied = true
	if blockIPv6 {
		e1 := runNetsh("interface", "ipv6", "set", "address", "interface="+adapterName, "address="+tunIPv6Addr, "store=active")
		_ = runNetsh("interface", "ipv6", "set", "interface", adapterName, "metric=1", "store=active")
		e2 := runNetsh("interface", "ipv6", "add", "route", "::/1", adapterName, "metric=1", "store=active")
		e3 := runNetsh("interface", "ipv6", "add", "route", "8000::/1", adapterName, "metric=1", "store=active")
		c.ipv6Guarded = e1 == nil && e2 == nil && e3 == nil
	}
	winnet.FlushWindowsDNSCache()

	// Abort stale public-internet TCP sockets still pinned to the physical NIC (e.g. Electron/gRPC
	// apps like Antigravity or browsers that reconnected to Ethernet during a disconnect gap) so
	// they immediately open fresh sockets through Vexel-VPN.
	if directAdapter != nil {
		if directIP, ok := directAdapter.PrimaryIPv4(); ok {
			var directPrefixes []netip.Prefix
			for _, r := range rules {
				if !r.Enabled || r.Action != domain.ActionDirect {
					continue
				}
				if r.TargetKind == domain.TargetCIDR {
					if p, err := netip.ParsePrefix(r.Target); err == nil {
						directPrefixes = append(directPrefixes, p)
					}
				} else if r.TargetKind == domain.TargetIP {
					if ip, err := netip.ParseAddr(r.Target); err == nil && ip.Is4() {
						directPrefixes = append(directPrefixes, netip.PrefixFrom(ip, 32))
					}
				}
			}
			_ = winnet.ResetDirectPublicTCPConnections(directIP, serverIPs, directPrefixes, bypassLocal)
		}
	}
	return nil
}

// DirectAdapter returns a copy of the physical adapter saved during TUN configuration.
func (c *windowsTunConfigurator) DirectAdapter() *domain.NetworkAdapter {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.directAdapter == nil {
		return nil
	}
	cp := *c.directAdapter
	return &cp
}

// TUNLUID returns the Windows InterfaceLUID of the active Wintun adapter (0 if inactive).
func (c *windowsTunConfigurator) TUNLUID() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeTunLUID
}

// EnsureServerDNSBypass adds a specific direct-DNS NRPT exception for a newly swapped proxy hostname.
func (c *windowsTunConfigurator) EnsureServerDNSBypass(host string) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.nrptApplied || c.directAdapter == nil {
		return nil
	}
	directDNS := collectDirectDNSv4(c.directAdapter, domain.ActiveDirectoryInfo{})
	return winnet.AddTUNServerDNSBypass(host, directDNS)
}

func (c *windowsTunConfigurator) applyTunNRPT(directAdapter *domain.NetworkAdapter, directDomains []string, ad domain.ActiveDirectoryInfo) error {
	directDNS := collectDirectDNSv4(directAdapter, ad)
	return winnet.ApplyTUNNRPT([]string{tunDNSServer, tunDNSSecondary}, directDNS, directDomains, ad)
}

func (c *windowsTunConfigurator) removeTunNRPT() {
	_ = winnet.RemoveTUNNRPT()
	c.nrptApplied = false
}

func collectDirectDNSv4(directAdapter *domain.NetworkAdapter, ad domain.ActiveDirectoryInfo) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() && !ip.IsLoopback() && !ip.IsUnspecified() {
			s := ip.String()
			if _, dup := seen[s]; !dup {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	for _, s := range ad.DNSServers {
		add(s)
	}
	if ad.DCAddress != "" {
		add(ad.DCAddress)
	}
	if directAdapter != nil {
		for _, s := range directAdapter.DNSServers {
			add(s)
		}
		if gw, ok := directAdapter.PrimaryGateway(); ok {
			add(gw.String())
		}
	}
	return out
}

// EnsureServerRoutes installs /32 direct-adapter bypass routes for newly active proxy server IPs
// during hot-swap so encrypted upstream traffic never loops into Wintun.
func (c *windowsTunConfigurator) EnsureServerRoutes(serverIPs []netip.Addr) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessionRoutes == nil || c.directAdapter == nil || !c.directAdapter.IsUp {
		return
	}
	gw, ok := c.directAdapter.PrimaryGateway()
	if !ok {
		return
	}
	for _, ip := range serverIPs {
		if !ip.Is4() {
			continue
		}
		dest := netip.PrefixFrom(ip, 32)
		exists := false
		for _, r := range c.installed {
			if r.Destination == dest && r.InterfaceIndex == c.directAdapter.Index {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		route := domain.SessionRoute{
			InterfaceIndex: c.directAdapter.Index,
			InterfaceLUID:  c.directAdapter.LUID,
			InterfaceName:  c.directAdapter.Name,
			Destination:    dest,
			NextHop:        gw,
			Metric:         1,
		}
		if err := c.sessionRoutes.AddIPv4Route(route); err == nil {
			c.installed = append(c.installed, route)
		}
	}
}

func (c *windowsTunConfigurator) Cleanup() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cleanupLocked()
}

func (c *windowsTunConfigurator) cleanupLocked() {
	if c.nrptApplied {
		c.removeTunNRPT()
	}
	if c.sessionRoutes != nil {
		for _, r := range c.installed {
			_ = c.sessionRoutes.DeleteIPv4Route(r)
		}
		c.installed = nil
	}
	c.directAdapter = nil
	c.activeTunLUID = 0
	if c.activeAdapter != "" && c.ipv6Guarded {
		_ = runNetsh("interface", "ipv6", "delete", "route", "::/1", c.activeAdapter, "store=active")
		_ = runNetsh("interface", "ipv6", "delete", "route", "8000::/1", c.activeAdapter, "store=active")
		_ = runNetsh("interface", "ipv6", "delete", "address", "interface="+c.activeAdapter, "address=fdfe:dcba:9876::1", "store=active")
		c.ipv6Guarded = false
	}
	if c.activeAdapter != "" && c.activeIP != "" {
		_ = runNetsh("interface", "ipv4", "delete", "address", "name="+c.activeAdapter, "addr="+c.activeIP)
		c.activeAdapter = ""
		c.activeIP = ""
	}
	winnet.FlushWindowsDNSCache()
}

func (c *windowsTunConfigurator) waitForAdapterGone(adapterName string, timeout time.Duration) {
	if adapterName == "" {
		adapterName = tunAdapterName
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		list, err := c.adapters.ListAdapters()
		if err != nil {
			return
		}
		found := false
		for i := range list {
			if strings.EqualFold(list[i].Name, adapterName) {
				found = true
				break
			}
		}
		if !found {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func runNetsh(args ...string) error {
	return runHiddenCmd("netsh.exe", args...)
}

func runHiddenCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %v (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
