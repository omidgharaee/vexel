//go:build windows

package xraycore

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/winnet"
)

const (
	tunAdapterName  = "Vexel-VPN"
	tunIPv4Addr     = "172.20.0.1"
	tunIPv4Mask     = "255.255.255.0"
	tunIPv6Addr     = "fdfe:dcba:9876::1/64"
	tunDNSServer    = "1.1.1.1"
	tunDNSSecondary = "8.8.8.8"
	tunNRPTComment  = "Vexel-TUN-DNS"
)

type windowsTunConfigurator struct {
	adapters      *winnet.WindowsAdapterDiscovery
	sessionRoutes *winnet.WindowsSessionRouteTable
	installed     []domain.SessionRoute
	directAdapter *domain.NetworkAdapter
	activeAdapter string
	activeIP      string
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
		if p == tunIPv4Addr || strings.HasPrefix(p, "172.20.") {
			assignedIP = p
			break
		}
	}
	if assignedIP == "" {
		var lastNetshErr error
		for octet := 0; octet <= 50; octet++ {
			candidate := fmt.Sprintf("172.20.%d.1", octet)
			err := runNetsh("interface", "ipv4", "set", "address", "name="+adapterName, "source=static", "address="+candidate, "mask="+tunIPv4Mask, "store=active")
			if err == nil {
				assignedIP = candidate
				lastNetshErr = nil
				break
			}
			lastNetshErr = err
			if !strings.Contains(strings.ToLower(err.Error()), "already exists") {
				break
			}
		}
		if lastNetshErr != nil {
			return fmt.Errorf("failed to assign IP to %s: %w", adapterName, lastNetshErr)
		}
	}
	// Align Windows interface MTU with gVisor's 1500 MTU (Wintun defaults to 65535) and prefer TUN metric.
	_ = runNetsh("interface", "ipv4", "set", "subinterface", adapterName, "mtu=1500", "store=active")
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

	c.Cleanup()
	if directAdapter != nil {
		cp := *directAdapter
		c.directAdapter = &cp
	}
	c.activeAdapter = adapterName
	c.activeIP = assignedIP
	for _, r := range routes {
		if err := c.sessionRoutes.AddIPv4Route(r); err != nil {
			c.Cleanup()
			return err
		}
		c.installed = append(c.installed, r)
	}
	// Prevent Windows SMHNR from racing DNS queries against the physical ISP DNS (which poisons
	// Instagram/X with ISP sinkhole IPs) while keeping AD/Direct/server domains on physical DNS.
	if err := c.applyTunNRPT(directAdapter, directDomains, ad); err == nil {
		c.nrptApplied = true
	}
	// Capture all global IPv6 traffic onto Vexel-VPN (where closableTunHandler drops it when
	// blockIPv6 is enabled, or tunnels it cleanly) so IPv6 never leaks over the physical NIC.
	if blockIPv6 {
		_ = runNetsh("interface", "ipv6", "set", "address", "interface="+adapterName, "address="+tunIPv6Addr, "store=active")
		_ = runNetsh("interface", "ipv6", "set", "interface", adapterName, "metric=1", "store=active")
		_ = runNetsh("interface", "ipv6", "add", "route", "::/1", adapterName, "metric=1", "store=active")
		_ = runNetsh("interface", "ipv6", "add", "route", "8000::/1", adapterName, "metric=1", "store=active")
		c.ipv6Guarded = true
	}
	_ = runHiddenCmd("ipconfig.exe", "/flushdns")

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
	if c == nil || c.directAdapter == nil {
		return nil
	}
	cp := *c.directAdapter
	return &cp
}

// EnsureServerDNSBypass adds a specific direct-DNS NRPT exception for a newly swapped proxy hostname.
func (c *windowsTunConfigurator) EnsureServerDNSBypass(host string) {
	if c == nil || !c.nrptApplied || c.directAdapter == nil {
		return
	}
	d := sanitizeNRPTDomain(host)
	if d == "" {
		return
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return
	}
	directDNS := collectDirectDNSv4(c.directAdapter, domain.ActiveDirectoryInfo{})
	if len(directDNS) == 0 {
		return
	}
	srvList := quotePowerShellList(directDNS)
	script := fmt.Sprintf(
		`Add-DnsClientNrptRule -Namespace '%s' -NameServers @(%s) -Comment '%s' -ErrorAction SilentlyContinue | Out-Null;`,
		d, srvList, tunNRPTComment,
	)
	_ = runHiddenPowerShell(script)
}

func (c *windowsTunConfigurator) applyTunNRPT(directAdapter *domain.NetworkAdapter, directDomains []string, ad domain.ActiveDirectoryInfo) error {
	var b strings.Builder
	fmt.Fprintf(&b, `Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; `, tunNRPTComment)
	// Catch-all "." routes all general internet DNS strictly to TUN DNS (1.1.1.1 / 8.8.8.8 -> Xray dns-out).
	fmt.Fprintf(&b, `Add-DnsClientNrptRule -Namespace '.' -NameServers @('%s','%s') -Comment '%s' -ErrorAction Stop | Out-Null; `, tunDNSServer, tunDNSSecondary, tunNRPTComment)

	directDNS := collectDirectDNSv4(directAdapter, ad)
	if len(directDNS) > 0 {
		srvList := quotePowerShellList(directDNS)
		seen := make(map[string]struct{})
		addBypass := func(raw string) {
			d := sanitizeNRPTDomain(raw)
			if d == "" {
				return
			}
			if _, err := netip.ParseAddr(d); err == nil {
				return
			}
			for _, ns := range []string{"." + d, d} {
				if _, dup := seen[ns]; dup {
					continue
				}
				seen[ns] = struct{}{}
				fmt.Fprintf(&b, `Add-DnsClientNrptRule -Namespace '%s' -NameServers @(%s) -Comment '%s' -ErrorAction SilentlyContinue | Out-Null; `, ns, srvList, tunNRPTComment)
			}
		}
		if ad.Joined && ad.DomainName != "" {
			addBypass(ad.DomainName)
		}
		for _, dom := range directDomains {
			addBypass(dom)
		}
	}
	return runHiddenPowerShell(b.String())
}

func (c *windowsTunConfigurator) removeTunNRPT() {
	script := fmt.Sprintf(
		`Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue`,
		tunNRPTComment,
	)
	_ = runHiddenPowerShell(script)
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

func sanitizeNRPTDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" || strings.ContainsAny(d, "'\"`;$|&\r\n\t ") {
		return ""
	}
	return d
}

func quotePowerShellList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = "'" + s + "'"
	}
	return strings.Join(quoted, ",")
}

func runHiddenPowerShell(script string) error {
	return runHiddenCmd("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
}

// EnsureServerRoutes installs /32 direct-adapter bypass routes for newly active proxy server IPs
// during hot-swap so encrypted upstream traffic never loops into Wintun.
func (c *windowsTunConfigurator) EnsureServerRoutes(serverIPs []netip.Addr) {
	if c == nil || c.sessionRoutes == nil || c.directAdapter == nil || !c.directAdapter.IsUp {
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
	_ = runHiddenCmd("ipconfig.exe", "/flushdns")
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
