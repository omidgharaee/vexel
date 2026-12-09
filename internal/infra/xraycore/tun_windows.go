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
	tunAdapterName = "Vexel-VPN"
	tunIPv4Addr    = "172.20.0.1"
	tunIPv4Mask    = "255.255.255.0"
	tunDNSServer   = "1.1.1.1"
)

type windowsTunConfigurator struct {
	adapters      *winnet.WindowsAdapterDiscovery
	sessionRoutes *winnet.WindowsSessionRouteTable
	installed     []domain.SessionRoute
	directAdapter *domain.NetworkAdapter
	activeAdapter string
	activeIP      string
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
	ad domain.ActiveDirectoryInfo,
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
	_ = runNetsh("interface", "ipv4", "set", "dnsservers", "name="+adapterName, "source=static", "address="+tunDNSServer, "register=none", "validate=no")

	// Set default gateway-free on-link split routes through TUN (0.0.0.0/1 + 128.0.0.0/1)
	// so every non-bypassed public IP enters Xray TUN cleanly.
	var routes []domain.SessionRoute
	onLink := netip.MustParseAddr("0.0.0.0")
	routes = append(routes,
		domain.SessionRoute{
			InterfaceIndex: tunAd.Index,
			InterfaceLUID:  tunAd.LUID,
			InterfaceName:  tunAd.Name,
			Destination:    netip.MustParsePrefix("0.0.0.0/1"),
			NextHop:        onLink,
			Metric:         5,
		},
		domain.SessionRoute{
			InterfaceIndex: tunAd.Index,
			InterfaceLUID:  tunAd.LUID,
			InterfaceName:  tunAd.Name,
			Destination:    netip.MustParsePrefix("128.0.0.0/1"),
			NextHop:        onLink,
			Metric:         5,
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
				if dIP, pErr := netip.ParseAddr(dnsStr); pErr == nil && dIP.Is4() && !dIP.IsLoopback() && !dIP.IsPrivate() {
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
	_ = runHiddenCmd("ipconfig.exe", "/flushdns")
	return nil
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
	if c.sessionRoutes != nil {
		for _, r := range c.installed {
			_ = c.sessionRoutes.DeleteIPv4Route(r)
		}
		c.installed = nil
	}
	c.directAdapter = nil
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
