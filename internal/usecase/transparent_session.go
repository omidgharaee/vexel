package usecase

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

// TransparentSession manages non-persistent in-memory OS routes active ONLY while the app runs.
// It enables proxy-unaware apps (e.g. SSMS, RDP, SSH, games) to reach target IPs directly without changing addresses,
// and removes every injected route immediately when disabled or on application exit.
type TransparentSession struct {
	opMu       sync.Mutex // serializes Sync/RevertAll operations while keeping snapshot() non-blocking
	mu         sync.RWMutex
	table      ports.SessionRouteTable
	sessionDNS ports.SessionDNSManager
	localDNS   ports.LocalDNSServer
	resolver   ports.HostResolver
	ifResolver ports.InterfaceResolver
	priv       ports.PrivilegeManager
	helper     ports.HelperServiceManager

	installed        map[string]domain.SessionRoute
	viaHelper        bool
	remoteNamespaces []string
	warning          string
}

// NewTransparentSession constructs a TransparentSession manager.
func NewTransparentSession(
	table ports.SessionRouteTable,
	sessionDNS ports.SessionDNSManager,
	localDNS ports.LocalDNSServer,
	resolver ports.HostResolver,
	ifResolver ports.InterfaceResolver,
	priv ports.PrivilegeManager,
) *TransparentSession {
	return &TransparentSession{
		table:      table,
		sessionDNS: sessionDNS,
		localDNS:   localDNS,
		resolver:   resolver,
		ifResolver: ifResolver,
		priv:       priv,
		installed:  make(map[string]domain.SessionRoute),
	}
}

// SetHelperService wires the optional Windows Helper Service (LocalSystem) for non-admin routing.
func (t *TransparentSession) SetHelperService(helper ports.HelperServiceManager) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.helper = helper
}

// IsAdmin returns whether the process holds elevated privileges for session routes.
func (t *TransparentSession) IsAdmin() bool {
	return t.priv != nil && t.priv.IsAdmin()
}

// CanManageRoutes returns true when Windows-level routing is supported via Admin OR running VexelService.
func (t *TransparentSession) CanManageRoutes() bool {
	if t.IsAdmin() {
		return true
	}
	t.mu.RLock()
	h := t.helper
	t.mu.RUnlock()
	return h != nil && h.IsHelperAvailable()
}

// Sync reconciles enabled IP/CIDR/Domain rules into non-persistent OS routes.
func (t *TransparentSession) Sync(
	ctx context.Context,
	rules []domain.Rule,
	appRoutes []AppDiscoveredRoute,
	tunnel *domain.NetworkAdapter,
	direct *domain.NetworkAdapter,
	directDNS string,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) error {
	t.opMu.Lock()
	defer t.opMu.Unlock()

	t.mu.RLock()
	h := t.helper
	t.mu.RUnlock()
	useHelper := !t.IsAdmin() && h != nil && h.IsHelperAvailable()

	if t.table == nil && !useHelper {
		return nil
	}
	if !t.IsAdmin() && !useHelper {
		t.setWarning("winroute.warn_need_admin")
		return domain.ErrNotAdmin
	}

	desired := make(map[string]domain.SessionRoute)
	var warnings []string
	var routeErr error

	var directNRPTDomains []string
	var adDomainForNRPT string
	staticDNSRecords := make(map[string]netip.Addr)

	// 1. Optional 1-click Local/LAN + Active Directory Bypass:
	//    - Inject RFC 1918 LAN subnets via Direct adapter
	//    - Inject /32 routes for Domain Controller & internal AD/Direct DNS servers
	if bypassLocal && direct != nil && direct.IsUp {
		if gw, ok := direct.PrimaryGateway(); ok {
			for _, p := range domain.LocalLANPrefixes() {
				sr := domain.SessionRoute{
					InterfaceIndex: direct.Index,
					InterfaceLUID:  direct.LUID,
					InterfaceName:  direct.Name,
					Destination:    p.Masked(),
					NextHop:        gw,
					Metric:         2,
				}
				desired[sr.Key()] = sr
			}

			if ad.DCAddress != "" {
				if dcIP, err := netip.ParseAddr(ad.DCAddress); err == nil && dcIP.Is4() {
					sr := domain.SessionRoute{
						InterfaceIndex: direct.Index,
						InterfaceLUID:  direct.LUID,
						InterfaceName:  direct.Name,
						Destination:    netip.PrefixFrom(dcIP, 32),
						NextHop:        gw,
						Metric:         1,
					}
					desired[sr.Key()] = sr
				}
			}

			for _, dnsIPStr := range ad.DNSServers {
				if dnsIP, err := netip.ParseAddr(dnsIPStr); err == nil && dnsIP.Is4() {
					sr := domain.SessionRoute{
						InterfaceIndex: direct.Index,
						InterfaceLUID:  direct.LUID,
						InterfaceName:  direct.Name,
						Destination:    netip.PrefixFrom(dnsIP, 32),
						NextHop:        gw,
						Metric:         1,
					}
					desired[sr.Key()] = sr
				}
			}
		}

		if ad.Joined && ad.DomainName != "" {
			adDomainForNRPT = ad.DomainName
		}
	}

	// 2. App-rule discovered remote IPs (from full process trees of configured apps).
	for _, ar := range appRoutes {
		if !ar.IP.IsValid() || !ar.IP.Is4() {
			continue
		}
		var adapter *domain.NetworkAdapter
		var nextHop netip.Addr
		switch ar.Action {
		case domain.ActionDirect:
			if direct == nil || !direct.IsUp {
				continue
			}
			gw, ok := direct.PrimaryGateway()
			if !ok {
				continue
			}
			adapter = direct
			nextHop = gw
		case domain.ActionTunnel:
			if tunnel == nil || !tunnel.IsUp {
				continue
			}
			adapter = tunnel
			if gw, ok := tunnel.PrimaryGateway(); ok {
				nextHop = gw
			} else {
				nextHop = netip.AddrFrom4([4]byte{})
			}
		default:
			continue
		}
		sr := domain.SessionRoute{
			InterfaceIndex: adapter.Index,
			InterfaceLUID:  adapter.LUID,
			InterfaceName:  adapter.Name,
			Destination:    netip.PrefixFrom(ar.IP, 32),
			NextHop:        nextHop,
			Metric:         1,
		}
		desired[sr.Key()] = sr
	}

	// 3. Explicit user rules (collect Direct & CustomIP domains for in-memory Local DNS + NRPT).
	for _, r := range rules {
		if !r.Enabled || r.Action == domain.ActionBlock {
			continue
		}

		if r.TargetKind == domain.TargetDomain {
			if r.CustomIP != "" {
				if ip, err := netip.ParseAddr(r.CustomIP); err == nil && ip.Is4() {
					staticDNSRecords[r.Target] = ip
					directNRPTDomains = append(directNRPTDomains, r.Target)
				}
			} else if r.Action == domain.ActionDirect {
				directNRPTDomains = append(directNRPTDomains, r.Target)
				// Skip blocking DNS resolution for bare TLD suffixes (e.g. ".ir" -> "ir") which have no A records.
				if !strings.Contains(r.Target, ".") {
					continue
				}
			}
		}

		var prefixes []netip.Prefix
		if r.TargetKind == domain.TargetCountry {
			prefixes = countryPrefixes(r, rules)
			if len(prefixes) == 0 {
				continue
			}
		} else {
			prefixes = t.resolvePrefixes(ctx, r, direct, directDNS)
		}
		if len(prefixes) == 0 {
			if r.Action == domain.ActionDirect && r.TargetKind == domain.TargetDomain {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("Failed to resolve %s to IPv4 (set a static Custom IP for internal hosts)", r.Target))
			continue
		}

		var adapter *domain.NetworkAdapter
		var nextHop netip.Addr

		switch r.Action {
		case domain.ActionDirect:
			if direct == nil || !direct.IsUp {
				warnings = append(warnings, fmt.Sprintf("Direct adapter unavailable for %s", r.Target))
			} else if gw, ok := direct.PrimaryGateway(); !ok {
				warnings = append(warnings, fmt.Sprintf("Direct adapter (%s) has no default gateway", direct.Name))
			} else {
				adapter = direct
				nextHop = gw
			}

		case domain.ActionTunnel:
			if tunnel == nil || !tunnel.IsUp {
				warnings = append(warnings, fmt.Sprintf("Tunnel adapter unavailable for %s", r.Target))
				break
			}
			adapter = tunnel
			if gw, ok := tunnel.PrimaryGateway(); ok {
				nextHop = gw
			} else {
				// On-link TUN interface (e.g. happ-xray, WireGuard, sing-box).
				nextHop = netip.AddrFrom4([4]byte{})
			}
		}
		if adapter == nil {
			if r.TargetKind == domain.TargetCountry {
				routeErr = fmt.Errorf("%s (%s): %w", r.Target, r.Action, domain.ErrAdapterUnavailable)
			}
			continue
		}

		for _, p := range prefixes {
			sr := domain.SessionRoute{
				InterfaceIndex: adapter.Index,
				InterfaceLUID:  adapter.LUID,
				InterfaceName:  adapter.Name,
				Destination:    p.Masked(),
				NextHop:        nextHop,
				Metric:         1,
			}
			desired[sr.Key()] = sr
		}
	}

	// Start/update in-memory Local DNS responder (e.g. 127.0.0.53:53) for user Direct & CustomIP domains.
	// This avoids touching the Windows hosts file completely (zero antivirus Access Denied errors!).
	var dnsServersForDirect []string
	if len(directNRPTDomains) > 0 {
		if t.localDNS != nil {
			directCopy := direct
			fallback := func(lookupCtx context.Context, qname string) ([]netip.Addr, error) {
				if t.ifResolver != nil && directCopy != nil && directCopy.IsUp {
					if addrs, err := t.ifResolver.ResolveIPv4ViaAdapter(lookupCtx, qname, *directCopy, directDNS); err == nil && len(addrs) > 0 {
						return addrs, nil
					}
				}
				if t.resolver != nil {
					return t.resolver.ResolveIPv4(lookupCtx, qname)
				}
				return nil, fmt.Errorf("no direct DNS resolver available")
			}

			if setter, ok := t.localDNS.(interface{ SetUpstreamServers([]string) }); ok {
				var upstreams []string
				if directCopy != nil {
					upstreams = append(upstreams, directCopy.DNSServers...)
				}
				if len(upstreams) == 0 {
					upstreams = append(upstreams, ad.DNSServers...)
				}
				setter.SetUpstreamServers(upstreams)
			}
			localIP, err := t.localDNS.EnsureRunning(staticDNSRecords, fallback)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("Local DNS startup error: %v", err))
				dnsServersForDirect = ad.DNSServers
			} else {
				dnsServersForDirect = []string{localIP}
			}
		} else {
			dnsServersForDirect = ad.DNSServers
		}
	} else if t.localDNS != nil {
		_ = t.localDNS.Stop()
	}

	// Non-admin path: delegate OS route table + NRPT DNS updates to the LocalSystem VexelService over IPC.
	if useHelper {
		routeList := make([]domain.SessionRoute, 0, len(desired))
		for _, sr := range desired {
			routeList = append(routeList, sr)
		}
		installedList, activeNS, svcWarnings, err := h.SyncTransparent(ctx, routeList, adDomainForNRPT, ad.DNSServers, directNRPTDomains, dnsServersForDirect)
		if err != nil {
			t.setWarning(err.Error())
			return err
		}
		warnings = append(warnings, svcWarnings...)
		t.mu.Lock()
		nextInstalled := make(map[string]domain.SessionRoute, len(installedList))
		for _, sr := range installedList {
			nextInstalled[sr.Key()] = sr
		}
		t.installed = nextInstalled
		t.viaHelper = true
		t.remoteNamespaces = activeNS
		t.warning = strings.Join(warnings, " | ")
		t.mu.Unlock()
		// The service can return HTTP success with a partial route table.
		// DNS warnings alone do not mean that IP routes failed.
		if !maps.Equal(desired, nextInstalled) {
			return fmt.Errorf("VexelService did not apply all requested routes (requested %d, installed %d)", len(desired), len(nextInstalled))
		}
		return routeErr
	}

	// Elevated (Admin) path: apply NRPT and IPv4 routes directly in-process.
	if t.sessionDNS != nil {
		if adDomainForNRPT != "" && len(ad.DNSServers) > 0 {
			if err := t.sessionDNS.ApplyADDomain(adDomainForNRPT, ad.DNSServers); err != nil {
				warnings = append(warnings, fmt.Sprintf("NRPT AD rule error (%s): %v", adDomainForNRPT, err))
			}
		} else {
			_ = t.sessionDNS.ApplyADDomain("", nil)
		}
		if len(directNRPTDomains) > 0 && len(dnsServersForDirect) > 0 {
			if err := t.sessionDNS.ApplyDirectDomains(directNRPTDomains, dnsServersForDirect); err != nil {
				warnings = append(warnings, fmt.Sprintf("NRPT Direct DNS rule error: %v", err))
			}
		} else {
			_ = t.sessionDNS.ApplyDirectDomains(nil, nil)
		}
	}

	// Snapshot current installed routes, run OS route syscalls OUTSIDE t.mu so snapshot() never blocks.
	t.mu.RLock()
	curInstalled := make(map[string]domain.SessionRoute, len(t.installed))
	for k, v := range t.installed {
		curInstalled[k] = v
	}
	t.mu.RUnlock()

	for key, old := range curInstalled {
		if next, keep := desired[key]; !keep || next.InterfaceIndex != old.InterfaceIndex {
			if err := t.table.DeleteIPv4Route(old); err != nil {
				warnings = append(warnings, fmt.Sprintf("Failed to remove route %s: %v", old.Destination, err))
				if routeErr == nil {
					routeErr = fmt.Errorf("remove route %s: %w", old.Destination, err)
				}
			} else {
				delete(curInstalled, key)
			}
		}
	}

	for key, sr := range desired {
		if curInstalled[key] == sr {
			continue
		}
		if err := t.table.AddIPv4Route(sr); err != nil {
			warnings = append(warnings, fmt.Sprintf("Failed to install route %s: %v", sr.Destination, err))
			if routeErr == nil {
				routeErr = fmt.Errorf("install route %s: %w", sr.Destination, err)
			}
			continue
		}
		curInstalled[key] = sr
	}

	t.mu.Lock()
	t.installed = curInstalled
	t.viaHelper = false
	t.remoteNamespaces = nil
	t.warning = strings.Join(warnings, " | ")
	t.mu.Unlock()
	return routeErr
}

// RevertAll removes every session route and temporary NRPT DNS rule injected during this session.
func (t *TransparentSession) RevertAll() error {
	t.opMu.Lock()
	defer t.opMu.Unlock()

	t.mu.Lock()
	defer t.mu.Unlock()

	var firstErr error

	if t.localDNS != nil {
		_ = t.localDNS.Stop()
	}

	if t.viaHelper || (!t.IsAdmin() && t.helper != nil && t.helper.IsHelperAvailable()) {
		if t.helper != nil {
			if err := t.helper.RevertTransparent(context.Background()); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr == nil {
			t.installed = make(map[string]domain.SessionRoute)
			t.viaHelper = false
			t.remoteNamespaces = nil
			t.warning = ""
		}
		return firstErr
	}

	if t.sessionDNS != nil && t.IsAdmin() {
		if err := t.sessionDNS.Revert(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if t.table == nil || len(t.installed) == 0 {
		t.warning = ""
		return firstErr
	}
	if !t.IsAdmin() {
		return domain.ErrNotAdmin
	}

	for key, sr := range t.installed {
		if err := t.table.DeleteIPv4Route(sr); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		delete(t.installed, key)
	}
	t.warning = ""
	return firstErr
}

// ActiveNRPTNamespaces returns the Active Directory DNS namespaces currently covered by temporary NRPT.
func (t *TransparentSession) ActiveNRPTNamespaces() []string {
	t.mu.RLock()
	viaHelper := t.viaHelper
	remoteNS := append([]string(nil), t.remoteNamespaces...)
	t.mu.RUnlock()
	if viaHelper {
		return remoteNS
	}
	if t.sessionDNS == nil {
		return nil
	}
	return t.sessionDNS.ActiveNamespaces()
}

// snapshot skips copying and sorting large country tables during GUI polling.
func (t *TransparentSession) snapshot(includeRoutes bool) ([]domain.SessionRoute, int, string) {
	t.mu.RLock()
	count, warning := len(t.installed), t.warning
	if !includeRoutes {
		t.mu.RUnlock()
		return nil, count, warning
	}

	out := make([]domain.SessionRoute, 0, count)
	for _, sr := range t.installed {
		out = append(out, sr)
	}
	t.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].Destination.Compare(out[j].Destination) < 0
	})
	return out, count, warning
}

func (t *TransparentSession) resolvePrefixes(
	ctx context.Context,
	r domain.Rule,
	direct *domain.NetworkAdapter,
	directDNS string,
) []netip.Prefix {
	switch r.TargetKind {
	case domain.TargetIP:
		if addr, err := netip.ParseAddr(r.Target); err == nil && addr.Is4() {
			return []netip.Prefix{netip.PrefixFrom(addr, 32)}
		}
	case domain.TargetCIDR:
		if p, err := netip.ParsePrefix(r.Target); err == nil && p.Addr().Is4() {
			return []netip.Prefix{p.Masked()}
		}
	case domain.TargetDomain:
		if r.CustomIP != "" {
			if addr, err := netip.ParseAddr(r.CustomIP); err == nil && addr.Is4() {
				return []netip.Prefix{netip.PrefixFrom(addr, 32)}
			}
		}
		// For Direct domain rules, prefer resolving over the Direct interface's DNS
		// so tunnel DNS / FakeIP doesn't return wrong IPs or NXDOMAIN.
		// Keep lookups tightly bounded so an unreachable DNS while another VPN is active never stalls startup.
		lookupCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()

		if r.Action == domain.ActionDirect && t.ifResolver != nil && direct != nil && direct.IsUp {
			if addrs, err := t.ifResolver.ResolveIPv4ViaAdapter(lookupCtx, r.Target, *direct, directDNS); err == nil && len(addrs) > 0 {
				out := make([]netip.Prefix, 0, len(addrs))
				for _, a := range addrs {
					out = append(out, netip.PrefixFrom(a, 32))
				}
				return out
			}
		}
		if t.resolver != nil {
			if addrs, err := t.resolver.ResolveIPv4(lookupCtx, r.Target); err == nil {
				out := make([]netip.Prefix, 0, len(addrs))
				for _, a := range addrs {
					out = append(out, netip.PrefixFrom(a, 32))
				}
				return out
			}
		}
	}
	return nil
}

func (t *TransparentSession) setWarning(msg string) {
	t.mu.Lock()
	t.warning = msg
	t.mu.Unlock()
}
