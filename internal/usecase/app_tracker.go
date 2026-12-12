package usecase

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

// AppDiscoveredRoute represents a live remote IP discovered from a matched app's process tree.
type AppDiscoveredRoute struct {
	AppID  string
	IP     netip.Addr
	Action domain.RuleAction
}

type appMemory struct {
	domains map[string]struct{}
	ips     map[string]struct{}
}

// AppTracker inspects OS process trees (including all child processes) and maps
// proxy and system-wide TCP connections back to applications, domains, and IPs.
type AppTracker struct {
	inspector ports.ProcessInspector

	mu        sync.RWMutex
	history   map[string]*appMemory // keyed by AppRule.ID
	ptrCache  map[string]string     // remoteIP -> reverse-DNS hostname
	ptrInFlight map[string]struct{}

	snapMu    sync.RWMutex
	procs     []domain.ProcessInfo
	conns     []domain.TCPConnectionInfo
	snappedAt time.Time
}

// NewAppTracker creates a new AppTracker backed by ports.ProcessInspector.
func NewAppTracker(inspector ports.ProcessInspector) *AppTracker {
	return &AppTracker{
		inspector:   inspector,
		history:     make(map[string]*appMemory),
		ptrCache:    make(map[string]string),
		ptrInFlight: make(map[string]struct{}),
	}
}

// ListRunningApps returns a clean, deduplicated list of currently running applications for the GUI picker.
func (t *AppTracker) ListRunningApps() ([]domain.RunningApp, error) {
	procs, conns, err := t.snapshot(true)
	if err != nil {
		return nil, err
	}

	connsByPID := make(map[uint32]int, len(conns))
	for _, c := range conns {
		if isExternalRemoteIP(c.RemoteIP) {
			connsByPID[c.PID]++
		}
	}

	grouped := make(map[string]*domain.RunningApp)
	for _, p := range procs {
		nameLower := strings.ToLower(strings.TrimSpace(p.ExeName))
		if nameLower == "" || isIgnoredSystemProcess(nameLower) {
			continue
		}
		item, ok := grouped[nameLower]
		if !ok {
			item = &domain.RunningApp{
				ExeName: p.ExeName,
				ExePath: p.ExePath,
			}
			grouped[nameLower] = item
		}
		item.ProcessCount++
		item.ActiveConns += connsByPID[p.PID]
		if item.ExePath == "" && p.ExePath != "" {
			item.ExePath = p.ExePath
		}
	}

	out := make([]domain.RunningApp, 0, len(grouped))
	for _, item := range grouped {
		out = append(out, *item)
	}

	sort.Slice(out, func(i, j int) bool {
		if (out[i].ActiveConns > 0) != (out[j].ActiveConns > 0) {
			return out[i].ActiveConns > 0
		}
		if (out[i].ExePath != "") != (out[j].ExePath != "") {
			return out[i].ExePath != ""
		}
		return strings.ToLower(out[i].ExeName) < strings.ToLower(out[j].ExeName)
	})
	return out, nil
}

// ListSystemConnections returns all active external IPv4 TCP connections across the entire OS,
// enriched with owning process name/path and cached reverse-DNS hostnames.
func (t *AppTracker) ListSystemConnections() ([]domain.SystemConnection, error) {
	procs, conns, err := t.snapshot(true)
	if err != nil {
		return nil, err
	}

	byPID := make(map[uint32]domain.ProcessInfo, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	seen := make(map[string]struct{})
	out := make([]domain.SystemConnection, 0, len(conns))

	for _, c := range conns {
		if !isExternalRemoteIP(c.RemoteIP) {
			continue
		}
		proc := byPID[c.PID]
		exeName := proc.ExeName
		if exeName == "" {
			exeName = "System"
		}
		if strings.EqualFold(exeName, "Vexel.exe") || strings.EqualFold(exeName, "NetPrism.exe") || strings.EqualFold(exeName, "TunnelRouter.exe") {
			continue
		}

		dedupKey := fmt.Sprintf("%d|%s|%d", c.PID, c.RemoteIP, c.RemotePort)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		t.mu.Lock()
		dom, hasPTR := t.ptrCache[c.RemoteIP]
		if !hasPTR {
			if _, pending := t.ptrInFlight[c.RemoteIP]; !pending {
				t.ptrInFlight[c.RemoteIP] = struct{}{}
				go t.lookupPTRAsync("", c.RemoteIP)
			}
		}
		t.mu.Unlock()

		out = append(out, domain.SystemConnection{
			PID:        c.PID,
			ExeName:    exeName,
			ExePath:    proc.ExePath,
			RemoteIP:   c.RemoteIP,
			RemotePort: c.RemotePort,
			Domain:     dom,
			State:      tcpStateName(c.State),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].ExeName, out[j].ExeName) {
			return strings.ToLower(out[i].ExeName) < strings.ToLower(out[j].ExeName)
		}
		if out[i].RemoteIP != out[j].RemoteIP {
			return out[i].RemoteIP < out[j].RemoteIP
		}
		return out[i].RemotePort < out[j].RemotePort
	})

	return out, nil
}

func tcpStateName(state uint32) string {
	switch state {
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	default:
		return "OTHER"
	}
}

// IdentifyClientApp resolves a local proxy client's address (e.g. 127.0.0.1:54321) to its
// owning process and walks its ancestor chain to match an enabled AppRule (including child processes).
func (t *AppTracker) IdentifyClientApp(clientAddr string, appRules []domain.AppRule) (*domain.AppRule, string) {
	if t.inspector == nil || clientAddr == "" {
		return nil, ""
	}
	hostStr, portStr, err := net.SplitHostPort(clientAddr)
	if err != nil {
		return nil, ""
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, ""
	}
	localPort := uint16(portNum)

	// Refresh TCP table directly for accurate ephemeral socket ownership.
	procs, conns, err := t.snapshot(true)
	if err != nil {
		return nil, ""
	}

	var ownerPID uint32
	for _, c := range conns {
		if c.LocalPort == localPort && (c.LocalIP == hostStr || c.LocalIP == "127.0.0.1" || hostStr == "::1") {
			ownerPID = c.PID
			break
		}
	}
	if ownerPID == 0 {
		return nil, ""
	}

	byPID := make(map[uint32]domain.ProcessInfo, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	leaf, ok := byPID[ownerPID]
	if !ok {
		return nil, ""
	}

	// Walk up the process tree: leaf -> parent -> grandparent ...
	visited := make(map[uint32]struct{})
	curr := leaf
	for depth := 0; depth < 16; depth++ {
		if _, seen := visited[curr.PID]; seen {
			break
		}
		visited[curr.PID] = struct{}{}

		for i := range appRules {
			r := &appRules[i]
			if !r.Enabled {
				continue
			}
			if depth > 0 && !r.IncludeChildren {
				continue
			}
			if matchesProcess(curr, *r) {
				cp := *r
				if depth == 0 {
					return &cp, leaf.ExeName
				}
				return &cp, leaf.ExeName + " <- " + curr.ExeName
			}
		}

		parent, hasParent := byPID[curr.ParentPID]
		if !hasParent || parent.PID == curr.PID || parent.PID == 0 {
			break
		}
		curr = parent
	}

	return nil, leaf.ExeName
}

// RecordObservedTarget stores a domain and/or IP called by an AppRule (or its child processes).
func (t *AppTracker) RecordObservedTarget(appID string, host string, resolvedIP string) {
	if appID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	mem := t.ensureMemoryLocked(appID)
	if host != "" {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
			if isExternalRemoteIP(ip.String()) {
				addCapped(mem.ips, ip.String(), 60)
			}
		} else {
			addCapped(mem.domains, strings.ToLower(strings.TrimSuffix(host, ".")), 60)
		}
	}
	if resolvedIP != "" && isExternalRemoteIP(resolvedIP) {
		addCapped(mem.ips, resolvedIP, 60)
	}
}

// ForgetApp cleans up memory history when an AppRule is deleted.
func (t *AppTracker) ForgetApp(appID string) {
	t.mu.Lock()
	delete(t.history, appID)
	t.mu.Unlock()
}

// ScanAppRules resolves the full process tree (root + all descendants) for every AppRule,
// inspects live TCP connections across the entire tree, and returns both UI statuses and
// discovered remote IPs for Transparent Session Mode.
func (t *AppTracker) ScanAppRules(appRules []domain.AppRule, forceRefresh bool) ([]domain.AppRuntimeStatus, []AppDiscoveredRoute) {
	if len(appRules) == 0 {
		return []domain.AppRuntimeStatus{}, nil
	}

	procs, conns, err := t.snapshot(forceRefresh)
	if err != nil {
		// Fall back to empty runtime status if inspector unavailable.
		statuses := make([]domain.AppRuntimeStatus, len(appRules))
		for i, r := range appRules {
			statuses[i] = domain.AppRuntimeStatus{AppRule: r}
		}
		return statuses, nil
	}

	// Build parent -> children graph for full process-tree BFS.
	byPID := make(map[uint32]domain.ProcessInfo, len(procs))
	children := make(map[uint32][]uint32, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
		if p.ParentPID != 0 && p.ParentPID != p.PID {
			children[p.ParentPID] = append(children[p.ParentPID], p.PID)
		}
	}

	connsByPID := make(map[uint32][]domain.TCPConnectionInfo)
	for _, c := range conns {
		if isExternalRemoteIP(c.RemoteIP) {
			connsByPID[c.PID] = append(connsByPID[c.PID], c)
		}
	}

	statuses := make([]domain.AppRuntimeStatus, 0, len(appRules))
	var discoveredRoutes []AppDiscoveredRoute
	routeDedup := make(map[string]struct{})

	for _, rule := range appRules {
		matchedPIDs := make(map[uint32]struct{})
		queue := make([]uint32, 0, 8)
		rootPIDs := make(map[uint32]struct{})

		for _, p := range procs {
			if matchesProcess(p, rule) {
				matchedPIDs[p.PID] = struct{}{}
				rootPIDs[p.PID] = struct{}{}
				queue = append(queue, p.PID)
			}
		}

		childNamesSet := make(map[string]struct{})
		if rule.IncludeChildren {
			for len(queue) > 0 {
				currPID := queue[0]
				queue = queue[1:]
				for _, childPID := range children[currPID] {
					if _, seen := matchedPIDs[childPID]; seen {
						continue
					}
					matchedPIDs[childPID] = struct{}{}
					queue = append(queue, childPID)
					if cp, ok := byPID[childPID]; ok {
						if !strings.EqualFold(cp.ExeName, rule.ExeName) {
							childNamesSet[cp.ExeName] = struct{}{}
						}
					}
				}
			}
		}

		activeConns := 0
		var newIPs []string
		for pid := range matchedPIDs {
			for _, c := range connsByPID[pid] {
				activeConns++
				newIPs = append(newIPs, c.RemoteIP)
			}
		}

		// Persist discovered IPs & asynchronously reverse-lookup PTR domains for non-proxy apps.
		t.mu.Lock()
		mem := t.ensureMemoryLocked(rule.ID)
		for _, ipStr := range newIPs {
			addCapped(mem.ips, ipStr, 60)
			if ptr, ok := t.ptrCache[ipStr]; ok && ptr != "" {
				addCapped(mem.domains, ptr, 60)
			} else if _, pending := t.ptrInFlight[ipStr]; !pending {
				t.ptrInFlight[ipStr] = struct{}{}
				go t.lookupPTRAsync(rule.ID, ipStr)
			}
		}

		domains := sortedKeys(mem.domains)
		ips := sortedKeys(mem.ips)
		t.mu.Unlock()

		childNames := sortedKeys(childNamesSet)

		statuses = append(statuses, domain.AppRuntimeStatus{
			AppRule:           rule,
			Running:           len(matchedPIDs) > 0,
			MatchedPIDsCount:  len(matchedPIDs),
			ChildProcesses:    childNames,
			DiscoveredDomains: domains,
			DiscoveredIPs:     ips,
			ActiveConns:       activeConns,
		})

		if rule.Enabled && (rule.Action == domain.ActionDirect || rule.Action == domain.ActionTunnel) {
			for _, ipStr := range ips {
				if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() {
					dk := rule.ID + "|" + ipStr
					if _, dup := routeDedup[dk]; !dup {
						routeDedup[dk] = struct{}{}
						discoveredRoutes = append(discoveredRoutes, AppDiscoveredRoute{
							AppID:  rule.ID,
							IP:     addr,
							Action: rule.Action,
						})
					}
				}
			}
		}
	}

	return statuses, discoveredRoutes
}

func (t *AppTracker) lookupPTRAsync(appID, ipStr string) {
	defer recoverPanic("ptr-lookup")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ipStr)
	resolved := ""
	if err == nil && len(names) > 0 {
		resolved = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(names[0]), "."))
	}

	t.mu.Lock()
	delete(t.ptrInFlight, ipStr)
	t.ptrCache[ipStr] = resolved
	if resolved != "" {
		if appID != "" {
			if mem, ok := t.history[appID]; ok {
				addCapped(mem.domains, resolved, 60)
			}
		}
		// Also propagate the resolved domain to any other AppRule that observed this IP.
		for _, mem := range t.history {
			if _, hasIP := mem.ips[ipStr]; hasIP {
				addCapped(mem.domains, resolved, 60)
			}
		}
	}
	t.mu.Unlock()
}

func (t *AppTracker) snapshot(force bool) ([]domain.ProcessInfo, []domain.TCPConnectionInfo, error) {
	if t.inspector == nil {
		return nil, nil, nil
	}

	if !force {
		t.snapMu.RLock()
		if time.Since(t.snappedAt) < 1200*time.Millisecond && len(t.procs) > 0 {
			procs := append([]domain.ProcessInfo(nil), t.procs...)
			conns := append([]domain.TCPConnectionInfo(nil), t.conns...)
			t.snapMu.RUnlock()
			return procs, conns, nil
		}
		t.snapMu.RUnlock()
	}

	procs, err := t.inspector.ListProcesses()
	if err != nil {
		return nil, nil, err
	}
	conns, err := t.inspector.ListTCPConnections()
	if err != nil {
		return procs, nil, err
	}

	t.snapMu.Lock()
	t.procs = procs
	t.conns = conns
	t.snappedAt = time.Now()
	t.snapMu.Unlock()
	return procs, conns, nil
}

func (t *AppTracker) ensureMemoryLocked(appID string) *appMemory {
	mem, ok := t.history[appID]
	if !ok {
		mem = &appMemory{
			domains: make(map[string]struct{}),
			ips:     make(map[string]struct{}),
		}
		t.history[appID] = mem
	}
	return mem
}

func matchesProcess(proc domain.ProcessInfo, rule domain.AppRule) bool {
	if rule.ExePath != "" && proc.ExePath != "" {
		return strings.EqualFold(proc.ExePath, rule.ExePath)
	}
	return strings.EqualFold(proc.ExeName, rule.ExeName)
}

func isExternalRemoteIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return false
	}
	return true
}

func isIgnoredSystemProcess(nameLower string) bool {
	switch nameLower {
	case "[system process]", "system", "registry", "idle", "memory compression",
		"smss.exe", "csrss.exe", "wininit.exe", "services.exe", "winlogon.exe",
		"fontdrvhost.exe", "dwm.exe", "conhost.exe", "sihost.exe", "ctfmon.exe",
		"vexel.exe", "netprism.exe", "tunnelrouter.exe":
		return true
	default:
		return false
	}
}

func addCapped(m map[string]struct{}, val string, max int) {
	if val == "" {
		return
	}
	if _, exists := m[val]; exists {
		return
	}
	if len(m) >= max {
		return
	}
	m[val] = struct{}{}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
