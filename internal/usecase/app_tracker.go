package usecase

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

const (
	maxPTRCacheEntries = 512
	ptrCacheTTL        = 10 * time.Minute
	maxAppMemoryItems  = 256
	maxConcurrentPTR   = 4
)

type ptrCacheEntry struct {
	name      string
	expiresAt time.Time
}

// AppDiscoveredRoute represents a live remote IP discovered from a matched app's process tree.
type AppDiscoveredRoute struct {
	AppID  string
	IP     netip.Addr
	Action domain.RuleAction
}

type appMemory struct {
	domains map[string]int64
	ips     map[string]int64
}

// AppTracker inspects OS process trees (including all child processes) and maps
// proxy and system-wide TCP connections back to applications, domains, and IPs.
type AppTracker struct {
	inspector ports.ProcessInspector

	mu          sync.RWMutex
	history     map[string]*appMemory // keyed by AppRule.ID
	ptrCache    map[string]ptrCacheEntry
	ptrInFlight map[string]struct{}
	ptrSem      chan struct{}

	snapMu      sync.RWMutex
	snapSF      singleflight.Group
	procs       []domain.ProcessInfo
	procByPID   map[uint32]domain.ProcessInfo
	procsAt     time.Time
	conns       []domain.TCPConnectionInfo
	connsAt     time.Time
	connSF      singleflight.Group
}

// NewAppTracker creates a new AppTracker backed by ports.ProcessInspector.
func NewAppTracker(inspector ports.ProcessInspector) *AppTracker {
	return &AppTracker{
		inspector:   inspector,
		history:     make(map[string]*appMemory),
		ptrCache:    make(map[string]ptrCacheEntry),
		ptrInFlight: make(map[string]struct{}),
		ptrSem:      make(chan struct{}, maxConcurrentPTR),
		procByPID:   make(map[uint32]domain.ProcessInfo),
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
		entry, hasPTR := t.ptrCache[c.RemoteIP]
		dom := ""
		if hasPTR && time.Now().Before(entry.expiresAt) {
			dom = entry.name
		} else {
			if hasPTR {
				delete(t.ptrCache, c.RemoteIP)
			}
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
// Rejects remote LAN client IPs so external machines cannot spoof local AppRules via port collisions.
func (t *AppTracker) IdentifyClientApp(clientAddr string, appRules []domain.AppRule) (*domain.AppRule, string) {
	if t.inspector == nil || clientAddr == "" {
		return nil, ""
	}
	hostStr, portStr, err := net.SplitHostPort(clientAddr)
	if err != nil {
		return nil, ""
	}
	clientIP, ipErr := netip.ParseAddr(strings.Trim(hostStr, "[]"))
	if ipErr != nil || !clientIP.IsLoopback() {
		// Non-loopback client (e.g. CoreAllowLAN remote peer): never attribute to a local process.
		return nil, ""
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, ""
	}
	localPort := uint16(portNum)

	// Use short-TTL singleflight TCP table cache (35ms) and 2.5s cached process map to avoid
	// 60x simultaneous kernel process/socket enumerations on concurrent browser connections.
	conns, err := t.cachedTCPConns()
	if err != nil {
		return nil, ""
	}

	var ownerPID uint32
	for _, c := range conns {
		if c.LocalPort != localPort {
			continue
		}
		if c.LocalIP == hostStr || (clientIP.IsLoopback() && (c.LocalIP == "127.0.0.1" || c.LocalIP == "::1")) {
			ownerPID = c.PID
			if c.State == 5 { // prefer ESTABLISHED over TIME_WAIT/LISTEN
				break
			}
		}
	}
	if ownerPID == 0 {
		return nil, ""
	}

	byPID, err := t.cachedProcessMap(ownerPID)
	if err != nil {
		return nil, ""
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
		now := time.Now()
		for _, ipStr := range newIPs {
			addCapped(mem.ips, ipStr, maxAppMemoryItems)
			if entry, ok := t.ptrCache[ipStr]; ok && now.Before(entry.expiresAt) {
				if entry.name != "" {
					addCapped(mem.domains, entry.name, maxAppMemoryItems)
				}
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
	select {
	case t.ptrSem <- struct{}{}:
		defer func() { <-t.ptrSem }()
	default:
		// Bounded concurrency: drop excess PTR lookups when queue is saturated.
		t.mu.Lock()
		delete(t.ptrInFlight, ipStr)
		t.mu.Unlock()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ipStr)
	resolved := ""
	if err == nil && len(names) > 0 {
		resolved = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(names[0]), "."))
	}

	t.mu.Lock()
	delete(t.ptrInFlight, ipStr)
	now := time.Now()
	if len(t.ptrCache) >= maxPTRCacheEntries {
		for k, v := range t.ptrCache {
			if now.After(v.expiresAt) || len(t.ptrCache) >= maxPTRCacheEntries {
				delete(t.ptrCache, k)
				if len(t.ptrCache) < maxPTRCacheEntries-64 {
					break
				}
			}
		}
	}
	t.ptrCache[ipStr] = ptrCacheEntry{name: resolved, expiresAt: now.Add(ptrCacheTTL)}
	if resolved != "" {
		if appID != "" {
			if mem, ok := t.history[appID]; ok {
				addCapped(mem.domains, resolved, maxAppMemoryItems)
			}
		}
		for _, mem := range t.history {
			if _, hasIP := mem.ips[ipStr]; hasIP {
				addCapped(mem.domains, resolved, maxAppMemoryItems)
			}
		}
	}
	t.mu.Unlock()
}

func (t *AppTracker) cachedTCPConns() ([]domain.TCPConnectionInfo, error) {
	t.snapMu.RLock()
	if time.Since(t.connsAt) < 35*time.Millisecond && t.conns != nil {
		out := t.conns
		t.snapMu.RUnlock()
		return out, nil
	}
	t.snapMu.RUnlock()

	v, err, _ := t.connSF.Do("conns", func() (any, error) {
		conns, err := t.inspector.ListTCPConnections()
		if err != nil {
			return nil, err
		}
		t.snapMu.Lock()
		t.conns = conns
		t.connsAt = time.Now()
		t.snapMu.Unlock()
		return conns, nil
	})
	if err != nil {
		return nil, err
	}
	if res, ok := v.([]domain.TCPConnectionInfo); ok {
		return res, nil
	}
	return nil, nil
}

func (t *AppTracker) cachedProcessMap(wantPID uint32) (map[uint32]domain.ProcessInfo, error) {
	t.snapMu.RLock()
	fresh := time.Since(t.procsAt) < 2500*time.Millisecond && len(t.procByPID) > 0
	_, hasPID := t.procByPID[wantPID]
	snap := t.procByPID
	t.snapMu.RUnlock()
	if fresh && hasPID {
		return snap, nil
	}

	v, err, _ := t.snapSF.Do("procs", func() (any, error) {
		procs, err := t.inspector.ListProcesses()
		if err != nil {
			return snap, err
		}
		byPID := make(map[uint32]domain.ProcessInfo, len(procs))
		for _, p := range procs {
			byPID[p.PID] = p
		}
		t.snapMu.Lock()
		t.procs = procs
		t.procByPID = byPID
		t.procsAt = time.Now()
		t.snapMu.Unlock()
		return byPID, nil
	})
	if err != nil {
		return nil, err
	}
	if res, ok := v.(map[uint32]domain.ProcessInfo); ok {
		return res, nil
	}
	return snap, nil
}

func (t *AppTracker) snapshot(force bool) ([]domain.ProcessInfo, []domain.TCPConnectionInfo, error) {
	if t.inspector == nil {
		return nil, nil, nil
	}

	if !force {
		t.snapMu.RLock()
		if time.Since(t.procsAt) < 1200*time.Millisecond && time.Since(t.connsAt) < 1200*time.Millisecond && len(t.procs) > 0 {
			procs := append([]domain.ProcessInfo(nil), t.procs...)
			conns := append([]domain.TCPConnectionInfo(nil), t.conns...)
			t.snapMu.RUnlock()
			return procs, conns, nil
		}
		t.snapMu.RUnlock()
	}

	type snapResult struct {
		procs []domain.ProcessInfo
		conns []domain.TCPConnectionInfo
	}
	v, err, _ := t.snapSF.Do("full", func() (any, error) {
		procs, err := t.inspector.ListProcesses()
		if err != nil {
			return snapResult{}, err
		}
		conns, err := t.inspector.ListTCPConnections()
		if err != nil {
			return snapResult{procs: procs}, err
		}
		byPID := make(map[uint32]domain.ProcessInfo, len(procs))
		for _, p := range procs {
			byPID[p.PID] = p
		}
		now := time.Now()
		t.snapMu.Lock()
		t.procs = procs
		t.procByPID = byPID
		t.conns = conns
		t.procsAt = now
		t.connsAt = now
		t.snapMu.Unlock()
		return snapResult{procs: procs, conns: conns}, nil
	})
	res, _ := v.(snapResult)
	return res.procs, res.conns, err
}

func (t *AppTracker) ensureMemoryLocked(appID string) *appMemory {
	mem, ok := t.history[appID]
	if !ok {
		mem = &appMemory{
			domains: make(map[string]int64),
			ips:     make(map[string]int64),
		}
		t.history[appID] = mem
	}
	return mem
}

func matchesProcess(proc domain.ProcessInfo, rule domain.AppRule) bool {
	if strings.TrimSpace(rule.ExePath) != "" && strings.TrimSpace(proc.ExePath) != "" {
		return strings.EqualFold(filepath.Clean(proc.ExePath), filepath.Clean(rule.ExePath))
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
		"vexel.exe", "vexelservice.exe", "netprism.exe", "tunnelrouter.exe":
		return true
	default:
		return false
	}
}

// addCapped inserts or refreshes val in an LRU-evicting bounded map so apps with rotating CDN IPs
// never stop learning new active destinations once max is reached.
func addCapped(m map[string]int64, val string, max int) {
	if val == "" {
		return
	}
	now := time.Now().UnixNano()
	if _, exists := m[val]; exists {
		m[val] = now
		return
	}
	if len(m) >= max {
		var oldestKey string
		var oldestTS int64
		for k, ts := range m {
			if oldestKey == "" || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
			}
		}
		if oldestKey != "" {
			delete(m, oldestKey)
		}
	}
	m[val] = now
}

func sortedKeys[V any](m map[string]V) []string {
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
