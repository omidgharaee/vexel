//go:build windows

package winnet

import (
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"tunnelrouter/internal/domain"
)

const (
	socketCacheTTL  = 35 * time.Millisecond
	processCacheTTL = 2500 * time.Millisecond
)

type socketIndexCache struct {
	mu       sync.RWMutex
	sf       singleflight.Group
	at       time.Time
	exact    map[netip.AddrPort]uint32
	wildcard map[uint16]uint32
}

func (c *socketIndexCache) lookup(ip netip.Addr, port uint16, fetch func() (map[netip.AddrPort]uint32, map[uint16]uint32, error)) uint32 {
	key := netip.AddrPortFrom(ip, port)
	c.mu.RLock()
	if time.Since(c.at) < socketCacheTTL {
		if pid, ok := c.exact[key]; ok {
			c.mu.RUnlock()
			return pid
		}
		if pid, ok := c.wildcard[port]; ok {
			c.mu.RUnlock()
			return pid
		}
	}
	c.mu.RUnlock()

	_, _, _ = c.sf.Do("refresh", func() (any, error) {
		exact, wild, err := fetch()
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.exact = exact
		c.wildcard = wild
		c.at = time.Now()
		c.mu.Unlock()
		return nil, nil
	})

	c.mu.RLock()
	defer c.mu.RUnlock()
	if pid, ok := c.exact[key]; ok {
		return pid
	}
	return c.wildcard[port]
}

// ProcessRuleMatcher resolves the owning process (and parent chain when IncludeChildren is set)
// for a local TCP/UDP socket on Windows so TUN connections can enforce per-app routing natively
// without per-flow kernel snapshot stampedes.
type ProcessRuleMatcher struct {
	mu         sync.RWMutex
	rules      []domain.AppRule
	procSnapAt time.Time
	procByPID  map[uint32]domain.ProcessInfo
	pathCache  map[uint32]string
	procSF     singleflight.Group
	tcpCache   socketIndexCache
	udpCache   socketIndexCache
	inspector  *WindowsProcessInspector
}

// NewProcessRuleMatcher creates a matcher for the given enabled AppRules.
func NewProcessRuleMatcher(rules []domain.AppRule) *ProcessRuleMatcher {
	active := make([]domain.AppRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled && strings.TrimSpace(r.ExeName) != "" {
			active = append(active, r)
		}
	}
	return &ProcessRuleMatcher{
		rules:     active,
		procByPID: make(map[uint32]domain.ProcessInfo),
		pathCache: make(map[uint32]string),
		inspector: NewWindowsProcessInspector(),
	}
}

// HasRules reports whether any enabled AppRules exist (zero overhead fast-path when empty).
func (m *ProcessRuleMatcher) HasRules() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	n := len(m.rules)
	m.mu.RUnlock()
	return n > 0
}

// MatchSocket looks up the process owning localIP:localPort (tcp or udp) and returns the first
// matching enabled AppRule, walking parent PIDs when a rule has IncludeChildren enabled.
func (m *ProcessRuleMatcher) MatchSocket(isUDP bool, localIP netip.Addr, localPort uint16) (domain.AppRule, bool) {
	if m == nil || !localIP.Is4() || localPort == 0 {
		return domain.AppRule{}, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	if len(rules) == 0 {
		return domain.AppRule{}, false
	}

	var pid uint32
	if isUDP {
		pid = m.lookupUDPSocketPID(localIP, localPort)
	} else {
		pid = m.lookupTCPSocketPID(localIP, localPort)
	}
	if pid == 0 || pid == 4 {
		return domain.AppRule{}, false
	}

	procs := m.getProcessMap(pid)
	info, ok := procs[pid]
	if !ok {
		return domain.AppRule{}, false
	}

	// Build ancestor chain (depth-limited to prevent cyclic PID reuse loops).
	chain := make([]domain.ProcessInfo, 0, 8)
	visited := make(map[uint32]struct{}, 8)
	cur := info
	for depth := 0; depth < 12; depth++ {
		chain = append(chain, cur)
		visited[cur.PID] = struct{}{}
		if cur.ParentPID == 0 || cur.ParentPID == cur.PID {
			break
		}
		if _, seen := visited[cur.ParentPID]; seen {
			break
		}
		parent, hasParent := procs[cur.ParentPID]
		if !hasParent {
			break
		}
		cur = parent
	}

	// Exact process match takes priority over ancestor match.
	for _, r := range rules {
		if m.matchProcessAgainstRule(chain[0], r) {
			return r, true
		}
	}
	for _, r := range rules {
		if !r.IncludeChildren {
			continue
		}
		for i := 1; i < len(chain); i++ {
			if m.matchProcessAgainstRule(chain[i], r) {
				return r, true
			}
		}
	}
	return domain.AppRule{}, false
}

// matchProcessAgainstRule enforces exact ExePath matching when r.ExePath is specified (never
// silently falling through to basename matching if another binary shares ExeName).
func (m *ProcessRuleMatcher) matchProcessAgainstRule(p domain.ProcessInfo, r domain.AppRule) bool {
	if !strings.EqualFold(strings.TrimSpace(p.ExeName), strings.TrimSpace(r.ExeName)) {
		return false
	}
	if strings.TrimSpace(r.ExePath) == "" {
		return true
	}
	exePath := p.ExePath
	if exePath == "" {
		exePath = m.lazyProcessPath(p.PID)
	}
	if exePath == "" {
		// Cannot query path (e.g. protected system process); fall back conservatively only if inaccessible.
		return false
	}
	return strings.EqualFold(filepath.Clean(exePath), filepath.Clean(r.ExePath))
}

func (m *ProcessRuleMatcher) lazyProcessPath(pid uint32) string {
	m.mu.RLock()
	if p, ok := m.pathCache[pid]; ok {
		m.mu.RUnlock()
		return p
	}
	m.mu.RUnlock()

	p := queryProcessImagePath(pid)
	m.mu.Lock()
	if len(m.pathCache) > 2048 {
		m.pathCache = make(map[uint32]string)
	}
	m.pathCache[pid] = p
	m.mu.Unlock()
	return p
}

func (m *ProcessRuleMatcher) getProcessMap(wantPID uint32) map[uint32]domain.ProcessInfo {
	m.mu.RLock()
	fresh := time.Since(m.procSnapAt) < processCacheTTL
	_, hasPID := m.procByPID[wantPID]
	snap := m.procByPID
	m.mu.RUnlock()
	if fresh && hasPID {
		return snap
	}

	// Singleflight prevents 50 concurrent new-PID connections from triggering 50 full Toolhelp32 scans.
	v, _, _ := m.procSF.Do("procs", func() (any, error) {
		list, err := m.inspector.ListProcessesFast()
		if err != nil {
			return snap, err
		}
		next := make(map[uint32]domain.ProcessInfo, len(list))
		for _, p := range list {
			next[p.PID] = p
		}
		m.mu.Lock()
		m.procByPID = next
		m.procSnapAt = time.Now()
		// Prune stale PIDs from lazy path cache.
		for pid := range m.pathCache {
			if _, alive := next[pid]; !alive {
				delete(m.pathCache, pid)
			}
		}
		m.mu.Unlock()
		return next, nil
	})
	if res, ok := v.(map[uint32]domain.ProcessInfo); ok && res != nil {
		return res
	}
	return snap
}

func (m *ProcessRuleMatcher) lookupTCPSocketPID(localIP netip.Addr, localPort uint16) uint32 {
	return m.tcpCache.lookup(localIP, localPort, func() (map[netip.AddrPort]uint32, map[uint16]uint32, error) {
		rows, err := queryIPv4TCPTable(tcpTableOwnerPIDConnections)
		if err != nil {
			return nil, nil, err
		}
		exact := make(map[netip.AddrPort]uint32, len(rows))
		wild := make(map[uint16]uint32, 32)
		for _, r := range rows {
			p := ntohs(r.LocalPort)
			ip := dwordToIPv4(r.LocalAddr)
			if ip.IsUnspecified() {
				if _, exists := wild[p]; !exists {
					wild[p] = r.OwningPID
				}
			} else {
				exact[netip.AddrPortFrom(ip, p)] = r.OwningPID
			}
		}
		return exact, wild, nil
	})
}

func (m *ProcessRuleMatcher) lookupUDPSocketPID(localIP netip.Addr, localPort uint16) uint32 {
	return m.udpCache.lookup(localIP, localPort, func() (map[netip.AddrPort]uint32, map[uint16]uint32, error) {
		rows, err := queryIPv4UDPTable()
		if err != nil {
			return nil, nil, err
		}
		exact := make(map[netip.AddrPort]uint32, len(rows))
		wild := make(map[uint16]uint32, 64)
		for _, r := range rows {
			p := ntohs(r.LocalPort)
			ip := dwordToIPv4(r.LocalAddr)
			if ip.IsUnspecified() {
				if _, exists := wild[p]; !exists {
					wild[p] = r.OwningPID
				}
			} else {
				exact[netip.AddrPortFrom(ip, p)] = r.OwningPID
			}
		}
		return exact, wild, nil
	})
}
