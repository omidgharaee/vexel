//go:build windows

package winnet

import (
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

const udpTableOwnerPID = 1

var (
	procGetExtendedUdpTable = modIPHlpAPI.NewProc("GetExtendedUdpTable")
)

// mibUDPRowOwnerPID mirrors Windows MIB_UDPROW_OWNER_PID (12 bytes).
type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

// mibUDPTableOwnerPID mirrors Windows MIB_UDPTABLE_OWNER_PID.
type mibUDPTableOwnerPID struct {
	NumEntries uint32
	Table      [1]mibUDPRowOwnerPID
}

// ProcessRuleMatcher resolves the owning process (and parent chain when IncludeChildren is set)
// for a local TCP/UDP socket on Windows so TUN connections can enforce per-app routing natively.
type ProcessRuleMatcher struct {
	mu          sync.RWMutex
	rules       []domain.AppRule
	procSnapAt  time.Time
	procByPID   map[uint32]domain.ProcessInfo
	inspector   *WindowsProcessInspector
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
		pid = lookupUDPSocketPID(localIP, localPort)
	} else {
		pid = lookupTCPSocketPID(localIP, localPort)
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
		if matchProcessAgainstRule(chain[0], r) {
			return r, true
		}
	}
	for _, r := range rules {
		if !r.IncludeChildren {
			continue
		}
		for i := 1; i < len(chain); i++ {
			if matchProcessAgainstRule(chain[i], r) {
				return r, true
			}
		}
	}
	return domain.AppRule{}, false
}

func matchProcessAgainstRule(p domain.ProcessInfo, r domain.AppRule) bool {
	if r.ExePath != "" && p.ExePath != "" {
		if strings.EqualFold(filepath.Clean(p.ExePath), filepath.Clean(r.ExePath)) {
			return true
		}
	}
	return strings.EqualFold(strings.TrimSpace(p.ExeName), strings.TrimSpace(r.ExeName))
}

func (m *ProcessRuleMatcher) getProcessMap(wantPID uint32) map[uint32]domain.ProcessInfo {
	m.mu.RLock()
	fresh := time.Since(m.procSnapAt) < 2*time.Second
	_, hasPID := m.procByPID[wantPID]
	snap := m.procByPID
	m.mu.RUnlock()
	if fresh && hasPID {
		return snap
	}

	list, err := m.inspector.ListProcesses()
	if err != nil {
		return snap
	}
	next := make(map[uint32]domain.ProcessInfo, len(list))
	for _, p := range list {
		next[p.PID] = p
	}
	m.mu.Lock()
	m.procByPID = next
	m.procSnapAt = time.Now()
	m.mu.Unlock()
	return next
}

func lookupTCPSocketPID(localIP netip.Addr, localPort uint16) uint32 {
	var size uint32 = 64 * 1024
	buf := make([]byte, size)
	for i := 0; i < 4; i++ {
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(windows.AF_INET),
			uintptr(tcpTableOwnerPIDAll),
			0,
		)
		if ret == errInsufficientBuffer {
			buf = make([]byte, size+4096)
			size = uint32(len(buf))
			continue
		}
		if ret != 0 {
			return 0
		}
		break
	}
	tbl := (*mibTCPTableOwnerPID)(unsafe.Pointer(&buf[0]))
	count := int(tbl.NumEntries)
	if count == 0 {
		return 0
	}
	rows := unsafe.Slice(&tbl.Table[0], count)
	var fallback uint32
	for _, r := range rows {
		if ntohs(r.LocalPort) != localPort {
			continue
		}
		rowIP := dwordToIPv4(r.LocalAddr)
		if rowIP == localIP {
			return r.OwningPID
		}
		if rowIP.IsUnspecified() && fallback == 0 {
			fallback = r.OwningPID
		}
	}
	return fallback
}

func lookupUDPSocketPID(localIP netip.Addr, localPort uint16) uint32 {
	var size uint32 = 32 * 1024
	buf := make([]byte, size)
	for i := 0; i < 4; i++ {
		ret, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(windows.AF_INET),
			uintptr(udpTableOwnerPID),
			0,
		)
		if ret == errInsufficientBuffer {
			buf = make([]byte, size+4096)
			size = uint32(len(buf))
			continue
		}
		if ret != 0 {
			return 0
		}
		break
	}
	tbl := (*mibUDPTableOwnerPID)(unsafe.Pointer(&buf[0]))
	count := int(tbl.NumEntries)
	if count == 0 {
		return 0
	}
	rows := unsafe.Slice(&tbl.Table[0], count)
	var fallback uint32
	for _, r := range rows {
		if ntohs(r.LocalPort) != localPort {
			continue
		}
		rowIP := dwordToIPv4(r.LocalAddr)
		if rowIP == localIP {
			return r.OwningPID
		}
		if rowIP.IsUnspecified() && fallback == 0 {
			fallback = r.OwningPID
		}
	}
	return fallback
}
