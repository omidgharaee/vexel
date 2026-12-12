//go:build windows

package winnet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"

	"tunnelrouter/internal/domain"
)

const killSwitchRuleName = "Vexel-KillSwitch-Block"

type ipRange struct {
	start uint32
	end   uint32
}

// WindowsKillSwitch manages outbound Windows Firewall rules that block non-LAN/non-VPN-server
// traffic bound to the physical NIC (localIP) while allowing Vexel-VPN (172.20.x.x), LAN, Direct rules,
// and the active proxy server IPs. Always cleaned up on Disable or application exit.
type WindowsKillSwitch struct {
	mu     sync.Mutex
	active bool
}

// NewWindowsKillSwitch constructs a WindowsKillSwitch controller.
func NewWindowsKillSwitch() *WindowsKillSwitch {
	return &WindowsKillSwitch{}
}

// IsActive returns whether the Kill-Switch firewall rule is currently enforced.
func (k *WindowsKillSwitch) IsActive() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.active
}

// Enable installs or updates the outbound firewall block rule on the physical adapter's IPv4.
func (k *WindowsKillSwitch) Enable(
	directAdapter *domain.NetworkAdapter,
	allowServerIPs []netip.Addr,
	rules []domain.Rule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) error {
	if directAdapter == nil {
		return fmt.Errorf("direct adapter unavailable for kill-switch")
	}
	localIP, ok := directAdapter.PrimaryIPv4()
	if !ok {
		return fmt.Errorf("direct adapter has no IPv4 address")
	}

	excluded := buildKillSwitchExclusions(directAdapter, allowServerIPs, rules, bypassLocal, ad)
	blockedRanges := computeKillSwitchBlockedRanges(excluded)
	if len(blockedRanges) == 0 {
		return nil
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	// Keep each invocation below the Windows command-line limit, even with
	// thousands of country exceptions. Deleting by name removes every batch.
	_ = runNetshFW("advfirewall", "firewall", "delete", "rule", "name="+killSwitchRuleName)
	for batch := range slices.Chunk(blockedRanges, 512) {
		err := runNetshFW(
			"advfirewall", "firewall", "add", "rule",
			"name="+killSwitchRuleName,
			"dir=out",
			"action=block",
			"localip="+localIP.String(),
			"remoteip="+strings.Join(batch, ","),
			"enable=yes",
			"profile=any",
		)
		if err != nil {
			_ = runNetshFW("advfirewall", "firewall", "delete", "rule", "name="+killSwitchRuleName)
			k.active = false
			return fmt.Errorf("failed to enable kill-switch firewall rule: %w", err)
		}
	}
	k.active = true
	return nil
}

// Disable removes the Vexel Kill-Switch firewall rule cleanly.
func (k *WindowsKillSwitch) Disable() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	_ = runNetshFW("advfirewall", "firewall", "delete", "rule", "name="+killSwitchRuleName)
	k.active = false
	return nil
}

func buildKillSwitchExclusions(
	directAdapter *domain.NetworkAdapter,
	allowServerIPs []netip.Addr,
	rules []domain.Rule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) []ipRange {
	var out []ipRange
	addPrefix := func(p netip.Prefix) {
		if !p.IsValid() || !p.Addr().Is4() {
			return
		}
		m := p.Masked()
		start := ipv4ToUint32(m.Addr())
		bits := m.Bits()
		var end uint32
		if bits == 0 {
			end = 0xFFFFFFFF
		} else {
			mask := uint32(0xFFFFFFFF) << uint(32-bits)
			end = start | ^mask
		}
		out = append(out, ipRange{start: start, end: end})
	}
	addIP := func(ip netip.Addr) {
		if ip.IsValid() && ip.Is4() {
			u := ipv4ToUint32(ip)
			out = append(out, ipRange{start: u, end: u})
		}
	}

	// Always allow reserved/loopback/link-local/multicast/broadcast.
	for _, cidr := range []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"} {
		addPrefix(netip.MustParsePrefix(cidr))
	}
	if bypassLocal {
		for _, lan := range domain.LocalLANPrefixes() {
			addPrefix(lan)
		}
	}
	for _, ip := range allowServerIPs {
		addIP(ip)
	}
	if ad.DCAddress != "" {
		if ip, err := netip.ParseAddr(ad.DCAddress); err == nil {
			addIP(ip)
		}
	}
	for _, s := range ad.DNSServers {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			addIP(ip)
		}
	}
	if directAdapter != nil {
		for _, s := range directAdapter.DNSServers {
			if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
				addIP(ip)
			}
		}
		if gw, ok := directAdapter.PrimaryGateway(); ok {
			addIP(gw)
		}
	}
	for _, r := range rules {
		if !r.Enabled || r.Action != domain.ActionDirect {
			continue
		}
		if r.TargetKind == domain.TargetCIDR {
			if p, err := netip.ParsePrefix(r.Target); err == nil {
				addPrefix(p)
			}
		} else if r.TargetKind == domain.TargetIP {
			if ip, err := netip.ParseAddr(r.Target); err == nil {
				addIP(ip)
			}
		}
	}
	return out
}

// computeKillSwitchBlockedRanges returns the exact IPv4 complement ranges ("a.b.c.d-e.f.g.h")
// covering all IPv4 addresses NOT in excluded.
func computeKillSwitchBlockedRanges(excluded []ipRange) []string {
	if len(excluded) == 0 {
		return []string{"0.0.0.0-255.255.255.255"}
	}
	sorted := append([]ipRange(nil), excluded...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start != sorted[j].start {
			return sorted[i].start < sorted[j].start
		}
		return sorted[i].end < sorted[j].end
	})

	merged := make([]ipRange, 0, len(sorted))
	for _, r := range sorted {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if uint64(r.start) <= uint64(last.end)+1 {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}

	var blocked []string
	var cursor uint64 = 0
	const maxIP uint64 = 0xFFFFFFFF
	for _, r := range merged {
		if uint64(r.start) > cursor {
			blocked = append(blocked, fmt.Sprintf("%s-%s", uint32ToIPv4(uint32(cursor)), uint32ToIPv4(r.start-1)))
		}
		if uint64(r.end)+1 > cursor {
			cursor = uint64(r.end) + 1
		}
	}
	if cursor <= maxIP {
		blocked = append(blocked, fmt.Sprintf("%s-%s", uint32ToIPv4(uint32(cursor)), uint32ToIPv4(uint32(maxIP))))
	}
	return blocked
}

func ipv4ToUint32(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b).String()
}

func runNetshFW(args ...string) error {
	cmd := exec.Command("netsh.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh.exe failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
