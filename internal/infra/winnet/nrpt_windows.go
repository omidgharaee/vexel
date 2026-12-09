//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	nrptCommentDirect = "Vexel-Session-DirectDNS"
	nrptCommentAD     = "Vexel-Session-AD"
)

var (
	modDNSAPI                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDNSAPI.NewProc("DnsFlushResolverCache")
)

// WindowsSessionNRPT implements ports.SessionDNSManager via official Windows DnsClient NRPT cmdlets
// (MSFT_DNSClientNrptRule WMI provider), which notifies the Dnscache service to reload policies live.
type WindowsSessionNRPT struct {
	mu       sync.RWMutex
	directNS []string
	adNS     []string
}

// NewWindowsSessionNRPT constructs a WindowsSessionNRPT instance.
func NewWindowsSessionNRPT() *WindowsSessionNRPT {
	return &WindowsSessionNRPT{}
}

// ApplyDirectDomains configures temporary NRPT rules for user Direct & CustomIP domains.
func (n *WindowsSessionNRPT) ApplyDirectDomains(domains []string, dnsServers []string) error {
	ns, err := applyNRPTGroup(nrptCommentDirect, domains, dnsServers)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.directNS = ns
	n.mu.Unlock()
	return nil
}

// ApplyADDomain configures temporary NRPT rules for the host's Active Directory domain.
func (n *WindowsSessionNRPT) ApplyADDomain(adDomain string, dnsServers []string) error {
	var domains []string
	if strings.TrimSpace(adDomain) != "" {
		domains = []string{adDomain}
	}
	ns, err := applyNRPTGroup(nrptCommentAD, domains, dnsServers)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.adNS = ns
	n.mu.Unlock()
	return nil
}

// Revert removes all temporary TunnelRouter NRPT rules and flushes the Windows DNS cache.
func (n *WindowsSessionNRPT) Revert() error {
	script := fmt.Sprintf(
		`Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -in @('%s','%s') } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue`,
		nrptCommentDirect, nrptCommentAD,
	)
	err := runHiddenPowerShell(script)

	n.mu.Lock()
	n.directNS = nil
	n.adNS = nil
	n.mu.Unlock()

	flushWindowsDNSCache()
	return err
}

// ActiveNamespaces returns all DNS namespaces currently covered by TunnelRouter's temporary NRPT rules.
func (n *WindowsSessionNRPT) ActiveNamespaces() []string {
	n.mu.RLock()
	defer n.mu.RUnlock()

	out := make([]string, 0, len(n.directNS)+len(n.adNS))
	out = append(out, n.adNS...)
	out = append(out, n.directNS...)
	return out
}

func applyNRPTGroup(comment string, domains []string, dnsServers []string) ([]string, error) {
	nsSeen := make(map[string]struct{})
	var namespaces []string
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" || strings.ContainsAny(d, "'\"`;$|&") {
			continue
		}
		for _, candidate := range []string{"." + d, d} {
			if _, dup := nsSeen[candidate]; !dup {
				nsSeen[candidate] = struct{}{}
				namespaces = append(namespaces, candidate)
			}
		}
	}

	validServers := make([]string, 0, len(dnsServers))
	seenSrv := make(map[string]struct{})
	for _, s := range dnsServers {
		s = strings.TrimSpace(s)
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() && !ip.IsUnspecified() {
			ipStr := ip.String()
			if _, dup := seenSrv[ipStr]; !dup {
				seenSrv[ipStr] = struct{}{}
				validServers = append(validServers, ipStr)
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, `Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; `, comment)

	if len(namespaces) == 0 || len(validServers) == 0 {
		if err := runHiddenPowerShell(b.String()); err != nil {
			return nil, err
		}
		flushWindowsDNSCache()
		return nil, nil
	}

	sort.Strings(namespaces)
	quotedServers := make([]string, len(validServers))
	for i, s := range validServers {
		quotedServers[i] = "'" + s + "'"
	}
	serverList := strings.Join(quotedServers, ",")

	for _, ns := range namespaces {
		fmt.Fprintf(&b, `Add-DnsClientNrptRule -Namespace '%s' -NameServers @(%s) -Comment '%s' -ErrorAction Stop | Out-Null; `, ns, serverList, comment)
	}

	if err := runHiddenPowerShell(b.String()); err != nil {
		return nil, fmt.Errorf("NRPT update failed: %w", err)
	}
	flushWindowsDNSCache()
	return namespaces, nil
}

func runHiddenPowerShell(script string) error {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func flushWindowsDNSCache() {
	_, _, _ = procDnsFlushResolverCache.Call()
}
