//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"tunnelrouter/internal/domain"
)

const (
	nrptPolicyRootPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`

	nrptCommentPrefix = "Vexel-"
	nrptCommentDirect = "Vexel-Session-DirectDNS"
	nrptCommentAD     = "Vexel-Session-AD"
	nrptCommentTUN    = "Vexel-TUN-DNS"

	nrptKeyDirect      = "Vexel-Session-DirectDNS"
	nrptKeyAD          = "Vexel-Session-AD"
	nrptKeyTUNCatchAll = "Vexel-TUN-DNS-CatchAll"
	nrptKeyTUNBypass   = "Vexel-TUN-DNS-Bypass"

	// DNS_CONFIG_OPTION_GENERIC (0x8) tells Windows Dnscache to route queries matching Name
	// exclusively to GenericDNSServers (bypassing SMHNR multi-interface DNS races).
	nrptConfigOptionGeneric uint32 = 0x8
	nrptRuleVersion         uint32 = 2
)

var (
	modDNSAPI                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDNSAPI.NewProc("DnsFlushResolverCache")

	// Strict ASCII DNS label validator (supports punycode xn--* labels; blocks all shell/Unicode quote metacharacters).
	strictNRPTDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// WindowsSessionNRPT implements ports.SessionDNSManager directly via the Windows Dnscache
// Registry policy tree (HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig).
// This avoids spawning powershell.exe, eliminates the 32 KiB CreateProcessW limit, prevents
// PowerShell Unicode-quote injection, and works reliably even during OS shutdown.
type WindowsSessionNRPT struct {
	mu       sync.RWMutex
	directNS []string
	adNS     []string
}

// NewWindowsSessionNRPT constructs a WindowsSessionNRPT instance.
func NewWindowsSessionNRPT() *WindowsSessionNRPT {
	return &WindowsSessionNRPT{}
}

// FlushWindowsDNSCache invokes dnsapi.dll!DnsFlushResolverCache directly without spawning ipconfig.exe.
func FlushWindowsDNSCache() {
	_, _, _ = procDnsFlushResolverCache.Call()
}

// SanitizeNRPTDomain strictly validates an ASCII/Punycode domain name for NRPT rules.
func SanitizeNRPTDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 || !strictNRPTDomainRe.MatchString(d) {
		return ""
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return ""
	}
	return d
}

// ApplyDirectDomains configures temporary NRPT rules for user Direct & CustomIP domains.
func (n *WindowsSessionNRPT) ApplyDirectDomains(domains []string, dnsServers []string) error {
	ns, err := writeNRPTGroupKey(nrptKeyDirect, nrptCommentDirect, buildDomainNamespaces(domains), dnsServers)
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
	ns, err := writeNRPTGroupKey(nrptKeyAD, nrptCommentAD, buildDomainNamespaces(domains), dnsServers)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.adNS = ns
	n.mu.Unlock()
	return nil
}

// Revert removes ALL Vexel NRPT rules (including Session Direct, AD, and Vexel-TUN-DNS catch-all,
// plus any legacy GUID subkeys created by older PowerShell-based versions) and flushes DNS cache.
func (n *WindowsSessionNRPT) Revert() error {
	err := RemoveAllVexelNRPTRules()
	n.mu.Lock()
	n.directNS = nil
	n.adNS = nil
	n.mu.Unlock()
	return err
}

// ActiveNamespaces returns all DNS namespaces currently covered by Vexel's temporary NRPT rules.
func (n *WindowsSessionNRPT) ActiveNamespaces() []string {
	n.mu.RLock()
	defer n.mu.RUnlock()

	out := make([]string, 0, len(n.directNS)+len(n.adNS))
	out = append(out, n.adNS...)
	out = append(out, n.directNS...)
	return out
}

// ApplyTUNNRPT installs the catch-all "." TUN DNS rule (blocking Windows SMHNR leaks) and
// Direct/AD/VPN-server bypass exceptions directly in the Windows Registry.
func ApplyTUNNRPT(tunDNSServers []string, directDNSServers []string, directDomains []string, ad domain.ActiveDirectoryInfo) error {
	_ = RemoveTUNNRPT()

	if _, err := writeNRPTGroupKey(nrptKeyTUNCatchAll, nrptCommentTUN, []string{"."}, tunDNSServers); err != nil {
		return fmt.Errorf("NRPT TUN catch-all failed: %w", err)
	}

	allBypass := make([]string, 0, len(directDomains)+1)
	if ad.Joined && strings.TrimSpace(ad.DomainName) != "" {
		allBypass = append(allBypass, ad.DomainName)
	}
	allBypass = append(allBypass, directDomains...)
	namespaces := buildDomainNamespaces(allBypass)
	if len(namespaces) > 0 && len(filterValidIPv4Servers(directDNSServers)) > 0 {
		if _, err := writeNRPTGroupKey(nrptKeyTUNBypass, nrptCommentTUN, namespaces, directDNSServers); err != nil {
			return fmt.Errorf("NRPT TUN bypass failed: %w", err)
		}
	}
	FlushWindowsDNSCache()
	return nil
}

// AddTUNServerDNSBypass appends a newly hot-swapped proxy server hostname to Vexel's TUN bypass NRPT rule.
func AddTUNServerDNSBypass(host string, directDNSServers []string) error {
	d := SanitizeNRPTDomain(host)
	if d == "" {
		return nil
	}
	validServers := filterValidIPv4Servers(directDNSServers)
	if len(validServers) == 0 {
		return nil
	}

	existing := readNRPTNamespaces(nrptKeyTUNBypass)
	merged := mergeUniqueSorted(existing, []string{"." + d, d})
	_, err := writeNRPTGroupKey(nrptKeyTUNBypass, nrptCommentTUN, merged, validServers)
	return err
}

// RemoveTUNNRPT removes all Vexel-TUN-DNS NRPT rules (including any legacy GUID keys) and flushes DNS cache.
func RemoveTUNNRPT() error {
	err := removeNRPTByPredicate(func(subKeyName, comment string) bool {
		return subKeyName == nrptKeyTUNCatchAll ||
			subKeyName == nrptKeyTUNBypass ||
			comment == nrptCommentTUN
	})
	FlushWindowsDNSCache()
	return err
}

// RemoveAllVexelNRPTRules sweeps every NRPT rule created by Vexel across all modes (Session, AD, TUN).
func RemoveAllVexelNRPTRules() error {
	err := removeNRPTByPredicate(func(subKeyName, comment string) bool {
		return strings.HasPrefix(subKeyName, nrptCommentPrefix) ||
			strings.HasPrefix(comment, nrptCommentPrefix)
	})
	FlushWindowsDNSCache()
	return err
}

func buildDomainNamespaces(domains []string) []string {
	nsSeen := make(map[string]struct{}, len(domains)*2)
	var namespaces []string
	for _, raw := range domains {
		d := SanitizeNRPTDomain(raw)
		if d == "" {
			continue
		}
		for _, candidate := range []string{"." + d, d} {
			if _, dup := nsSeen[candidate]; !dup {
				nsSeen[candidate] = struct{}{}
				namespaces = append(namespaces, candidate)
			}
		}
	}
	sort.Strings(namespaces)
	return namespaces
}

func filterValidIPv4Servers(dnsServers []string) []string {
	valid := make([]string, 0, len(dnsServers))
	seen := make(map[string]struct{}, len(dnsServers))
	for _, s := range dnsServers {
		s = strings.TrimSpace(s)
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() && !ip.IsUnspecified() {
			ipStr := ip.String()
			if _, dup := seen[ipStr]; !dup {
				seen[ipStr] = struct{}{}
				valid = append(valid, ipStr)
			}
		}
	}
	return valid
}

func writeNRPTGroupKey(keyName, comment string, namespaces, dnsServers []string) ([]string, error) {
	// Always remove legacy GUID keys matching this comment and the named key before rewriting.
	_ = removeNRPTByPredicate(func(subKeyName, existingComment string) bool {
		return subKeyName == keyName || existingComment == comment
	})

	validServers := filterValidIPv4Servers(dnsServers)
	if len(namespaces) == 0 || len(validServers) == 0 {
		FlushWindowsDNSCache()
		return nil, nil
	}

	root, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptPolicyRootPath, registry.CREATE_SUB_KEY|registry.SET_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, fmt.Errorf("open DnsPolicyConfig failed: %w", err)
	}
	defer func() { _ = root.Close() }()

	k, _, err := registry.CreateKey(root, keyName, registry.SET_VALUE)
	if err != nil {
		return nil, fmt.Errorf("create NRPT rule key %s failed: %w", keyName, err)
	}
	defer func() { _ = k.Close() }()

	if err := k.SetDWordValue("Version", nrptRuleVersion); err != nil {
		return nil, err
	}
	if err := k.SetStringsValue("Name", namespaces); err != nil {
		return nil, err
	}
	if err := k.SetStringValue("GenericDNSServers", strings.Join(validServers, ";")); err != nil {
		return nil, err
	}
	if err := k.SetDWordValue("ConfigOptions", nrptConfigOptionGeneric); err != nil {
		return nil, err
	}
	if err := k.SetStringValue("Comment", comment); err != nil {
		return nil, err
	}

	FlushWindowsDNSCache()
	return namespaces, nil
}

func readNRPTNamespaces(keyName string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicyRootPath+`\`+keyName, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer func() { _ = k.Close() }()
	vals, _, err := k.GetStringsValue("Name")
	if err != nil {
		return nil
	}
	return vals
}

func removeNRPTByPredicate(match func(subKeyName, comment string) bool) error {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicyRootPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	subKeys, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return err
	}
	var firstErr error
	for _, name := range subKeys {
		comment := ""
		if sk, oErr := registry.OpenKey(root, name, registry.QUERY_VALUE); oErr == nil {
			comment, _, _ = sk.GetStringValue("Comment")
			_ = sk.Close()
		}
		if !match(name, comment) {
			continue
		}
		if delErr := registry.DeleteKey(root, name); delErr != nil && delErr != registry.ErrNotExist && firstErr == nil {
			firstErr = delErr
		}
	}
	return firstErr
}

func mergeUniqueSorted(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	sort.Strings(out)
	return out
}
