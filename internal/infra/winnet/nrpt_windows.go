//go:build windows

package winnet

import (
	"errors"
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
	legacyTUNComment  = "Vexel-TUN-DNS"

	nrptKeyDirect      = "Vexel-Session-DirectDNS"
	nrptKeyAD          = "Vexel-Session-AD"
	nrptKeyTUNCatchAll = "Vexel-TUN-DNS-CatchAll"
	nrptKeyTUNBypass   = "Vexel-TUN-DNS-Bypass"

	// DNS_CONFIG_OPTION_GENERIC (0x8) tells Windows Dnscache to route queries matching Name
	// exclusively to GenericDNSServers (bypassing SMHNR multi-interface DNS races).
	nrptConfigOptionGeneric uint32 = 0x8
	nrptRuleVersion         uint32 = 2
)

// Tests use an isolated, non-policy registry path and a local cache flush counter.
type nrptRegistry struct {
	hive  registry.Key
	path  string
	flush func()
}

var systemNRPT = nrptRegistry{registry.LOCAL_MACHINE, nrptPolicyRootPath, FlushWindowsDNSCache}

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
	ns, err := systemNRPT.writeGroup(nrptKeyDirect, buildDomainNamespaces(domains), dnsServers)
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
	ns, err := systemNRPT.writeGroup(nrptKeyAD, buildDomainNamespaces(domains), dnsServers)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.adNS = ns
	n.mu.Unlock()
	return nil
}

// Revert only owns the transparent session. A standalone TUN may still be active.
func (n *WindowsSessionNRPT) Revert() error {
	if err := systemNRPT.removeSession(); err != nil {
		return err
	}
	n.mu.Lock()
	n.directNS = nil
	n.adNS = nil
	n.mu.Unlock()
	return nil
}

func (r nrptRegistry) removeSession() error {
	defer r.flush()
	return r.removeMatching(func(name, comment string) bool {
		return name == nrptKeyDirect || name == nrptKeyAD ||
			comment == nrptKeyDirect || comment == nrptKeyAD
	})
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
	return systemNRPT.applyTUN(tunDNSServers, directDNSServers, directDomains, ad)
}

func (r nrptRegistry) applyTUN(tunDNSServers, directDNSServers, directDomains []string, ad domain.ActiveDirectoryInfo) error {
	if len(filterValidIPv4Servers(tunDNSServers)) == 0 {
		return fmt.Errorf("no valid TUN DNS servers")
	}
	if err := r.removeTUN(); err != nil {
		return fmt.Errorf("clear stale TUN DNS rules: %w", err)
	}
	if _, err := r.writeGroup(nrptKeyTUNCatchAll, []string{"."}, tunDNSServers); err != nil {
		return errors.Join(fmt.Errorf("NRPT TUN catch-all failed: %w", err), r.removeTUN())
	}

	allBypass := make([]string, 0, len(directDomains)+1)
	if ad.Joined && strings.TrimSpace(ad.DomainName) != "" {
		allBypass = append(allBypass, ad.DomainName)
	}
	allBypass = append(allBypass, directDomains...)
	namespaces := buildDomainNamespaces(allBypass)
	if len(namespaces) > 0 && len(filterValidIPv4Servers(directDNSServers)) > 0 {
		if _, err := r.writeGroup(nrptKeyTUNBypass, namespaces, directDNSServers); err != nil {
			return errors.Join(fmt.Errorf("NRPT TUN bypass failed: %w", err), r.removeTUN())
		}
	}
	return nil
}

// AddTUNServerDNSBypass appends a newly hot-swapped proxy server hostname to Vexel's TUN bypass NRPT rule.
func AddTUNServerDNSBypass(host string, directDNSServers []string) error {
	return systemNRPT.addServerBypass(host, directDNSServers)
}

func (r nrptRegistry) addServerBypass(host string, directDNSServers []string) error {
	d := SanitizeNRPTDomain(host)
	if d == "" {
		return nil
	}
	validServers := filterValidIPv4Servers(directDNSServers)
	if len(validServers) == 0 {
		return nil
	}

	existing, err := r.readNamespaces(nrptKeyTUNBypass)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	merged := mergeUniqueSorted(existing, []string{"." + d, d})
	_, err = r.writeGroup(nrptKeyTUNBypass, merged, validServers)
	return err
}

// RemoveTUNNRPT removes all Vexel-TUN-DNS NRPT rules (including any legacy GUID keys) and flushes DNS cache.
func RemoveTUNNRPT() error {
	return systemNRPT.removeTUN()
}

func (r nrptRegistry) removeTUN() error {
	defer r.flush()
	return r.removeMatching(func(subKeyName, comment string) bool {
		return subKeyName == nrptKeyTUNCatchAll ||
			subKeyName == nrptKeyTUNBypass ||
			comment == legacyTUNComment
	})
}

// RemoveAllVexelNRPTRules sweeps every NRPT rule created by Vexel across all modes (Session, AD, TUN).
func RemoveAllVexelNRPTRules() error {
	err := systemNRPT.removeMatching(func(subKeyName, comment string) bool {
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

func (r nrptRegistry) writeGroup(keyName string, namespaces, dnsServers []string) ([]string, error) {
	// Update named keys in place. Older TUN keys shared a comment, so a
	// comment-based delete here could remove the other half of the policy.
	defer r.flush()
	validServers := filterValidIPv4Servers(dnsServers)
	empty := len(namespaces) == 0 || len(validServers) == 0
	session := keyName == nrptKeyDirect || keyName == nrptKeyAD
	if empty || session {
		if err := r.removeMatching(func(name, comment string) bool {
			if name == keyName {
				return empty
			}
			// Legacy session rules used GUID names and the group name as comment.
			return session && comment == keyName
		}); err != nil {
			return nil, err
		}
	}
	if empty {
		return nil, nil
	}

	root, _, err := registry.CreateKey(r.hive, r.path, registry.CREATE_SUB_KEY|registry.SET_VALUE|registry.ENUMERATE_SUB_KEYS)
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
	if err := k.SetStringValue("Comment", keyName); err != nil {
		return nil, err
	}

	return namespaces, nil
}

func (r nrptRegistry) readNamespaces(keyName string) ([]string, error) {
	k, err := registry.OpenKey(r.hive, r.path+`\`+keyName, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer func() { _ = k.Close() }()
	vals, _, err := k.GetStringsValue("Name")
	return vals, err
}

func (r nrptRegistry) removeMatching(match func(subKeyName, comment string) bool) error {
	root, err := registry.OpenKey(r.hive, r.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|registry.SET_VALUE)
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
