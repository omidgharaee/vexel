package usecase

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"tunnelrouter/internal/domain"
)

type compiledCIDR struct {
	prefix netip.Prefix
	rule   domain.Rule
}

type compiledPolicyIndex struct {
	sig       uint64
	ruleCount int
	exactIPs  map[netip.Addr]domain.Rule
	cidrs     []compiledCIDR // sorted longest-prefix first for immediate first-match return
	domains   map[string]domain.Rule
	countries []domain.Rule
}

// PolicyEngine evaluates connection targets against configured rules deterministically
// using a cached compiled rule index (zero per-packet CIDR reparsing or string allocations).
// Precedence: Exact IP > Most-Specific CIDR > Country > Most-Specific Domain Suffix > Default Action.
type PolicyEngine struct {
	mu    sync.RWMutex
	cache *compiledPolicyIndex
}

// NewPolicyEngine returns a PolicyEngine with compiled rule-index caching.
func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{}
}

func rulesSignature(rules []domain.Rule) uint64 {
	h := fnv.New64a()
	var buf [8]byte
	for i := range rules {
		r := &rules[i]
		if !r.Enabled {
			continue
		}
		_, _ = h.Write([]byte(r.ID))
		buf[0] = byte(len(r.TargetKind))
		buf[1] = byte(len(r.Action))
		_, _ = h.Write(buf[:2])
		_, _ = h.Write([]byte(r.Target))
		_, _ = h.Write([]byte(r.Action))
		_, _ = h.Write([]byte(r.CustomIP))
		buf[0] = byte(r.CountryCount)
		buf[1] = byte(r.CountryCount >> 8)
		_, _ = h.Write(buf[:2])
	}
	return h.Sum64()
}

func (e *PolicyEngine) getCompiled(rules []domain.Rule) *compiledPolicyIndex {
	sig := rulesSignature(rules)
	e.mu.RLock()
	if e.cache != nil && e.cache.sig == sig && e.cache.ruleCount == len(rules) {
		idx := e.cache
		e.mu.RUnlock()
		return idx
	}
	e.mu.RUnlock()

	idx := &compiledPolicyIndex{
		sig:       sig,
		ruleCount: len(rules),
		exactIPs:  make(map[netip.Addr]domain.Rule),
		domains:   make(map[string]domain.Rule),
	}
	for i := range rules {
		r := rules[i]
		if !r.Enabled {
			continue
		}
		switch r.TargetKind {
		case domain.TargetIP:
			if ip, err := netip.ParseAddr(r.Target); err == nil {
				if _, exists := idx.exactIPs[ip]; !exists {
					idx.exactIPs[ip] = r
				}
			}
		case domain.TargetCIDR:
			if p, err := netip.ParsePrefix(r.Target); err == nil {
				idx.cidrs = append(idx.cidrs, compiledCIDR{prefix: p.Masked(), rule: r})
			}
		case domain.TargetDomain:
			dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Target), "."))
			if dom != "" {
				if _, exists := idx.domains[dom]; !exists {
					idx.domains[dom] = r
				}
			}
		case domain.TargetCountry:
			if r.CountryIPs != nil {
				idx.countries = append(idx.countries, r)
			}
		}
	}
	// Longest prefix wins deterministically; preserve original insertion order on ties.
	sort.SliceStable(idx.cidrs, func(i, j int) bool {
		return idx.cidrs[i].prefix.Bits() > idx.cidrs[j].prefix.Bits()
	})

	e.mu.Lock()
	e.cache = idx
	e.mu.Unlock()
	return idx
}

// EvaluateHost checks domain rules first (O(labels) suffix walk, zero allocations),
// or IP/CIDR rules if host is already an IPv4/IPv6 literal.
func (e *PolicyEngine) EvaluateHost(host string, rules []domain.Rule) (domain.RouteDecision, bool) {
	cleaned := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if cleaned == "" {
		return domain.RouteDecision{}, false
	}
	if ip, err := netip.ParseAddr(cleaned); err == nil {
		return e.EvaluateIP(ip, rules)
	}

	idx := e.getCompiled(rules)
	if len(idx.domains) == 0 {
		return domain.RouteDecision{}, false
	}

	// Walk from most-specific full domain up to TLD so the longest matching suffix matches first.
	candidate := cleaned
	for {
		if r, ok := idx.domains[candidate]; ok {
			reason := fmt.Sprintf("Domain rule: %s", r.Target)
			if r.CustomIP != "" {
				reason = fmt.Sprintf("Domain rule: %s -> %s", r.Target, r.CustomIP)
			}
			return domain.RouteDecision{
				Action:          r.Action,
				MatchedRuleID:   r.ID,
				MatchedTarget:   r.Target,
				MatchedRuleNote: r.Note,
				ResolvedIP:      r.CustomIP,
				Reason:          reason,
			}, true
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 || dot+1 >= len(candidate) {
			break
		}
		candidate = candidate[dot+1:]
	}

	return domain.RouteDecision{}, false
}

// EvaluateIP checks exact IP (v4/v6), longest-prefix pre-parsed CIDR, then country allocations.
func (e *PolicyEngine) EvaluateIP(ip netip.Addr, rules []domain.Rule) (domain.RouteDecision, bool) {
	if !ip.IsValid() {
		return domain.RouteDecision{}, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}

	idx := e.getCompiled(rules)

	// 1. O(1) Exact IP match
	if r, ok := idx.exactIPs[ip]; ok {
		return domain.RouteDecision{
			Action:          r.Action,
			MatchedRuleID:   r.ID,
			MatchedTarget:   r.Target,
			MatchedRuleNote: r.Note,
			ResolvedIP:      ip.String(),
			Reason:          fmt.Sprintf("IP rule: %s", r.Target),
		}, true
	}

	// 2. Longest-prefix pre-parsed CIDR match (sorted descending by prefix bits)
	for i := range idx.cidrs {
		if idx.cidrs[i].prefix.Contains(ip) {
			r := idx.cidrs[i].rule
			return domain.RouteDecision{
				Action:          r.Action,
				MatchedRuleID:   r.ID,
				MatchedTarget:   r.Target,
				MatchedRuleNote: r.Note,
				ResolvedIP:      ip.String(),
				Reason:          fmt.Sprintf("CIDR rule: %s", r.Target),
			}, true
		}
	}

	// 3. Country IPSet allocations
	for i := range idx.countries {
		r := idx.countries[i]
		if r.CountryIPs != nil && r.CountryIPs.Contains(ip) {
			return domain.RouteDecision{
				Action:          r.Action,
				MatchedRuleID:   r.ID,
				MatchedTarget:   r.Target,
				MatchedRuleNote: r.Note,
				ResolvedIP:      ip.String(),
				Reason:          fmt.Sprintf("Country rule: %s", r.Target),
			}, true
		}
	}

	return domain.RouteDecision{}, false
}

// EvaluateLocalBypass routes private LAN / local IPs, local hostnames, and the host's
// Active Directory domain & Domain Controller directly when enabled.
func (e *PolicyEngine) EvaluateLocalBypass(host string, ip netip.Addr, enabled bool, ad domain.ActiveDirectoryInfo) (domain.RouteDecision, bool) {
	if !enabled {
		return domain.RouteDecision{}, false
	}

	cleanedHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))

	// 1. Active Directory domain & Domain Controller bypass
	if ad.Joined {
		if ad.DomainName != "" && cleanedHost != "" && matchesDomain(cleanedHost, strings.ToLower(ad.DomainName)) {
			resolved := ""
			if ip.IsValid() {
				resolved = ip.String()
			}
			return domain.RouteDecision{
				Action:     domain.ActionDirect,
				ResolvedIP: resolved,
				Reason:     fmt.Sprintf("Active Directory domain bypass (%s)", ad.DomainName),
			}, true
		}
		if ad.DCName != "" && cleanedHost != "" && strings.EqualFold(cleanedHost, ad.DCName) {
			resolved := ad.DCAddress
			if ip.IsValid() {
				resolved = ip.String()
			}
			return domain.RouteDecision{
				Action:     domain.ActionDirect,
				ResolvedIP: resolved,
				Reason:     fmt.Sprintf("Active Directory DC bypass (%s)", ad.DCName),
			}, true
		}
		if ad.DCAddress != "" && ip.IsValid() && ip.String() == ad.DCAddress {
			return domain.RouteDecision{
				Action:     domain.ActionDirect,
				ResolvedIP: ip.String(),
				Reason:     fmt.Sprintf("Active Directory DC IP bypass (%s)", ad.DCAddress),
			}, true
		}
	}

	// 2. Private / LAN IPv4/IPv6 subnets (RFC 1918, loopback, link-local, ULA)
	if domain.IsLocalIPv4(ip) || (ip.IsValid() && ip.Is6() && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())) {
		return domain.RouteDecision{
			Action:     domain.ActionDirect,
			ResolvedIP: ip.String(),
			Reason:     "Local / LAN network bypass",
		}, true
	}

	// 3. Standard local hostnames (localhost, *.local, *.lan, *.internal)
	if domain.IsLocalHostname(cleanedHost) {
		resolved := ""
		if ip.IsValid() {
			resolved = ip.String()
		}
		return domain.RouteDecision{
			Action:     domain.ActionDirect,
			ResolvedIP: resolved,
			Reason:     "Local hostname bypass",
		}, true
	}

	return domain.RouteDecision{}, false
}

// DefaultDecision constructs the fallback decision when no explicit rule matched.
func (e *PolicyEngine) DefaultDecision(defaultAction domain.RuleAction, resolvedIP string) domain.RouteDecision {
	return domain.RouteDecision{
		Action:     defaultAction,
		ResolvedIP: resolvedIP,
		Reason:     fmt.Sprintf("Default policy (%s)", defaultAction),
	}
}

// Zero-allocation domain suffix check.
func matchesDomain(host, ruleDomain string) bool {
	if host == ruleDomain {
		return true
	}
	diff := len(host) - len(ruleDomain)
	return diff > 1 && host[diff-1] == '.' && host[diff:] == ruleDomain
}
