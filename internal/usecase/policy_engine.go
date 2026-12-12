package usecase

import (
	"fmt"
	"net/netip"
	"strings"

	"tunnelrouter/internal/domain"
)

// PolicyEngine evaluates connection targets against configured rules deterministically.
// Precedence: Exact IP > Most-Specific CIDR > Most-Specific Domain Suffix > Default Action.
type PolicyEngine struct{}

// NewPolicyEngine returns a stateless PolicyEngine.
func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{}
}

// EvaluateHost checks domain rules first (no DNS needed), or IP/CIDR rules if host is already an IPv4 literal.
func (e *PolicyEngine) EvaluateHost(host string, rules []domain.Rule) (domain.RouteDecision, bool) {
	cleaned := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip, err := netip.ParseAddr(cleaned); err == nil && ip.Is4() {
		return e.EvaluateIP(ip, rules)
	}

	// Longest matching domain suffix wins (e.g. api.bank.ir beats bank.ir).
	var bestRule *domain.Rule
	bestLen := -1
	for i := range rules {
		r := &rules[i]
		if !r.Enabled || r.TargetKind != domain.TargetDomain {
			continue
		}
		if matchesDomain(cleaned, r.Target) && len(r.Target) > bestLen {
			bestRule = r
			bestLen = len(r.Target)
		}
	}

	if bestRule != nil {
		reason := fmt.Sprintf("Domain rule: %s", bestRule.Target)
		if bestRule.CustomIP != "" {
			reason = fmt.Sprintf("Domain rule: %s -> %s", bestRule.Target, bestRule.CustomIP)
		}
		return domain.RouteDecision{
			Action:          bestRule.Action,
			MatchedRuleID:   bestRule.ID,
			MatchedTarget:   bestRule.Target,
			MatchedRuleNote: bestRule.Note,
			ResolvedIP:      bestRule.CustomIP,
			Reason:          reason,
		}, true
	}

	return domain.RouteDecision{}, false
}

// EvaluateIP checks exact IP, longest-prefix CIDR, then country allocations.
func (e *PolicyEngine) EvaluateIP(ip netip.Addr, rules []domain.Rule) (domain.RouteDecision, bool) {
	if !ip.IsValid() || !ip.Is4() {
		return domain.RouteDecision{}, false
	}

	ipStr := ip.String()

	// 1. Exact IPv4 match
	for _, r := range rules {
		if !r.Enabled || r.TargetKind != domain.TargetIP {
			continue
		}
		if r.Target == ipStr {
			return domain.RouteDecision{
				Action:          r.Action,
				MatchedRuleID:   r.ID,
				MatchedTarget:   r.Target,
				MatchedRuleNote: r.Note,
				ResolvedIP:      ipStr,
				Reason:          fmt.Sprintf("IP rule: %s", r.Target),
			}, true
		}
	}

	// 2. Longest-prefix CIDR match
	var bestRule *domain.Rule
	bestBits := -1
	for i := range rules {
		r := &rules[i]
		if !r.Enabled || r.TargetKind != domain.TargetCIDR {
			continue
		}
		prefix, err := netip.ParsePrefix(r.Target)
		if err != nil || !prefix.Contains(ip) {
			continue
		}
		if prefix.Bits() > bestBits {
			bestRule = r
			bestBits = prefix.Bits()
		}
	}

	if bestRule != nil {
		return domain.RouteDecision{
			Action:          bestRule.Action,
			MatchedRuleID:   bestRule.ID,
			MatchedTarget:   bestRule.Target,
			MatchedRuleNote: bestRule.Note,
			ResolvedIP:      ipStr,
			Reason:          fmt.Sprintf("CIDR rule: %s", bestRule.Target),
		}, true
	}

	for _, r := range rules {
		if r.Enabled && r.TargetKind == domain.TargetCountry && r.CountryIPs != nil && r.CountryIPs.Contains(ip) {
			return domain.RouteDecision{
				Action: r.Action, MatchedRuleID: r.ID, MatchedTarget: r.Target,
				MatchedRuleNote: r.Note, ResolvedIP: ipStr,
				Reason: fmt.Sprintf("Country rule: %s", r.Target),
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

	// 1. Active Directory domain & Domain Controller bypass (even if AD domain uses a public TLD like .ir/.com)
	if ad.Joined {
		if ad.DomainName != "" && cleanedHost != "" && matchesDomain(cleanedHost, strings.ToLower(ad.DomainName)) {
			resolved := ""
			if ip.IsValid() && ip.Is4() {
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
			if ip.IsValid() && ip.Is4() {
				resolved = ip.String()
			}
			return domain.RouteDecision{
				Action:     domain.ActionDirect,
				ResolvedIP: resolved,
				Reason:     fmt.Sprintf("Active Directory DC bypass (%s)", ad.DCName),
			}, true
		}
		if ad.DCAddress != "" && ip.IsValid() && ip.Is4() && ip.String() == ad.DCAddress {
			return domain.RouteDecision{
				Action:     domain.ActionDirect,
				ResolvedIP: ip.String(),
				Reason:     fmt.Sprintf("Active Directory DC IP bypass (%s)", ad.DCAddress),
			}, true
		}
	}

	// 2. Private / LAN IPv4 subnets (RFC 1918, loopback, link-local)
	if domain.IsLocalIPv4(ip) {
		return domain.RouteDecision{
			Action:     domain.ActionDirect,
			ResolvedIP: ip.String(),
			Reason:     "Local / LAN network bypass",
		}, true
	}

	// 3. Standard local hostnames (localhost, *.local, *.lan, *.internal)
	if domain.IsLocalHostname(cleanedHost) {
		resolved := ""
		if ip.IsValid() && ip.Is4() {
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

func matchesDomain(host, ruleDomain string) bool {
	if host == ruleDomain {
		return true
	}
	return strings.HasSuffix(host, "."+ruleDomain)
}
