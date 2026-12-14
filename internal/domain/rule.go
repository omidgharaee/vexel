package domain

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go4.org/netipx"
)

// RuleAction defines how the middle-layer gateway handles matching traffic.
type RuleAction string

const (
	ActionTunnel RuleAction = "tunnel"
	ActionDirect RuleAction = "direct"
	ActionProxy  RuleAction = "proxy"
	ActionConfig RuleAction = "config"
	ActionBlock  RuleAction = "block"
)

// TargetKind identifies the syntax of a rule's target.
type TargetKind string

const (
	TargetIP      TargetKind = "ip"
	TargetCIDR    TargetKind = "cidr"
	TargetDomain  TargetKind = "domain"
	TargetCountry TargetKind = "country"
)

// Rule represents a user-defined traffic policy evaluated in the middle layer.
type Rule struct {
	ID           string        `json:"id"`
	Target       string        `json:"target"`
	TargetKind   TargetKind    `json:"targetKind"`
	Action       RuleAction    `json:"action"`
	CustomIP     string        `json:"customIp,omitempty"` // Optional fixed IPv4 for internal/split-horizon domains
	Enabled      bool          `json:"enabled"`
	Note         string        `json:"note"`
	CreatedAt    time.Time     `json:"createdAt"`
	CountryCount int           `json:"countryCount,omitempty"`
	CountryIPs   *netipx.IPSet `json:"-"` // Immutable index loaded from the local country file.
}

var countryCodePattern = regexp.MustCompile(`^[a-zA-Z]{2}$`)

func NormalizeCountryCode(raw string) (string, error) {
	code := strings.TrimSpace(raw)
	if !countryCodePattern.MatchString(code) {
		return "", ErrInvalidTarget
	}
	return strings.ToUpper(code), nil
}

// ValidateOptionalIPv4 normalizes an optional IPv4 address string (empty is valid).
func ValidateOptionalIPv4(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil || !addr.Is4() || addr.IsUnspecified() {
		return "", fmt.Errorf("%w: custom IP must be a valid IPv4 address", ErrInvalidTarget)
	}
	return addr.String(), nil
}

var domainPattern = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$`)
var tldOnlyPattern = regexp.MustCompile(`^(?:[a-zA-Z]{2,24}|xn--[a-zA-Z0-9-]{2,59})$`)
var singleLabelHostPattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// NormalizeAndClassifyTarget validates and normalizes an IP (v4/v6), CIDR (v4/v6), or domain target.
// Wildcard domain syntax (*.example.com) is normalized to example.com (suffix match).
func NormalizeAndClassifyTarget(raw string) (string, TargetKind, error) {
	return normalizeTarget(raw, false)
}

// NormalizeAndClassifyTargetWithCustomIP behaves like NormalizeAndClassifyTarget, and also permits
// single-label internal corporate hostnames (e.g. "intranet", "gitlab") when a CustomIP is provided.
func NormalizeAndClassifyTargetWithCustomIP(raw string, customIP string) (string, TargetKind, error) {
	return normalizeTarget(raw, strings.TrimSpace(customIP) != "")
}

func normalizeTarget(raw string, allowSingleLabel bool) (string, TargetKind, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", "", ErrInvalidTarget
	}

	// Parse pasted full URLs cleanly (handles userinfo, IPv6 brackets, ports, paths, queries).
	if strings.Contains(cleaned, "://") {
		u, err := url.Parse(cleaned)
		if err != nil || u.Hostname() == "" {
			return "", "", ErrInvalidTarget
		}
		cleaned = u.Hostname()
	} else {
		// Strip accidental path/query suffix or host:port when not a CIDR or bare IPv6 literal.
		if !strings.Contains(cleaned, "/") {
			if host, _, err := net.SplitHostPort(cleaned); err == nil && host != "" {
				cleaned = host
			}
		}
		cleaned = strings.TrimPrefix(strings.TrimSuffix(cleaned, "]"), "[")
	}

	if addr, err := netip.ParseAddr(cleaned); err == nil {
		addr = addr.Unmap()
		return addr.String(), TargetIP, nil
	}

	if prefix, err := netip.ParsePrefix(cleaned); err == nil {
		return prefix.Masked().String(), TargetCIDR, nil
	}

	lower := strings.ToLower(strings.TrimSuffix(cleaned, "."))
	hasLeadingDotOrWildcard := strings.HasPrefix(lower, "*.") || strings.HasPrefix(lower, ".")
	lower = strings.TrimPrefix(lower, "*.")
	lower = strings.TrimPrefix(lower, ".")
	if domainPattern.MatchString(lower) {
		return lower, TargetDomain, nil
	}
	// Allow explicit TLD suffix rules like ".ir", "*.ir", or ".xn--mgba3a4f16a".
	if hasLeadingDotOrWildcard && tldOnlyPattern.MatchString(lower) {
		return lower, TargetDomain, nil
	}
	// Allow single-label internal hostnames (e.g. "gitlab", "intranet") when backed by an explicit CustomIP.
	if allowSingleLabel && !hasLeadingDotOrWildcard && singleLabelHostPattern.MatchString(lower) {
		return lower, TargetDomain, nil
	}

	return "", "", ErrInvalidTarget
}

// ValidateAction checks whether a RuleAction is supported.
func ValidateAction(action RuleAction) error {
	switch action {
	case ActionTunnel, ActionDirect, ActionBlock:
		return nil
	default:
		return ErrInvalidAction
	}
}

// ValidateDefaultAction checks whether a default fallback policy is valid (tunnel or direct).
func ValidateDefaultAction(action RuleAction) error {
	switch action {
	case ActionTunnel, ActionDirect:
		return nil
	default:
		return ErrInvalidAction
	}
}

var (
	localLANPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	localExtraPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
	}
)

// LocalLANPrefixes returns the RFC 1918 private LAN IPv4 subnets (10/8, 172.16/12, 192.168/16).
func LocalLANPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(localLANPrefixes))
	copy(out, localLANPrefixes)
	return out
}

// IsLocalIPv4 reports whether addr belongs to private LAN, loopback, or link-local IPv4 ranges.
func IsLocalIPv4(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	for _, p := range localLANPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range localExtraPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsLocalHostname reports whether host is a local/LAN hostname (localhost, *.local, *.lan, *.internal).
func IsLocalHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".internal", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}
