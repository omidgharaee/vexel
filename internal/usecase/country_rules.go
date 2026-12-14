package usecase

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"go4.org/netipx"

	"tunnelrouter/internal/domain"
)

// Startup is offline. Import may populate a missing cache on a new machine.
func (s *GatewayService) loadCountryRule(ctx context.Context, r *domain.Rule, allowDownload bool) error {
	code, err := domain.NormalizeCountryCode(r.Target)
	if err != nil {
		return err
	}
	if err := domain.ValidateDefaultAction(r.Action); err != nil {
		return err
	}
	if s.countries == nil {
		return fmt.Errorf("country storage unavailable")
	}
	set, err := s.countries.LoadCountry(code)
	if err != nil && allowDownload {
		set, err = s.countries.DownloadCountry(ctx, code)
	}
	if err != nil {
		return err
	}
	r.Target, r.CustomIP, r.Note = code, "", strings.TrimSpace(r.Note)
	r.CountryIPs, r.CountryCount = set, len(set.Prefixes())
	return nil
}

// ApplyCountryRule downloads before taking the gateway lock so existing traffic
// continues using the last valid snapshot during a refresh.
func (s *GatewayService) ApplyCountryRule(ctx context.Context, raw string, action domain.RuleAction) (domain.Rule, error) {
	code, err := domain.NormalizeCountryCode(raw)
	if err != nil {
		return domain.Rule{}, err
	}
	if err := domain.ValidateDefaultAction(action); err != nil {
		return domain.Rule{}, err
	}
	if s.countries == nil {
		return domain.Rule{}, fmt.Errorf("country storage unavailable")
	}
	s.countryMu.Lock()
	defer s.countryMu.Unlock()
	set, err := s.countries.DownloadCountry(ctx, code)
	if err != nil {
		return domain.Rule{}, err
	}
	rule := domain.Rule{
		ID: generateID(), CreatedAt: time.Now().UTC(), Target: code,
		TargetKind: domain.TargetCountry, Enabled: true, Action: action,
		CountryIPs: set, CountryCount: len(set.Prefixes()),
	}
	s.mu.Lock()
	next := s.cfg
	next.Rules = append([]domain.Rule(nil), s.cfg.Rules...)
	idx := len(next.Rules)
	for i, old := range next.Rules {
		if old.TargetKind == domain.TargetCountry && strings.EqualFold(old.Target, code) {
			idx = i
			rule.ID, rule.CreatedAt, rule.Note = old.ID, old.CreatedAt, old.Note
			break
		}
	}
	if idx == len(next.Rules) {
		next.Rules = append(next.Rules, rule)
	} else {
		next.Rules[idx] = rule
	}
	err = s.repo.Save(next)
	if err == nil {
		s.cfg = next
	}
	s.mu.Unlock()
	if err != nil {
		return domain.Rule{}, err
	}
	if err := s.syncRoutingRuntime(ctx); err != nil {
		return rule, fmt.Errorf("rule saved, routing sync failed: %w", err)
	}
	return rule, nil
}

// Manual IP and subnet rules take precedence even when Windows or Xray
// would otherwise prefer a more specific prefix from the country file.
func countryPrefixes(country domain.Rule, rules []domain.Rule) []netip.Prefix {
	if country.CountryIPs == nil {
		return nil
	}
	var b netipx.IPSetBuilder
	b.AddSet(country.CountryIPs)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.TargetKind {
		case domain.TargetIP:
			if ip, err := netip.ParseAddr(r.Target); err == nil {
				b.Remove(ip)
			}
		case domain.TargetCIDR:
			if p, err := netip.ParsePrefix(r.Target); err == nil {
				b.RemovePrefix(p)
			}
		}
	}
	set, _ := b.IPSet()
	return set.Prefixes()
}

// Translate country exceptions at the standalone engine/Windows service
// boundary only. Standalone TUN already tunnels unmatched traffic, so preserve both
// ActionDirect and ActionBlock country rules cleanly.
func standaloneRules(rules []domain.Rule) []domain.Rule {
	out := make([]domain.Rule, 0, len(rules))
	for _, r := range rules {
		if r.TargetKind != domain.TargetCountry {
			out = append(out, r)
		} else if r.Enabled && (r.Action == domain.ActionDirect || r.Action == domain.ActionBlock) {
			for _, p := range countryPrefixes(r, rules) {
				out = append(out, domain.Rule{TargetKind: domain.TargetCIDR, Target: p.String(), Enabled: true, Action: r.Action})
			}
		}
	}
	return out
}
