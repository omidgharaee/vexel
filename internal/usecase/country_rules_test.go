package usecase

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"go4.org/netipx"

	"tunnelrouter/internal/domain"
)

type fakeCountryStore struct {
	set     *netipx.IPSet
	offline bool
}

func (f *fakeCountryStore) LoadCountry(code string) (*netipx.IPSet, error) {
	if code != "IR" || f.set == nil {
		return nil, errors.New("missing")
	}
	return f.set, nil
}

func (f *fakeCountryStore) DownloadCountry(_ context.Context, code string) (*netipx.IPSet, error) {
	if f.offline {
		return nil, errors.New("offline")
	}
	return f.LoadCountry(code)
}

func TestCountryRuleLifecycle(t *testing.T) {
	ctx := t.Context()
	svc, _, _, _, routes := newTestGateway(t, true)
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("185.143.232.0/22"))
	b.AddPrefix(netip.MustParsePrefix("2.144.0.0/14"))
	set, _ := b.IPSet()
	store := &fakeCountryStore{set: set}
	svc.countries = store
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatal(err)
	}
	initial := len(routes.routes)
	r, err := svc.ApplyCountryRule(ctx, "ir", domain.ActionDirect)
	if err != nil || r.CountryCount != 2 || len(routes.routes) != initial+2 {
		t.Fatalf("country apply: %+v, %v, routes %v", r, err, routes.routes)
	}
	for _, host := range []string{"185.143.232.10", "bank.ir", "2.147.255.255"} {
		dec, _, _ := svc.evaluateTarget(ctx, "", host)
		if dec.MatchedRuleID != r.ID || dec.Action != domain.ActionDirect {
			t.Fatalf("%s: %+v", host, dec)
		}
	}
	if dec, _, _ := svc.evaluateTarget(ctx, "", "2.148.0.0"); dec.MatchedRuleID != "" {
		t.Fatal("matched outside range")
	}
	if n := len(standaloneRules(svc.ExportConfig().Rules)); n != 2 {
		t.Fatalf("expected two TUN direct ranges, got %d", n)
	}
	block := domain.ActionBlock
	if _, err := svc.UpdateRule(ctx, r.ID, nil, &block, nil, nil); !errors.Is(err, domain.ErrInvalidAction) {
		t.Fatal("accepted block")
	}
	updated, err := svc.ApplyCountryRule(ctx, "IR", domain.ActionTunnel)
	if err != nil || updated.ID != r.ID || len(svc.ExportConfig().Rules) != 1 {
		t.Fatalf("expected in-place update: %+v, %v", updated, err)
	}
	for _, route := range routes.routes {
		if set.Contains(route.Destination.Addr()) && route.InterfaceIndex != 20 {
			t.Fatalf("unexpected route: %+v", route)
		}
	}
	store.offline = true
	if _, err := svc.ApplyCountryRule(ctx, "IR", domain.ActionDirect); err == nil {
		t.Fatal("offline refresh succeeded")
	}
	cfg := svc.ExportConfig()
	if len(standaloneRules(cfg.Rules)) != 0 || cfg.Rules[0].Action != domain.ActionTunnel {
		t.Fatal("unexpected standalone bypass")
	}
	data, err := json.Marshal(cfg)
	if err != nil || strings.Contains(string(data), "185.143.232.0") {
		t.Fatalf("expected metadata only: %v", err)
	}
	var saved domain.AppConfig
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewGatewayService(GatewayDeps{Repo: &fakeRepo{cfg: saved}, Countries: store})
	if err != nil {
		t.Fatal(err)
	}
	dec, _, _ := restarted.evaluateTarget(ctx, "", "185.143.232.10")
	if dec.MatchedRuleID != r.ID || dec.Action != domain.ActionTunnel {
		t.Fatalf("offline restart: %+v", dec)
	}
	off := false
	if _, err := svc.UpdateRule(ctx, r.ID, &off, nil, nil, nil); err != nil || len(routes.routes) != initial {
		t.Fatalf("disable did not remove routes: %v", err)
	}
	if err := svc.DeleteRule(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.ImportConfig(ctx, saved); err != nil {
		t.Fatal(err)
	}
	if got := svc.ExportConfig().Rules; len(got) != 1 || got[0].CountryIPs == nil {
		t.Fatalf("import lost country: %+v", got)
	}
}

func TestCountryManualExceptions(t *testing.T) {
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("2.144.0.0/14"))
	set, _ := b.IPSet()
	rules := []domain.Rule{
		{TargetKind: domain.TargetCountry, Target: "IR", Enabled: true, Action: domain.ActionDirect, CountryIPs: set},
		{TargetKind: domain.TargetIP, Target: "2.144.0.5", Enabled: true, Action: domain.ActionTunnel},
		{TargetKind: domain.TargetCIDR, Target: "2.146.0.0/16", Enabled: true, Action: domain.ActionTunnel},
	}
	for _, list := range [][]domain.Rule{rules, standaloneRules(rules)} {
		for ip, want := range map[string]domain.RuleAction{"2.144.0.5": domain.ActionTunnel, "2.146.1.1": domain.ActionTunnel, "2.144.0.6": domain.ActionDirect} {
			if dec, ok := NewPolicyEngine().EvaluateIP(netip.MustParseAddr(ip), list); !ok || dec.Action != want {
				t.Errorf("%s: %+v", ip, dec)
			}
		}
	}
}

func TestCountryRefreshReplacesEqualSizedTable(t *testing.T) {
	svc, _, _, _, routes := newTestGateway(t, true)
	store := &fakeCountryStore{}
	svc.countries = store
	if err := svc.SetTransparentMode(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	apply := func(prefix string) domain.Rule {
		t.Helper()
		var b netipx.IPSetBuilder
		b.AddPrefix(netip.MustParsePrefix(prefix))
		store.set, _ = b.IPSet()
		rule, err := svc.ApplyCountryRule(t.Context(), "IR", domain.ActionDirect)
		if err != nil {
			t.Fatal(err)
		}
		return rule
	}
	check := func(host string, want bool) {
		t.Helper()
		dec, _, _ := svc.evaluateTarget(t.Context(), "", host)
		if (dec.MatchedTarget == "IR") != want {
			t.Errorf("%s: expected country match %v, got %+v", host, want, dec)
		}
	}
	first := apply("2.144.0.0/14")
	check("2.144.0.1", true)
	check("bank.ir", false)
	next := apply("185.143.232.0/22")
	if first.ID != next.ID || first.CountryCount != next.CountryCount {
		t.Fatal("expected in-place refresh with identical prefix count")
	}
	check("2.144.0.1", false)
	check("185.143.232.10", true)
	check("bank.ir", true)
	installed := false
	for _, r := range routes.routes {
		if r.Destination.Contains(netip.MustParseAddr("2.144.0.1")) {
			t.Fatal("old country route still installed")
		}
		if r.Destination.Contains(netip.MustParseAddr("185.143.232.10")) && r.InterfaceIndex == 28 {
			installed = true
		}
	}
	if !installed {
		t.Fatal("new country route not installed on the direct adapter")
	}
}

func TestCountryRuleChangesReportSyncFailure(t *testing.T) {
	svc, _, _, _, _ := newTestGateway(t, false)
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("2.144.0.0/14"))
	set, _ := b.IPSet()
	svc.countries = &fakeCountryStore{set: set}
	svc.cfg.TransparentEnabled = true // Simulate losing access to VexelService.
	check := func(err error) {
		t.Helper()
		var syncErr *RuleSyncError
		if !errors.As(err, &syncErr) || !errors.Is(err, domain.ErrNotAdmin) {
			t.Fatalf("expected a saved change with a permission failure, got %v", err)
		}
	}
	rule, err := svc.ApplyCountryRule(t.Context(), "IR", domain.ActionDirect)
	check(err)
	for _, enabled := range []bool{false, true} {
		_, err := svc.UpdateRule(t.Context(), rule.ID, &enabled, nil, nil, nil)
		check(err)
		if svc.ExportConfig().Rules[0].Enabled != enabled {
			t.Fatal("saved state differs from the requested change")
		}
	}
	check(svc.DeleteRule(t.Context(), rule.ID))
	if len(svc.ExportConfig().Rules) != 0 {
		t.Fatal("deletion was not saved")
	}
}

type partialRouteHelper struct{ fakeHelperService }

func (h *partialRouteHelper) SyncTransparent(context.Context, []domain.SessionRoute, string, []string, []string, []string) ([]domain.SessionRoute, []string, []string, error) {
	return nil, nil, []string{"failed to install route"}, nil
}

func TestCountryRulePartialServiceInstall(t *testing.T) {
	svc, _, _, _, _ := newTestGateway(t, false)
	svc.transparent.SetHelperService(&partialRouteHelper{fakeHelperService{available: true}})
	svc.cfg.TransparentEnabled = true
	svc.cfg.BypassLocalNetworks = false
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("2.144.0.0/14"))
	set, _ := b.IPSet()
	svc.countries = &fakeCountryStore{set: set}
	_, err := svc.ApplyCountryRule(t.Context(), "IR", domain.ActionDirect)
	var syncErr *RuleSyncError
	if !errors.As(err, &syncErr) {
		t.Fatalf("missing route was reported as success: %v", err)
	}
}

type failingRouteTable struct{ err error }

func (r failingRouteTable) AddIPv4Route(domain.SessionRoute) error    { return r.err }
func (r failingRouteTable) DeleteIPv4Route(domain.SessionRoute) error { return r.err }

func TestCountryRouteInstallAndRemovalErrors(t *testing.T) {
	svc, _, _, _, _ := newTestGateway(t, true)
	svc.cfg.TransparentEnabled = true
	svc.cfg.BypassLocalNetworks = false
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("2.144.0.0/14"))
	set, _ := b.IPSet()
	svc.countries = &fakeCountryStore{set: set}
	fail := errors.New("Windows route operation failed")
	svc.transparent.table = failingRouteTable{err: fail}
	rule, err := svc.ApplyCountryRule(t.Context(), "IR", domain.ActionDirect)
	if !errors.Is(err, fail) {
		t.Fatalf("expected failed installation, got %v", err)
	}
	svc.transparent.table = failingRouteTable{}
	if err := svc.syncRoutingRuntime(t.Context()); err != nil {
		t.Fatal(err)
	}
	svc.transparent.table = failingRouteTable{err: fail}
	if err := svc.DeleteRule(t.Context(), rule.ID); !errors.Is(err, fail) {
		t.Fatalf("expected failed removal, got %v", err)
	}
}
