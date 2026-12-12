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
