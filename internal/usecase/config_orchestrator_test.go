package usecase

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"tunnelrouter/internal/domain"
)

type fakeConfigParser struct{}

func (f *fakeConfigParser) ParseInput(raw string, subscriptionID string) ([]domain.ProxyConfig, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var out []domain.ProxyConfig
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		name := l
		if idx := strings.LastIndexByte(l, '#'); idx >= 0 {
			name = l[idx+1:]
		}
		out = append(out, domain.ProxyConfig{
			Name:           name,
			Protocol:       "vless",
			Server:         "example.com",
			Port:           443,
			RawURI:         l,
			SubscriptionID: subscriptionID,
			Enabled:        true,
		})
	}
	if len(out) == 0 {
		return nil, domain.ErrInvalidConfigURI
	}
	return out, nil
}

type fakeSubFetcher struct {
	body []byte
	meta domain.SubscriptionFetchMeta
	err  error
}

func (f *fakeSubFetcher) Fetch(_ context.Context, _ string) ([]byte, domain.SubscriptionFetchMeta, error) {
	return f.body, f.meta, f.err
}

type fakeConfigEngine struct {
	probeFn    func(cfg domain.ProxyConfig, targetURL string) domain.ConfigHealthResult
	dialFn     func(cfg domain.ProxyConfig, host, port string) (net.Conn, error)
	swappedTo  string
	tunActive  bool
	tunMode    domain.CoreMode
	lastRules  []domain.Rule
	startCount int
	ksActive   bool
	ksCalls    int
	ksLastHost string
}

func (f *fakeConfigEngine) DialThroughConfig(_ context.Context, cfg domain.ProxyConfig, _ string, _, host, port string) (net.Conn, error) {
	if f.dialFn != nil {
		return f.dialFn(cfg, host, port)
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (f *fakeConfigEngine) ProbeConfig(_ context.Context, cfg domain.ProxyConfig, _ string, targetURL string, _ []string) domain.ConfigHealthResult {
	if f.probeFn != nil {
		return f.probeFn(cfg, targetURL)
	}
	return domain.ConfigHealthResult{
		ConfigID:   cfg.ID,
		Reachable:  true,
		LatencyMs:  50,
		StatusCode: 204,
		StatusText: "204 No Content",
		TargetURL:  targetURL,
		TestedAt:   time.Now().UTC(),
	}
}

func (f *fakeConfigEngine) StartStandalone(_ context.Context, mode domain.CoreMode, _ domain.ProxyConfig, _ *domain.NetworkAdapter, rules []domain.Rule, _ []domain.AppRule, _ bool, _ bool, _ domain.ActiveDirectoryInfo) (string, error) {
	f.startCount++
	f.lastRules = append([]domain.Rule(nil), rules...)
	f.tunMode = mode
	if mode == domain.CoreModeTunnel || mode == domain.CoreModeHybrid {
		f.tunActive = true
		return "Vexel-VPN", nil
	}
	f.tunActive = false
	return "", nil
}

func (f *fakeConfigEngine) TUNStats() domain.TUNStats { return domain.TUNStats{} }

func (f *fakeConfigEngine) HotSwapStandaloneConfig(_ context.Context, cfg domain.ProxyConfig, _ string) error {
	f.swappedTo = cfg.Name
	return nil
}

func (f *fakeConfigEngine) StopStandalone(_ context.Context) error {
	f.tunActive = false
	return nil
}

func (f *fakeConfigEngine) SetKillSwitch(_ context.Context, enabled bool, _ *domain.NetworkAdapter, serverHost string, _ []domain.Rule, _ bool, _ domain.ActiveDirectoryInfo) error {
	f.ksCalls++
	f.ksActive = enabled
	f.ksLastHost = serverHost
	return nil
}

func (f *fakeConfigEngine) Close() error {
	f.ksActive = false
	return nil
}

type fakeSysProxy struct {
	active bool
	addr   string
}

func (f *fakeSysProxy) Enable(proxyAddr string) error {
	f.active = true
	f.addr = proxyAddr
	return nil
}

func (f *fakeSysProxy) Restore() error {
	f.active = false
	f.addr = ""
	return nil
}

func (f *fakeSysProxy) IsActive() bool { return f.active }

func newTestGatewayWithConfigs(t *testing.T, isAdmin bool, engine *fakeConfigEngine, subFetcher *fakeSubFetcher, sysProxy *fakeSysProxy) *GatewayService {
	t.Helper()
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters:     &fakeAdapters{list: []domain.NetworkAdapter{{Index: 2, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.10"}}}},
		Dialer:       &fakeDialer{},
		Proxy:        &fakeProxy{},
		Privilege:    &fakePriv{admin: isAdmin},
		Repo:         repo,
		ConfigParser: &fakeConfigParser{},
		SubFetcher:   subFetcher,
		ConfigEngine: engine,
		SystemProxy:  sysProxy,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}
	return svc
}

func TestConfigGeoBlockingAndAutoFailoverMidConnection(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{
		body: []byte("vless://a@example.com:443#Node-IR-Fast\nvless://b@example.com:443#Node-DE-Good\nvless://c@example.com:443#Node-US-Backup"),
		meta: domain.SubscriptionFetchMeta{Title: "MySub"},
	}
	dialCount := 0
	engine := &fakeConfigEngine{
		probeFn: func(cfg domain.ProxyConfig, targetURL string) domain.ConfigHealthResult {
			switch cfg.Name {
			case "Node-IR-Fast":
				return domain.ConfigHealthResult{ConfigID: cfg.ID, Reachable: true, LatencyMs: 15, GeoBlocked: true, CountryCode: "IR", GeoReason: "لوکیشن محدود", TargetURL: targetURL, TestedAt: time.Now()}
			case "Node-DE-Good":
				return domain.ConfigHealthResult{ConfigID: cfg.ID, Reachable: true, LatencyMs: 45, GeoBlocked: false, CountryCode: "DE", StatusCode: 204, TargetURL: targetURL, TestedAt: time.Now()}
			default:
				return domain.ConfigHealthResult{ConfigID: cfg.ID, Reachable: true, LatencyMs: 90, GeoBlocked: false, CountryCode: "US", StatusCode: 204, TargetURL: targetURL, TestedAt: time.Now()}
			}
		},
		dialFn: func(cfg domain.ProxyConfig, host, port string) (net.Conn, error) {
			dialCount++
			if cfg.Name == "Node-DE-Good" {
				return nil, errors.New("upstream EOF mid-connection")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	sysProxy := &fakeSysProxy{}
	svc := newTestGatewayWithConfigs(t, false, engine, subFetcher, sysProxy)

	// 1. Add subscription -> 3 nodes added, unlimited
	sub, nodes, err := svc.Configs().AddSubscription(ctx, "", "https://sub.example.com/feed")
	if err != nil || len(nodes) != 3 || sub.NodeCount != 3 {
		t.Fatalf("AddSubscription failed: len=%d err=%v", len(nodes), err)
	}

	// 2. Also add unlimited manual single configs
	added, err := svc.Configs().AddConfigsRaw(ctx, "vless://d@example.com:443#Manual-NL")
	if err != nil || len(added) != 1 {
		t.Fatalf("AddConfigsRaw failed: added=%d err=%v", len(added), err)
	}

	// 3. Initial selection skips GeoBlocked Node-IR-Fast (15ms) and picks Node-DE-Good (45ms)!
	//    When Node-DE-Good returns EOF on dial, DialViaConfig automatically fails over to Node-US-Backup (90ms) or Manual-NL!
	conn, used, err := svc.Configs().DialViaConfig(ctx, "app-1", domain.AppConfigAuto, "", "", "google.com", "443")
	if err != nil {
		t.Fatalf("DialViaConfig failover failed: %v", err)
	}
	_ = conn.Close()
	if used.Name == "Node-IR-Fast" || used.Name == "Node-DE-Good" {
		t.Fatalf("expected failover away from GeoBlocked/Dead nodes, got %q", used.Name)
	}

	st, appActive, _ := svc.Configs().Status()
	if st.FailoverCount < 1 || appActive["app-1"] != used.ID {
		t.Fatalf("expected FailoverCount >= 1 and active map updated, count=%d active=%q", st.FailoverCount, appActive["app-1"])
	}

	// 4. Fastest mode (used by Standalone Auto and optional App fastest mode) picks the fastest reachable server (Node-IR-Fast at 15ms) regardless of geo-block.
	fastConn, fastUsed, err := svc.Configs().DialViaConfig(ctx, "standalone", domain.AppConfigFastest, "", "", "google.com", "443")
	if err != nil {
		t.Fatalf("DialViaConfig fastest failed: %v", err)
	}
	_ = fastConn.Close()
	if fastUsed.Name != "Node-IR-Fast" {
		t.Fatalf("expected fastest mode to select Node-IR-Fast (15ms), got %q", fastUsed.Name)
	}
}

func TestStandaloneCoreModesAndSubscriptionAutoUpdateSettings(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{}
	engine := &fakeConfigEngine{}
	sysProxy := &fakeSysProxy{}

	// Non-admin cannot start TUN/Hybrid, but CAN start Proxy-only standalone + AllowLAN!
	nonAdminSvc := newTestGatewayWithConfigs(t, false, engine, subFetcher, sysProxy)
	if _, err := nonAdminSvc.Configs().AddConfigsRaw(ctx, "vless://x@example.com:443#Node-1"); err != nil {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}

	proxyMode := domain.CoreModeProxy
	setSys := true
	allowLAN := true
	autoOff := false
	mins := 120
	if err := nonAdminSvc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreMode:             &proxyMode,
		CoreSetSystemProxy:   &setSys,
		CoreAllowLAN:         &allowLAN,
		SubAutoUpdateEnabled: &autoOff,
		SubAutoUpdateMinutes: &mins,
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	if err := nonAdminSvc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone proxy-only failed: %v", err)
	}
	if !sysProxy.IsActive() || engine.tunActive {
		t.Fatalf("expected sysProxy active and TUN inactive in proxy-only mode")
	}
	if sysProxy.addr != "127.0.0.1:10908" {
		t.Fatalf("expected Windows system proxy to remain loopback 127.0.0.1:10908 even with AllowLAN, got %q", sysProxy.addr)
	}
	naSnap, _ := nonAdminSvc.Status()
	if !naSnap.CoreAllowLAN || !naSnap.CoreStatus.AllowLAN || len(naSnap.CoreStatus.LANProxyAddrs) == 0 || naSnap.CoreStatus.LANProxyAddrs[0] != "192.168.1.10:10908" {
		t.Fatalf("expected LANProxyAddrs to include 192.168.1.10:10908, got allow=%v addrs=%v", naSnap.CoreStatus.AllowLAN, naSnap.CoreStatus.LANProxyAddrs)
	}

	// Switching to Hybrid without Admin returns ErrNotAdmin
	hybridMode := domain.CoreModeHybrid
	if err := nonAdminSvc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{CoreMode: &hybridMode}); !errors.Is(err, domain.ErrNotAdmin) {
		t.Fatalf("expected ErrNotAdmin for Hybrid without admin, got %v", err)
	}

	// Admin CAN start Hybrid mode (BOTH Wintun TUN + Proxy!)
	adminSvc := newTestGatewayWithConfigs(t, true, engine, subFetcher, sysProxy)
	_, _ = adminSvc.Configs().AddConfigsRaw(ctx, "vless://x@example.com:443#Node-1")
	_ = adminSvc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{CoreMode: &hybridMode, CoreSetSystemProxy: &setSys})
	if err := adminSvc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone hybrid as admin failed: %v", err)
	}
	snap, _ := adminSvc.Status()
	if !snap.CoreStatus.Active || !snap.CoreStatus.TunnelActive || !snap.CoreStatus.ProxyActive || snap.CoreStatus.TunInterface != "Vexel-VPN" {
		t.Fatalf("expected Hybrid CoreStatus active with TUN+Proxy, got %+v", snap.CoreStatus)
	}
	if snap.SubAutoUpdateEnabled != true || snap.SubAutoUpdateMinutes != 360 {
		t.Fatalf("expected default sub auto-update true/360, got %v/%d", snap.SubAutoUpdateEnabled, snap.SubAutoUpdateMinutes)
	}
}

func TestUpdateSubscriptionChangesNameAndURLAndReFetchesNodes(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{
		body: []byte("vless://a@example.com:443#Node-1\nvless://b@example.com:443#Node-2"),
	}
	svc := newTestGatewayWithConfigs(t, false, &fakeConfigEngine{}, subFetcher, &fakeSysProxy{})

	sub, _, err := svc.Configs().AddSubscription(ctx, "Old Name", "https://old.example.com/sub")
	if err != nil {
		t.Fatalf("AddSubscription failed: %v", err)
	}

	subFetcher.body = []byte("vless://a@example.com:443#Node-1\nvless://c@example.com:443#Node-3\nvless://d@example.com:443#Node-4")
	newName := "New Sub Name"
	newURL := "https://new.example.com/sub"
	updated, err := svc.Configs().UpdateSubscription(ctx, sub.ID, nil, &newName, &newURL)
	if err != nil {
		t.Fatalf("UpdateSubscription failed: %v", err)
	}
	if updated.Name != newName || updated.URL != newURL || updated.NodeCount != 3 {
		t.Fatalf("unexpected updated subscription: %+v", updated)
	}
}

func TestDeleteActiveConfigOrSubscriptionDisconnectsStandalone(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{
		body: []byte("vless://a@example.com:443#Sub-Node-1\nvless://b@example.com:443#Sub-Node-2"),
	}
	engine := &fakeConfigEngine{}
	sysProxy := &fakeSysProxy{}
	svc := newTestGatewayWithConfigs(t, true, engine, subFetcher, sysProxy)

	manual, err := svc.Configs().AddConfigsRaw(ctx, "vless://m@example.com:443#Manual-Node")
	if err != nil || len(manual) != 1 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}
	selMode := domain.CoreSelectManual
	selID := manual[0].ID
	coreMode := domain.CoreModeProxy
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreMode:             &coreMode,
		CoreSelectionMode:    &selMode,
		CoreSelectedConfigID: &selID,
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	if err := svc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone failed: %v", err)
	}
	if err := svc.Configs().DeleteConfig(ctx, manual[0].ID); err != nil {
		t.Fatalf("DeleteConfig failed: %v", err)
	}
	st, _, _ := svc.Configs().Status()
	if st.Active {
		t.Fatalf("expected standalone connection to disconnect when active config is deleted")
	}

	sub, nodes, err := svc.Configs().AddSubscription(ctx, "Sub", "https://example.com/sub")
	if err != nil || len(nodes) == 0 {
		t.Fatalf("AddSubscription failed: %v", err)
	}
	subNodeID := nodes[0].ID
	_ = svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreSelectionMode:    &selMode,
		CoreSelectedConfigID: &subNodeID,
	})
	if err := svc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone sub failed: %v", err)
	}
	if err := svc.Configs().DeleteSubscription(ctx, sub.ID); err != nil {
		t.Fatalf("DeleteSubscription failed: %v", err)
	}
	st, _, _ = svc.Configs().Status()
	if st.Active {
		t.Fatalf("expected standalone connection to disconnect when active subscription is deleted")
	}
}

func TestTestConfigsByIDsOnlyProbesRequestedSubset(t *testing.T) {
	ctx := context.Background()
	probed := make(map[string]bool)
	engine := &fakeConfigEngine{
		probeFn: func(cfg domain.ProxyConfig, _ string) domain.ConfigHealthResult {
			return domain.ConfigHealthResult{
				ConfigID:    cfg.ID,
				Reachable:   true,
				CountryCode: "DE",
				LatencyMs:   55,
			}
		},
	}
	svc := newTestGatewayWithConfigs(t, false, engine, &fakeSubFetcher{}, &fakeSysProxy{})
	added, err := svc.Configs().AddConfigsRaw(ctx, "vless://a@example.com:443#DE-1\nvless://b@example.com:443#US-2")
	if err != nil || len(added) != 2 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}
	res, err := svc.Configs().TestConfigsByIDs(ctx, []string{added[0].ID}, "")
	if err != nil {
		t.Fatalf("TestConfigsByIDs failed: %v", err)
	}
	for _, r := range res {
		probed[r.ConfigID] = true
	}
	if len(res) != 1 || !probed[added[0].ID] || probed[added[1].ID] {
		t.Fatalf("expected only %s to be probed, got %+v", added[0].ID, res)
	}
}

func TestRuleChangesAutoSyncActiveStandaloneTUNWithoutSwitchingNode(t *testing.T) {
	ctx := context.Background()
	engine := &fakeConfigEngine{}
	svc := newTestGatewayWithConfigs(t, true, engine, &fakeSubFetcher{}, &fakeSysProxy{})

	nodes, err := svc.Configs().AddConfigsRaw(ctx, "vless://a@example.com:443#Node-A\nvless://b@example.com:443#Node-B")
	if err != nil || len(nodes) != 2 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}
	tunMode := domain.CoreModeTunnel
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{CoreMode: &tunMode}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	if err := svc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone failed: %v", err)
	}
	stBefore, _, _ := svc.Configs().Status()
	startCountBefore := engine.startCount

	rule, err := svc.AddRule(ctx, "internal.corp.local", domain.ActionDirect, "corp", "192.168.10.20")
	if err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	if engine.startCount != startCountBefore+1 || len(engine.lastRules) != 1 || engine.lastRules[0].Target != "internal.corp.local" {
		t.Fatalf("expected AddRule to sync TUN rules immediately, count=%d rules=%+v", engine.startCount, engine.lastRules)
	}

	bulkRes, err := svc.AddRulesBulk(ctx, []string{"a.example.org", "b.example.org"}, domain.ActionDirect, "bulk")
	if err != nil || len(bulkRes.Added) != 2 {
		t.Fatalf("AddRulesBulk failed: %v", err)
	}
	if engine.startCount != startCountBefore+2 || len(engine.lastRules) != 3 {
		t.Fatalf("expected AddRulesBulk to sync TUN once for batch, count=%d len=%d", engine.startCount, len(engine.lastRules))
	}

	newAct := domain.ActionBlock
	if _, err := svc.UpdateRule(ctx, rule.ID, nil, &newAct, nil, nil); err != nil {
		t.Fatalf("UpdateRule failed: %v", err)
	}
	if engine.startCount != startCountBefore+3 || engine.lastRules[0].Action != domain.ActionBlock {
		t.Fatalf("expected UpdateRule to sync TUN rules, action=%s", engine.lastRules[0].Action)
	}

	if err := svc.DeleteRule(ctx, rule.ID); err != nil {
		t.Fatalf("DeleteRule failed: %v", err)
	}
	if engine.startCount != startCountBefore+4 || len(engine.lastRules) != 2 {
		t.Fatalf("expected DeleteRule to sync TUN rules, len=%d", len(engine.lastRules))
	}

	stAfter, _, _ := svc.Configs().Status()
	if !stAfter.Active || stAfter.ActiveConfigID != stBefore.ActiveConfigID {
		t.Fatalf("expected active node %q preserved across rule sync, got %q", stBefore.ActiveConfigID, stAfter.ActiveConfigID)
	}
}

func TestMidConnectionSwitchAutoToManualAndCountryUpdate(t *testing.T) {
	ctx := context.Background()
	engine := &fakeConfigEngine{
		probeFn: func(cfg domain.ProxyConfig, targetURL string) domain.ConfigHealthResult {
			cc := "DE"
			lat := int64(80)
			if strings.Contains(cfg.Name, "NL") {
				cc = "NL"
				lat = 220
			}
			return domain.ConfigHealthResult{
				ConfigID:    cfg.ID,
				Reachable:   true,
				CountryCode: cc,
				LatencyMs:   lat,
				StatusCode:  204,
				TargetURL:   targetURL,
				TestedAt:    time.Now().UTC(),
			}
		},
	}
	svc := newTestGatewayWithConfigs(t, true, engine, &fakeSubFetcher{}, &fakeSysProxy{})

	nodes, err := svc.Configs().AddConfigsRaw(ctx, "vless://a@example.com:443#Fast-DE\nvless://b@example.com:443#Slow-NL")
	if err != nil || len(nodes) != 2 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}

	tunMode := domain.CoreModeTunnel
	autoSel := domain.CoreSelectAuto
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreMode:          &tunMode,
		CoreSelectionMode: &autoSel,
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	if err := svc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone failed: %v", err)
	}

	st1, _, _ := svc.Configs().Status()
	if st1.ActiveConfigID != nodes[0].ID || st1.ActiveCountry != "DE" {
		t.Fatalf("expected Auto to connect to Fast-DE (%s), got %+v", nodes[0].ID, st1)
	}

	// Simulate user switching Auto -> Manual (initially same node) and then picking Slow-NL mid-connection.
	manSel := domain.CoreSelectManual
	firstID := nodes[0].ID
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreSelectionMode:    &manSel,
		CoreSelectedConfigID: &firstID,
	}); err != nil {
		t.Fatalf("switch Auto->Manual failed: %v", err)
	}

	nlID := nodes[1].ID
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreSelectionMode:    &manSel,
		CoreSelectedConfigID: &nlID,
	}); err != nil {
		t.Fatalf("switch Manual node to Slow-NL failed: %v", err)
	}

	st2, _, _ := svc.Configs().Status()
	if st2.ActiveConfigID != nlID || st2.ActiveCountry != "NL" || engine.swappedTo != "Slow-NL" {
		t.Fatalf("expected mid-connection hot-swap to Slow-NL (%s / NL), got status=%+v swappedTo=%q", nlID, st2, engine.swappedTo)
	}
}

func TestLaunchAppWithProxyRequiresHealthyUnrestrictedConfig(t *testing.T) {
	ctx := context.Background()
	allowUnrestricted := false
	engine := &fakeConfigEngine{
		probeFn: func(cfg domain.ProxyConfig, targetURL string) domain.ConfigHealthResult {
			if strings.Contains(cfg.Name, "DE") && allowUnrestricted {
				return domain.ConfigHealthResult{
					ConfigID:    cfg.ID,
					Reachable:   true,
					CountryCode: "DE",
					LatencyMs:   75,
					StatusCode:  204,
					TargetURL:   targetURL,
					TestedAt:    time.Now().UTC(),
				}
			}
			// Geo-blocked IR node
			return domain.ConfigHealthResult{
				ConfigID:    cfg.ID,
				Reachable:   true,
				GeoBlocked:  true,
				GeoReason:   "restricted region IR",
				CountryCode: "IR",
				LatencyMs:   25,
				StatusCode:  204,
				TargetURL:   targetURL,
				TestedAt:    time.Now().UTC(),
			}
		},
	}

	launcher := &fakeLauncher{}
	procInsp := &fakeProcessInspector{
		procs: []domain.ProcessInfo{{PID: 5001, ExeName: "app.exe", ExePath: `C:\Apps\app.exe`}},
	}
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters:     &fakeAdapters{list: []domain.NetworkAdapter{{Index: 2, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.10"}}}},
		Processes:    procInsp,
		Dialer:       &fakeDialer{},
		Proxy:        &fakeProxy{},
		Launcher:     launcher,
		Repo:         repo,
		ConfigParser: &fakeConfigParser{},
		SubFetcher:   &fakeSubFetcher{},
		ConfigEngine: engine,
		SystemProxy:  &fakeSysProxy{},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	if _, err := svc.Configs().AddConfigsRaw(ctx, "vless://ir@example.com:443#Node-IR\nvless://de@example.com:443#Node-DE"); err != nil {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}

	rule, err := svc.AddAppRule(ctx, domain.AppRule{
		Name:       "TargetApp",
		ExeName:    "app.exe",
		ExePath:    `C:\Apps\app.exe`,
		Action:     domain.ActionConfig,
		ConfigMode: domain.AppConfigAuto,
	})
	if err != nil {
		t.Fatalf("AddAppRule failed: %v", err)
	}

	// 1. Only geo-blocked IR / unavailable nodes -> must NOT terminate running app or launch it!
	_, _, err = svc.LaunchAppWithProxy(rule.ID)
	if !errors.Is(err, domain.ErrNoHealthyConfig) {
		t.Fatalf("expected ErrNoHealthyConfig when no unrestricted config exists, got: %v", err)
	}
	if launcher.lastTerminated != "" || launcher.lastExe != "" {
		t.Fatalf("app must NOT be terminated or launched without a valid config, got launcher=%+v", launcher)
	}

	// 2. Once an unrestricted DE node becomes healthy -> pre-selects it and launches the app!
	allowUnrestricted = true
	addr, restarted, err := svc.LaunchAppWithProxy(rule.ID)
	if err != nil {
		t.Fatalf("LaunchAppWithProxy failed once DE node healthy: %v", err)
	}
	if !restarted || launcher.lastTerminated != "app.exe" || launcher.lastExe != `C:\Apps\app.exe` || addr == "" {
		t.Fatalf("expected app to be terminated and relaunched cleanly, restarted=%v addr=%q launcher=%+v", restarted, addr, launcher)
	}
}

func TestConfigFavoritePersistsAcrossSubscriptionRefresh(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{
		body: []byte("vless://1@example.com:443#Node-One\nvless://2@example.com:443#Node-Two"),
	}
	svc := newTestGatewayWithConfigs(t, false, &fakeConfigEngine{}, subFetcher, &fakeSysProxy{})

	sub, nodes, err := svc.Configs().AddSubscription(ctx, "TestSub", "https://example.com/sub")
	if err != nil || len(nodes) != 2 {
		t.Fatalf("AddSubscription failed: %v", err)
	}

	fav := true
	updated, err := svc.Configs().UpdateConfig(ctx, nodes[1].ID, nil, &fav, nil, nil)
	if err != nil || !updated.Favorite {
		t.Fatalf("expected UpdateConfig to set Favorite=true, got %+v err=%v", updated, err)
	}

	if _, err := svc.Configs().RefreshSubscription(ctx, sub.ID); err != nil {
		t.Fatalf("RefreshSubscription failed: %v", err)
	}

	snap, err := svc.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if len(snap.Configs) != 2 {
		t.Fatalf("expected 2 configs after refresh, got %d", len(snap.Configs))
	}
	if snap.Configs[0].Favorite || !snap.Configs[1].Favorite {
		t.Fatalf("expected favorite flag preserved only on Node-Two, got [0]=%v [1]=%v", snap.Configs[0].Favorite, snap.Configs[1].Favorite)
	}
}

func TestManualSelectedConfigPersistsAcrossSubscriptionUpdateWithChangedParams(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{
		body: []byte("vless://1@de1.example.com:443?security=tls&sni=a#Germany-DE\nvless://2@fr1.example.com:443?security=tls#France-FR"),
	}
	svc := newTestGatewayWithConfigs(t, false, &fakeConfigEngine{}, subFetcher, &fakeSysProxy{})

	sub, nodes, err := svc.Configs().AddSubscription(ctx, "TestSub", "https://example.com/sub")
	if err != nil || len(nodes) != 2 {
		t.Fatalf("AddSubscription failed: %v", err)
	}

	// Select France-FR as Manual config.
	manSel := domain.CoreSelectManual
	selectedID := nodes[1].ID
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreSelectionMode:    &manSel,
		CoreSelectedConfigID: &selectedID,
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	// Provider updates the query parameter/fragment on the exact same node (different RawURI!).
	subFetcher.body = []byte("vless://1@de1.example.com:443?security=tls&sni=a#Germany-DE\nvless://2@fr1.example.com:443?security=tls&fp=chrome#France-FR")
	if _, err := svc.Configs().RefreshSubscription(ctx, sub.ID); err != nil {
		t.Fatalf("RefreshSubscription failed: %v", err)
	}

	snap, err := svc.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if snap.CoreSelectedConfigID != selectedID {
		t.Fatalf("expected CoreSelectedConfigID=%q preserved, got %q", selectedID, snap.CoreSelectedConfigID)
	}
	found := false
	for _, c := range snap.Configs {
		if c.ID == selectedID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected refreshed config list to still include node with preserved ID %q, got %+v", selectedID, snap.Configs)
	}
}

func TestCoreKillSwitchEnablePersistAcrossDisconnectAndDisableOnExit(t *testing.T) {
	ctx := context.Background()
	engine := &fakeConfigEngine{}
	svc := newTestGatewayWithConfigs(t, true, engine, nil, &fakeSysProxy{})

	added, err := svc.Configs().AddConfigsRaw(ctx, "vless://uuid@1.2.3.4:443#Node-DE")
	if err != nil || len(added) != 1 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}

	mode := domain.CoreModeHybrid
	ksOn := true
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{
		CoreMode:       &mode,
		CoreKillSwitch: &ksOn,
	}); err != nil {
		t.Fatalf("UpdateSettings(ksOn) failed: %v", err)
	}

	// Connecting TUN with Kill-Switch enabled activates firewall rule with server host.
	if err := svc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone failed: %v", err)
	}
	if !engine.ksActive || engine.ksLastHost != "example.com" {
		t.Fatalf("expected Kill-Switch active for example.com, got active=%v host=%q", engine.ksActive, engine.ksLastHost)
	}
	snap, _ := svc.Status()
	if !snap.CoreKillSwitch || !snap.CoreStatus.KillSwitchActive {
		t.Fatalf("expected snapshot CoreKillSwitch & KillSwitchActive true, got %v / %v", snap.CoreKillSwitch, snap.CoreStatus.KillSwitchActive)
	}

	// Disconnecting standalone keeps Kill-Switch active across disconnect->reconnect gap.
	if err := svc.Configs().StopStandalone(ctx, true); err != nil {
		t.Fatalf("StopStandalone failed: %v", err)
	}
	if !engine.ksActive {
		t.Fatalf("expected Kill-Switch to stay active across Disconnect->Reconnect window")
	}
	snap, _ = svc.Status()
	if !snap.CoreStatus.KillSwitchActive {
		t.Fatalf("expected CoreStatus.KillSwitchActive to stay true while disconnected")
	}

	// App exit (StopAll) MUST unconditionally remove the Kill-Switch rule.
	svc.StopAll(ctx)
	if engine.ksActive {
		t.Fatalf("expected Kill-Switch to be disabled on StopAll (app exit)")
	}
	snap, _ = svc.Status()
	if snap.CoreStatus.KillSwitchActive {
		t.Fatalf("expected CoreStatus.KillSwitchActive false after StopAll")
	}

	// Non-admin without helper service must fail cleanly and not persist CoreKillSwitch=true.
	svcNoAdmin := newTestGatewayWithConfigs(t, false, &fakeConfigEngine{}, nil, &fakeSysProxy{})
	if err := svcNoAdmin.Configs().UpdateSettings(ctx, CoreSettingsUpdate{CoreKillSwitch: &ksOn}); !errors.Is(err, domain.ErrNotAdmin) {
		t.Fatalf("expected ErrNotAdmin for non-admin Kill-Switch without helper service, got %v", err)
	}
	snapNoAdmin, _ := svcNoAdmin.Status()
	if snapNoAdmin.CoreKillSwitch {
		t.Fatalf("expected CoreKillSwitch rolled back to false on ErrNotAdmin")
	}
}

func TestConfigEditPrunePresetsAndNetworkRecovery(t *testing.T) {
	ctx := context.Background()
	engine := &fakeConfigEngine{
		probeFn: func(cfg domain.ProxyConfig, targetURL string) domain.ConfigHealthResult {
			switch cfg.Name {
			case "Node-Dead":
				return domain.ConfigHealthResult{ConfigID: cfg.ID, Reachable: false, Error: "timeout"}
			case "Node-Geo":
				return domain.ConfigHealthResult{ConfigID: cfg.ID, Reachable: true, GeoBlocked: true, CountryCode: "IR", LatencyMs: 40}
			default:
				return domain.ConfigHealthResult{ConfigID: cfg.ID, Reachable: true, CountryCode: "DE", LatencyMs: 80}
			}
		},
	}
	svc := newTestGatewayWithConfigs(t, true, engine, nil, &fakeSysProxy{})

	added, err := svc.Configs().AddConfigsRaw(ctx, "vless://1@a.com:443#Node-Good\nvless://2@b.com:443#Node-Dead\nvless://3@c.com:443#Node-Geo")
	if err != nil || len(added) != 3 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}
	if _, err := svc.Configs().TestAllConfigs(ctx, ""); err != nil {
		t.Fatalf("TestAllConfigs failed: %v", err)
	}

	// Edit name & URI on Node-Good.
	newName := "Node-Renamed"
	newURI := "vless://9@new.example.com:8443#Node-Renamed"
	edited, err := svc.Configs().UpdateConfig(ctx, added[0].ID, nil, nil, &newName, &newURI)
	if err != nil || edited.Name != "Node-Renamed" || edited.RawURI != newURI {
		t.Fatalf("UpdateConfig edit failed: %+v err=%v", edited, err)
	}

	// Prune dead (disable) -> disables Node-Dead only.
	n1, err := svc.Configs().PruneConfigs(ctx, "disable", false)
	if err != nil || n1 != 1 {
		t.Fatalf("expected 1 dead node disabled, got %d err=%v", n1, err)
	}
	// Prune dead + geo-blocked (delete) -> deletes Node-Dead and Node-Geo.
	n2, err := svc.Configs().PruneConfigs(ctx, "delete", true)
	if err != nil || n2 != 2 {
		t.Fatalf("expected 2 nodes deleted, got %d err=%v", n2, err)
	}
	snap, _ := svc.Status()
	if len(snap.Configs) != 1 || snap.Configs[0].ID != added[0].ID {
		t.Fatalf("expected only edited good config remaining, got %+v", snap.Configs)
	}

	// Apply Iran Direct & AdBlock presets and verify .ir TLD matching works.
	irAdded, err := svc.ApplyRulePreset(ctx, "iran_direct")
	if err != nil || irAdded == 0 {
		t.Fatalf("ApplyRulePreset(iran_direct) failed: added=%d err=%v", irAdded, err)
	}
	adAdded, err := svc.ApplyRulePreset(ctx, "adblock")
	if err != nil || adAdded == 0 {
		t.Fatalf("ApplyRulePreset(adblock) failed: added=%d err=%v", adAdded, err)
	}
	snap, _ = svc.Status()
	pe := NewPolicyEngine()
	dec, matched := pe.EvaluateHost("shop.example.ir", snap.Rules)
	if !matched || dec.Action != domain.ActionDirect {
		t.Fatalf("expected .ir preset to match shop.example.ir as Direct, got matched=%v dec=%+v", matched, dec)
	}
	decAd, matchedAd := pe.EvaluateHost("ads.doubleclick.net", snap.Rules)
	if !matchedAd || decAd.Action != domain.ActionBlock {
		t.Fatalf("expected adblock preset to block ads.doubleclick.net, got matched=%v dec=%+v", matchedAd, decAd)
	}
}

func TestSmartImportAutoDetectsSubscriptionsAndConfigsMixed(t *testing.T) {
	ctx := context.Background()
	subFetcher := &fakeSubFetcher{
		body: []byte("vless://1@sub1.example.com:443#SubNode-1\nvless://2@sub2.example.com:443#SubNode-2"),
		meta: domain.SubscriptionFetchMeta{Title: "ProviderSub"},
	}
	svc := newTestGatewayWithConfigs(t, false, &fakeConfigEngine{}, subFetcher, &fakeSysProxy{})

	mixed := "https://sub.example.com/feed/abc123\nvless://3@direct.example.com:443#ManualNode-1\n"
	res, err := svc.Configs().SmartImport(ctx, mixed, "My Custom Sub")
	if err != nil {
		t.Fatalf("SmartImport mixed failed: %v", err)
	}
	if res.SubCount != 1 || res.SubNodeCount != 2 || res.ConfigCount != 1 || len(res.ConfigIDs) != 3 {
		t.Fatalf("unexpected SmartImport result: %+v", res)
	}
	if res.Subscriptions[0].Name != "My Custom Sub" {
		t.Fatalf("expected custom subscription name applied, got %q", res.Subscriptions[0].Name)
	}
	if looksLikeSubscriptionURL("http://user:pass@1.2.3.4:8080") {
		t.Fatalf("expected authenticated HTTP proxy URI not to be classified as subscription URL")
	}
	if !looksLikeSubscriptionURL("https://hxtun.1tools.ir/sub/token123") {
		t.Fatalf("expected https subscription URL to be detected")
	}
}

func TestTestConfigsStreamEmitsPerNodeImmediately(t *testing.T) {
	ctx := context.Background()
	releaseSlow := make(chan struct{})
	fastEmitted := make(chan struct{})

	engine := &fakeConfigEngine{
		probeFn: func(cfg domain.ProxyConfig, targetURL string) domain.ConfigHealthResult {
			if cfg.Name == "SlowNode" {
				<-releaseSlow
			}
			return domain.ConfigHealthResult{
				ConfigID:    cfg.ID,
				Reachable:   true,
				LatencyMs:   55,
				CountryCode: "DE",
				StatusCode:  204,
				TargetURL:   targetURL,
			}
		},
	}
	svc := newTestGatewayWithConfigs(t, false, engine, nil, &fakeSysProxy{})
	added, err := svc.Configs().AddConfigsRaw(ctx, "vless://1@fast.example.com:443#FastNode\nvless://2@slow.example.com:443#SlowNode")
	if err != nil || len(added) != 2 {
		t.Fatalf("AddConfigsRaw failed: err=%v len=%d", err, len(added))
	}

	var mu sync.Mutex
	emitted := make([]string, 0, 2)
	doneCh := make(chan error, 1)
	go func() {
		_, err := svc.Configs().TestConfigsStream(ctx, nil, "", func(res domain.ConfigHealthResult) {
			mu.Lock()
			emitted = append(emitted, res.ConfigID)
			mu.Unlock()
			if res.ConfigID == added[0].ID {
				close(fastEmitted)
			}
		})
		doneCh <- err
	}()

	select {
	case <-fastEmitted:
		// Fast node arrived BEFORE SlowNode was unblocked!
	case <-time.After(2 * time.Second):
		close(releaseSlow)
		t.Fatalf("expected FastNode result to stream before SlowNode finishes")
	}

	mu.Lock()
	countBeforeSlow := len(emitted)
	mu.Unlock()
	if countBeforeSlow != 1 {
		close(releaseSlow)
		t.Fatalf("expected exactly 1 streamed result before slow node unblocked, got %d", countBeforeSlow)
	}

	close(releaseSlow)
	if err := <-doneCh; err != nil {
		t.Fatalf("TestConfigsStream failed: %v", err)
	}
	mu.Lock()
	totalEmitted := len(emitted)
	mu.Unlock()
	if totalEmitted != 2 {
		t.Fatalf("expected 2 total streamed results, got %d", totalEmitted)
	}
}
