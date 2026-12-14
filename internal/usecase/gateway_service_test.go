package usecase

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

type fakeAdapters struct{ list []domain.NetworkAdapter }

func (f *fakeAdapters) ListAdapters() ([]domain.NetworkAdapter, error) { return f.list, nil }

type fakeDialer struct {
	lastAdapter    domain.NetworkAdapter
	lastAddr       string
	lastUpstream   string
	dialUpstreamFn func(ctx context.Context, proxyURL, address string) (net.Conn, error)
}

func (f *fakeDialer) DialInterface(_ context.Context, adapter domain.NetworkAdapter, address string) (net.Conn, error) {
	f.lastAdapter = adapter
	f.lastAddr = address
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (f *fakeDialer) DialUpstreamProxy(ctx context.Context, proxyURL string, address string) (net.Conn, error) {
	f.lastUpstream = proxyURL
	f.lastAddr = address
	if f.dialUpstreamFn != nil {
		return f.dialUpstreamFn(ctx, proxyURL, address)
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

type fakeProxy struct {
	running bool
	addr    string
}

func (f *fakeProxy) Start(listenAddr string, _ ports.ConnectionRouter) error {
	f.running = true
	f.addr = listenAddr
	return nil
}
func (f *fakeProxy) Stop(_ context.Context) error { f.running = false; return nil }
func (f *fakeProxy) IsRunning() bool              { return f.running }
func (f *fakeProxy) ListenAddr() string           { return f.addr }

type fakeBridges struct {
	synced  []domain.TCPBridge
	stopped bool
}

func (f *fakeBridges) Sync(bridges []domain.TCPBridge, _ ports.BridgeDialer) map[string]ports.BridgeRuntimeState {
	f.synced = append([]domain.TCPBridge(nil), bridges...)
	out := make(map[string]ports.BridgeRuntimeState, len(bridges))
	for _, b := range bridges {
		out[b.ID] = ports.BridgeRuntimeState{Running: b.Enabled}
	}
	return out
}
func (f *fakeBridges) States() map[string]ports.BridgeRuntimeState {
	out := make(map[string]ports.BridgeRuntimeState, len(f.synced))
	for _, b := range f.synced {
		out[b.ID] = ports.BridgeRuntimeState{Running: b.Enabled}
	}
	return out
}
func (f *fakeBridges) StopAll(_ context.Context) error { f.stopped = true; return nil }

type fakeSessionRoutes struct {
	routes map[string]domain.SessionRoute
}

func (f *fakeSessionRoutes) AddIPv4Route(route domain.SessionRoute) error {
	f.routes[route.Key()] = route
	return nil
}
func (f *fakeSessionRoutes) DeleteIPv4Route(route domain.SessionRoute) error {
	delete(f.routes, route.Key())
	return nil
}

type fakePriv struct{ admin bool }

func (f *fakePriv) IsAdmin() bool      { return f.admin }
func (f *fakePriv) ElevateSelf() error { return nil }

type fakeAD struct {
	info domain.ActiveDirectoryInfo
}

func (f *fakeAD) Discover() domain.ActiveDirectoryInfo { return f.info }

type fakeSessionDNS struct {
	directDomains    []string
	directDNSServers []string
	adDomain         string
	adDNSServers     []string
	namespaces       []string
	reverted         bool
}

func (f *fakeSessionDNS) ApplyDirectDomains(domains []string, dnsServers []string) error {
	f.directDomains = append([]string(nil), domains...)
	f.directDNSServers = append([]string(nil), dnsServers...)
	f.rebuildNamespaces()
	f.reverted = false
	return nil
}

func (f *fakeSessionDNS) ApplyADDomain(adDomain string, dnsServers []string) error {
	f.adDomain = adDomain
	f.adDNSServers = append([]string(nil), dnsServers...)
	f.rebuildNamespaces()
	f.reverted = false
	return nil
}

func (f *fakeSessionDNS) rebuildNamespaces() {
	f.namespaces = nil
	if f.adDomain != "" {
		f.namespaces = append(f.namespaces, "."+f.adDomain, f.adDomain)
	}
	for _, d := range f.directDomains {
		f.namespaces = append(f.namespaces, "."+d, d)
	}
}

func (f *fakeSessionDNS) Revert() error {
	f.directDomains = nil
	f.adDomain = ""
	f.namespaces = nil
	f.reverted = true
	return nil
}

func (f *fakeSessionDNS) ActiveNamespaces() []string {
	return append([]string(nil), f.namespaces...)
}

type fakeLocalDNS struct {
	running  bool
	listenIP string
	records  map[string]netip.Addr
}

func (f *fakeLocalDNS) EnsureRunning(staticRecords map[string]netip.Addr, _ ports.LocalDNSLookupFunc) (string, error) {
	f.running = true
	f.listenIP = "127.0.0.53"
	f.records = make(map[string]netip.Addr, len(staticRecords))
	for k, v := range staticRecords {
		f.records[k] = v
	}
	return f.listenIP, nil
}

func (f *fakeLocalDNS) Stop() error {
	f.running = false
	f.records = nil
	return nil
}

func (f *fakeLocalDNS) ListenIP() string { return f.listenIP }

type fakeRepo struct{ cfg domain.AppConfig }

func (f *fakeRepo) Load() (domain.AppConfig, error) { return f.cfg, nil }
func (f *fakeRepo) Save(cfg domain.AppConfig) error { f.cfg = cfg; return nil }
func (f *fakeRepo) Path() string                    { return "memory://config.json" }

type fakeResolver struct{ records map[string][]netip.Addr }

func (f *fakeResolver) ResolveIPv4(_ context.Context, host string) ([]netip.Addr, error) {
	if ips, ok := f.records[host]; ok {
		return ips, nil
	}
	return nil, errors.New("not found")
}

func newTestGateway(t *testing.T, isAdmin bool) (*GatewayService, *fakeDialer, *fakeProxy, *fakeBridges, *fakeSessionRoutes) {
	t.Helper()
	adapters := &fakeAdapters{
		list: []domain.NetworkAdapter{
			{Index: 20, Name: "happ-xray", Kind: domain.AdapterKindTunnel, IsUp: true, IPv4Addrs: []string{"172.19.0.1"}},
			{Index: 28, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.70.123"}, Gateways: []string{"192.168.70.1"}},
		},
	}
	dialer := &fakeDialer{}
	proxy := &fakeProxy{}
	bridges := &fakeBridges{}
	sessRoutes := &fakeSessionRoutes{routes: make(map[string]domain.SessionRoute)}
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	resolver := &fakeResolver{
		records: map[string][]netip.Addr{
			"bank.ir":     {netip.MustParseAddr("185.143.232.10")},
			"example.com": {netip.MustParseAddr("93.184.216.34")},
		},
	}

	svc, err := NewGatewayService(GatewayDeps{
		Adapters:      adapters,
		Dialer:        dialer,
		Proxy:         proxy,
		Bridges:       bridges,
		SessionRoutes: sessRoutes,
		Privilege:     &fakePriv{admin: isAdmin},
		Repo:          repo,
		Resolver:      resolver,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}
	return svc, dialer, proxy, bridges, sessRoutes
}

func TestPolicyEnginePrecedence(t *testing.T) {
	eng := NewPolicyEngine()
	rules := []domain.Rule{
		{ID: "1", Target: "185.143.0.0/16", TargetKind: domain.TargetCIDR, Action: domain.ActionDirect, Enabled: true},
		{ID: "2", Target: "185.143.232.0/24", TargetKind: domain.TargetCIDR, Action: domain.ActionTunnel, Enabled: true},
		{ID: "3", Target: "185.143.232.10", TargetKind: domain.TargetIP, Action: domain.ActionBlock, Enabled: true},
		{ID: "4", Target: "example.com", TargetKind: domain.TargetDomain, Action: domain.ActionDirect, Enabled: true},
		{ID: "5", Target: "api.example.com", TargetKind: domain.TargetDomain, Action: domain.ActionTunnel, Enabled: true},
	}

	dec, ok := eng.EvaluateIP(netip.MustParseAddr("185.143.232.10"), rules)
	if !ok || dec.Action != domain.ActionBlock || dec.MatchedRuleID != "3" {
		t.Fatalf("expected exact IP rule 3 (block), got %+v ok=%v", dec, ok)
	}

	dec, ok = eng.EvaluateIP(netip.MustParseAddr("185.143.232.55"), rules)
	if !ok || dec.Action != domain.ActionTunnel || dec.MatchedRuleID != "2" {
		t.Fatalf("expected /24 rule 2 (tunnel), got %+v ok=%v", dec, ok)
	}

	dec, ok = eng.EvaluateHost("v2.api.example.com", rules)
	if !ok || dec.Action != domain.ActionTunnel || dec.MatchedRuleID != "5" {
		t.Fatalf("expected domain rule 5 (tunnel), got %+v ok=%v", dec, ok)
	}
}

func TestGatewayDialRoutingAndBlock(t *testing.T) {
	ctx := context.Background()
	svc, dialer, _, _, _ := newTestGateway(t, false)

	if _, err := svc.AddRule(ctx, "185.143.232.0/24", domain.ActionDirect, "Iran Bank CIDR", ""); err != nil {
		t.Fatalf("AddRule CIDR failed: %v", err)
	}
	if _, err := svc.AddRule(ctx, "ads.bad.com", domain.ActionBlock, "Block ads", ""); err != nil {
		t.Fatalf("AddRule Block failed: %v", err)
	}

	conn, dec, err := svc.DialForTarget(ctx, "", "bank.ir", "443")
	if err != nil {
		t.Fatalf("DialForTarget(bank.ir) failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionDirect || dialer.lastAdapter.Index != 28 {
		t.Fatalf("expected direct via idx 28, got action=%s adapter=%+v", dec.Action, dialer.lastAdapter)
	}

	conn, dec, err = svc.DialForTarget(ctx, "", "example.com", "443")
	if err != nil {
		t.Fatalf("DialForTarget(example.com) failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionTunnel || dialer.lastAdapter.Index != 20 {
		t.Fatalf("expected tunnel via idx 20, got action=%s adapter=%+v", dec.Action, dialer.lastAdapter)
	}

	_, dec, err = svc.DialForTarget(ctx, "", "sub.ads.bad.com", "443")
	if !errors.Is(err, domain.ErrConnectionBlocked) || dec.Action != domain.ActionBlock {
		t.Fatalf("expected ErrConnectionBlocked, got err=%v dec=%+v", err, dec)
	}
}

func TestSQLBridgeAndTransparentSessionCleanupOnExit(t *testing.T) {
	ctx := context.Background()
	svc, dialer, _, bridges, sessRoutes := newTestGateway(t, true)

	// 1. Add SQL Server direct rule & TCP bridge
	if _, err := svc.AddRule(ctx, "192.168.1.50", domain.ActionDirect, "SQL Server", ""); err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	br, err := svc.AddBridge(domain.TCPBridge{
		Name:       "SQL Server",
		ListenAddr: "1433",
		TargetHost: "192.168.1.50",
		TargetPort: "1433",
		Action:     domain.ActionDirect,
	})
	if err != nil {
		t.Fatalf("AddBridge failed: %v", err)
	}
	if br.ListenAddr != "127.0.0.1:1433" || len(bridges.synced) != 1 {
		t.Fatalf("unexpected bridge state: %+v synced=%d", br, len(bridges.synced))
	}

	// Verify bridge dials directly via Ethernet (idx 28)
	c, _, err := svc.DialByAction(ctx, domain.ActionDirect, "192.168.1.50", "1433")
	if err != nil {
		t.Fatalf("DialByAction failed: %v", err)
	}
	_ = c.Close()
	if dialer.lastAdapter.Index != 28 || dialer.lastAddr != "192.168.1.50:1433" {
		t.Fatalf("expected direct dial via idx 28 to SQL server, got idx=%d addr=%s", dialer.lastAdapter.Index, dialer.lastAddr)
	}

	// 2. Enable Transparent Session Mode -> installs 192.168.1.50/32 -> 192.168.70.1 (idx 28)
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode(true) failed: %v", err)
	}
	key := "192.168.1.50/32|192.168.70.1"
	if r, ok := sessRoutes.routes[key]; !ok || r.InterfaceIndex != 28 {
		t.Fatalf("expected transparent session route %s on idx 28, got %+v", key, sessRoutes.routes)
	}

	// 3. StopAll (on window close) -> stops proxy, stops bridges, and deletes every session route!
	svc.StopAll(ctx)
	if !bridges.stopped {
		t.Fatal("expected bridges to be stopped on StopAll")
	}
	if len(sessRoutes.routes) != 0 {
		t.Fatalf("expected all transparent session routes to be reverted on exit, remaining=%+v", sessRoutes.routes)
	}
}

func TestBypassLocalNetworksProxyAndTransparent(t *testing.T) {
	ctx := context.Background()
	svc, dialer, _, _, sessRoutes := newTestGateway(t, true)

	// DefaultConfig has BypassLocalNetworks = true.
	// Any LAN IP (192.168.x.x, 10.x.x.x, 172.20.x.x) should go Direct automatically without manual rules.
	conn, dec, err := svc.DialForTarget(ctx, "", "192.168.1.50", "1433")
	if err != nil {
		t.Fatalf("DialForTarget LAN failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionDirect || dialer.lastAdapter.Index != 28 {
		t.Fatalf("expected LAN IP to bypass tunnel via idx 28, got action=%s idx=%d", dec.Action, dialer.lastAdapter.Index)
	}

	// Explicit user rule overrides LAN bypass (e.g. corporate VPN subnet 10.88.0.0/16 -> tunnel).
	if _, err := svc.AddRule(ctx, "10.88.0.0/16", domain.ActionTunnel, "Remote VPN LAN", ""); err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	conn, dec, err = svc.DialForTarget(ctx, "", "10.88.1.5", "443")
	if err != nil {
		t.Fatalf("DialForTarget override failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionTunnel || dialer.lastAdapter.Index != 20 {
		t.Fatalf("expected explicit rule to override LAN bypass via idx 20, got action=%s idx=%d", dec.Action, dialer.lastAdapter.Index)
	}

	// Transparent Session Mode should automatically inject 10/8, 172.16/12, 192.168/16 on Ethernet.
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode(true) failed: %v", err)
	}
	for _, wantKey := range []string{
		"10.0.0.0/8|192.168.70.1",
		"172.16.0.0/12|192.168.70.1",
		"192.168.0.0/16|192.168.70.1",
	} {
		if _, ok := sessRoutes.routes[wantKey]; !ok {
			t.Fatalf("expected LAN session route %s, got %+v", wantKey, sessRoutes.routes)
		}
	}

	// Disabling BypassLocal removes those LAN session routes while keeping explicit rules.
	if err := svc.SetBypassLocal(ctx, false); err != nil {
		t.Fatalf("SetBypassLocal(false) failed: %v", err)
	}
	if _, stillPresent := sessRoutes.routes["192.168.0.0/16|192.168.70.1"]; stillPresent {
		t.Fatalf("expected 192.168.0.0/16 to be removed after SetBypassLocal(false)")
	}
	svc.StopAll(ctx)
}

func TestActiveDirectoryAutoBypassAndNRPTCleanup(t *testing.T) {
	ctx := context.Background()
	adapters := &fakeAdapters{
		list: []domain.NetworkAdapter{
			{Index: 20, Name: "happ-xray", Kind: domain.AdapterKindTunnel, IsUp: true, IPv4Addrs: []string{"172.19.0.1"}},
			{
				Index:      28,
				Name:       "Ethernet",
				Kind:       domain.AdapterKindPhysical,
				IsUp:       true,
				IPv4Addrs:  []string{"192.168.70.123"},
				Gateways:   []string{"192.168.70.1"},
				DNSServers: []string{"192.168.70.1"},
			},
		},
	}
	dialer := &fakeDialer{}
	proxy := &fakeProxy{}
	sessRoutes := &fakeSessionRoutes{routes: make(map[string]domain.SessionRoute)}
	sessDNS := &fakeSessionDNS{}
	ad := &fakeAD{
		info: domain.ActiveDirectoryInfo{
			Joined:      true,
			DomainName:  "corp.example.local",
			NetBIOSName: "EXAMPLE",
			DCName:      "dc01.corp.example.local",
			DCAddress:   "192.168.10.5",
		},
	}

	svc, err := NewGatewayService(GatewayDeps{
		Adapters:      adapters,
		ADDiscovery:   ad,
		Dialer:        dialer,
		Proxy:         proxy,
		SessionRoutes: sessRoutes,
		SessionDNS:    sessDNS,
		Privilege:     &fakePriv{admin: true},
		Repo:          &fakeRepo{cfg: domain.DefaultConfig()},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	// 1. Proxy automatically bypasses AD domain & DC.
	conn, dec, err := svc.DialForTarget(ctx, "", "dc01.corp.example.local", "389")
	if err != nil {
		t.Fatalf("DialForTarget AD domain failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionDirect || dialer.lastAdapter.Index != 28 {
		t.Fatalf("expected AD domain to go direct via Ethernet, got action=%s idx=%d", dec.Action, dialer.lastAdapter.Index)
	}

	// 2. Transparent Mode + Local Bypass automatically injects DC /32 route, DNS /32 route, AND temporary NRPT rule!
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode(true) failed: %v", err)
	}
	if _, ok := sessRoutes.routes["192.168.10.5/32|192.168.70.1"]; !ok {
		t.Fatalf("expected /32 session route for AD DC 192.168.10.5, got %+v", sessRoutes.routes)
	}
	if sessDNS.adDomain != "corp.example.local" || len(sessDNS.namespaces) != 2 {
		t.Fatalf("expected temporary NRPT rule for corp.example.local, got %+v", sessDNS)
	}
	if len(sessDNS.adDNSServers) < 1 || sessDNS.adDNSServers[0] != "192.168.10.5" {
		t.Fatalf("expected AD DC 192.168.10.5 as primary NRPT DNS, got %+v", sessDNS.adDNSServers)
	}

	// 3. Closing app (StopAll) cleans up ALL routes AND removes the temporary NRPT DNS policy!
	svc.StopAll(ctx)
	if len(sessRoutes.routes) != 0 {
		t.Fatalf("expected all session routes cleaned on StopAll, got %+v", sessRoutes.routes)
	}
	if !sessDNS.reverted || len(sessDNS.ActiveNamespaces()) != 0 {
		t.Fatalf("expected temporary NRPT AD rule to be reverted on StopAll, got %+v", sessDNS)
	}
}

type fakeProcessInspector struct {
	procs []domain.ProcessInfo
	conns []domain.TCPConnectionInfo
}

func (f *fakeProcessInspector) ListProcesses() ([]domain.ProcessInfo, error) { return f.procs, nil }
func (f *fakeProcessInspector) ListTCPConnections() ([]domain.TCPConnectionInfo, error) {
	return f.conns, nil
}

func TestAppRuleProcessTreeChildDiscoveryAndRouting(t *testing.T) {
	ctx := context.Background()
	adapters := &fakeAdapters{
		list: []domain.NetworkAdapter{
			{Index: 20, Name: "happ-xray", Kind: domain.AdapterKindTunnel, IsUp: true, IPv4Addrs: []string{"172.19.0.1"}},
			{Index: 28, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.70.123"}, Gateways: []string{"192.168.70.1"}},
		},
	}
	dialer := &fakeDialer{}
	proxy := &fakeProxy{}
	sessRoutes := &fakeSessionRoutes{routes: make(map[string]domain.SessionRoute)}

	// Simulate VS Code (1000) -> node.exe (1001) -> git.exe (1002)
	// git.exe connects to our local proxy from 127.0.0.1:54321 AND node.exe talks directly to 140.82.121.4:443
	procInsp := &fakeProcessInspector{
		procs: []domain.ProcessInfo{
			{PID: 1000, ParentPID: 500, ExeName: "Code.exe", ExePath: `C:\Apps\VSCode\Code.exe`},
			{PID: 1001, ParentPID: 1000, ExeName: "node.exe", ExePath: `C:\Apps\VSCode\node.exe`},
			{PID: 1002, ParentPID: 1001, ExeName: "git.exe", ExePath: `C:\Git\git.exe`},
		},
		conns: []domain.TCPConnectionInfo{
			{PID: 1002, LocalIP: "127.0.0.1", LocalPort: 54321, RemoteIP: "127.0.0.1", RemotePort: 10908},
			{PID: 1001, LocalIP: "192.168.70.123", LocalPort: 55000, RemoteIP: "140.82.121.4", RemotePort: 443},
		},
	}

	svc, err := NewGatewayService(GatewayDeps{
		Adapters:      adapters,
		Processes:     procInsp,
		Dialer:        dialer,
		Proxy:         proxy,
		SessionRoutes: sessRoutes,
		Privilege:     &fakePriv{admin: true},
		Repo:          &fakeRepo{cfg: domain.DefaultConfig()},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	// Add AppRule: Code.exe -> Direct (including all child processes!)
	if _, err := svc.AddAppRule(ctx, domain.AppRule{
		Name:            "VS Code",
		ExeName:         "Code.exe",
		Action:          domain.ActionDirect,
		IncludeChildren: true,
	}); err != nil {
		t.Fatalf("AddAppRule failed: %v", err)
	}

	// 1. Grandchild git.exe connecting to proxy for github.com matches Code.exe -> ActionDirect!
	conn, dec, err := svc.DialForTarget(ctx, "127.0.0.1:54321", "github.com", "443")
	if err != nil {
		t.Fatalf("DialForTarget from grandchild git.exe failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionDirect || dialer.lastAdapter.Index != 28 {
		t.Fatalf("expected grandchild git.exe to inherit Code.exe direct rule via idx 28, got %+v", dec)
	}
	if dec.ProcessName != "git.exe <- Code.exe" {
		t.Fatalf("expected process chain label 'git.exe <- Code.exe', got %q", dec.ProcessName)
	}

	// 2. Status() reports full process tree (3 PIDs), child names (git.exe, node.exe), discovered domain (github.com), and discovered IP (140.82.121.4).
	snap, err := svc.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if len(snap.AppRules) != 1 {
		t.Fatalf("expected 1 app rule status, got %d", len(snap.AppRules))
	}
	st := snap.AppRules[0]
	if !st.Running || st.MatchedPIDsCount != 3 || len(st.ChildProcesses) != 2 {
		t.Fatalf("expected 3 matched PIDs & 2 child process names, got %+v", st)
	}
	if len(st.DiscoveredDomains) == 0 || st.DiscoveredDomains[0] != "github.com" {
		t.Fatalf("expected discovered domain github.com, got %v", st.DiscoveredDomains)
	}
	if len(st.DiscoveredIPs) == 0 || st.DiscoveredIPs[0] != "140.82.121.4" {
		t.Fatalf("expected discovered IP 140.82.121.4, got %v", st.DiscoveredIPs)
	}

	// 3. Transparent Session Mode automatically injects /32 route for child process remote IP 140.82.121.4 via Ethernet!
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode(true) failed: %v", err)
	}
	if _, ok := sessRoutes.routes["140.82.121.4/32|192.168.70.1"]; !ok {
		t.Fatalf("expected /32 direct session route for app child IP 140.82.121.4, got %+v", sessRoutes.routes)
	}
	svc.StopAll(ctx)
	if len(sessRoutes.routes) != 0 {
		t.Fatalf("expected all app session routes removed on exit, remaining=%+v", sessRoutes.routes)
	}
}

func TestInternalStagingDomainCustomIPAndNRPT(t *testing.T) {
	ctx := context.Background()
	adapters := &fakeAdapters{
		list: []domain.NetworkAdapter{
			{Index: 20, Name: "happ-xray", Kind: domain.AdapterKindTunnel, IsUp: true, IPv4Addrs: []string{"172.19.0.1"}},
			{Index: 28, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.70.123"}, Gateways: []string{"192.168.70.1"}, DNSServers: []string{"192.168.70.1"}},
		},
	}
	dialer := &fakeDialer{}
	proxy := &fakeProxy{}
	sessRoutes := &fakeSessionRoutes{routes: make(map[string]domain.SessionRoute)}
	sessDNS := &fakeSessionDNS{}
	localDNS := &fakeLocalDNS{}

	svc, err := NewGatewayService(GatewayDeps{
		Adapters:      adapters,
		Dialer:        dialer,
		Proxy:         proxy,
		SessionRoutes: sessRoutes,
		SessionDNS:    sessDNS,
		LocalDNS:      localDNS,
		Privilege:     &fakePriv{admin: true},
		Repo:          &fakeRepo{cfg: domain.DefaultConfig()},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	// Rule 1: Internal staging domain WITH fixed LAN IP -> served by in-memory LocalDNS (no hosts file!)
	if _, err := svc.AddRule(ctx, "https://app.internal.local/", domain.ActionDirect, "Stage", "192.168.1.50"); err != nil {
		t.Fatalf("AddRule CustomIP failed: %v", err)
	}
	// Rule 2: Direct domain WITHOUT fixed IP -> resolved via LocalDNS Direct DoH fallback!
	if _, err := svc.AddRule(ctx, "google.com", domain.ActionDirect, "Google", ""); err != nil {
		t.Fatalf("AddRule direct domain failed: %v", err)
	}

	// Proxy dials CustomIP directly on Ethernet without needing DNS!
	conn, dec, err := svc.DialForTarget(ctx, "", "app.internal.local", "443")
	if err != nil {
		t.Fatalf("DialForTarget CustomIP failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionDirect || dialer.lastAdapter.Index != 28 || dialer.lastAddr != "192.168.1.50:443" {
		t.Fatalf("expected direct dial to 192.168.1.50:443 on idx 28, got action=%s idx=%d addr=%s", dec.Action, dialer.lastAdapter.Index, dialer.lastAddr)
	}

	// Transparent Mode starts LocalDNS (127.0.0.53) + NRPT pointing both domains to 127.0.0.53!
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode failed: %v", err)
	}
	if !localDNS.running || localDNS.records["app.internal.local"].String() != "192.168.1.50" {
		t.Fatalf("expected LocalDNS running with app.internal.local=192.168.1.50, got %+v", localDNS)
	}
	if _, ok := sessRoutes.routes["192.168.1.50/32|192.168.70.1"]; !ok {
		t.Fatalf("expected /32 session route for 192.168.1.50, got %+v", sessRoutes.routes)
	}
	if len(sessDNS.directDomains) != 2 || len(sessDNS.directDNSServers) != 1 || sessDNS.directDNSServers[0] != "127.0.0.53" {
		t.Fatalf("expected NRPT routing 2 domains to 127.0.0.53, got domains=%v servers=%v", sessDNS.directDomains, sessDNS.directDNSServers)
	}

	// Closing app stops LocalDNS, reverts NRPT, AND removes all session routes!
	svc.StopAll(ctx)
	if localDNS.running || !sessDNS.reverted || len(sessRoutes.routes) != 0 {
		t.Fatalf("expected full cleanup on StopAll, localDNS=%v dnsReverted=%v routes=%d", localDNS.running, sessDNS.reverted, len(sessRoutes.routes))
	}
}

type fakeLauncher struct {
	lastExe        string
	lastProxy      string
	lastTerminated string
}

func (f *fakeLauncher) LaunchWithProxy(exePath string, proxyURL string) error {
	f.lastExe = exePath
	f.lastProxy = proxyURL
	return nil
}

func (f *fakeLauncher) TerminateByExeName(exeName string) error {
	f.lastTerminated = exeName
	return nil
}

func TestAppRuleCustomProxyAndLaunchWithProxy(t *testing.T) {
	ctx := context.Background()
	dialer := &fakeDialer{}
	proxy := &fakeProxy{}
	launcher := &fakeLauncher{}
	procInsp := &fakeProcessInspector{
		procs: []domain.ProcessInfo{
			{PID: 2000, ParentPID: 100, ExeName: "chrome.exe", ExePath: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
			{PID: 2001, ParentPID: 2000, ExeName: "chrome.exe", ExePath: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		},
		conns: []domain.TCPConnectionInfo{
			{PID: 2001, LocalIP: "127.0.0.1", LocalPort: 56789, RemoteIP: "127.0.0.1", RemotePort: 10908},
		},
	}

	svc, err := NewGatewayService(GatewayDeps{
		Adapters:  &fakeAdapters{},
		Processes: procInsp,
		Launcher:  launcher,
		Dialer:    dialer,
		Proxy:     proxy,
		Repo:      &fakeRepo{cfg: domain.DefaultConfig()},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	rule, err := svc.AddAppRule(ctx, domain.AppRule{
		Name:            "Chrome",
		ExeName:         "chrome.exe",
		ExePath:         `C:\Program Files\Google\Chrome\Application\chrome.exe`,
		Action:          domain.ActionProxy,
		ProxyURL:        "127.0.0.1:10808", // auto-normalized to socks5://127.0.0.1:10808
		IncludeChildren: true,
	})
	if err != nil {
		t.Fatalf("AddAppRule proxy failed: %v", err)
	}
	if rule.ProxyURL != "socks5://127.0.0.1:10808" {
		t.Fatalf("expected normalized socks5://127.0.0.1:10808, got %q", rule.ProxyURL)
	}

	// 1. Child process traffic routes through the app's custom proxy URL!
	conn, dec, err := svc.DialForTarget(ctx, "127.0.0.1:56789", "openai.com", "443")
	if err != nil {
		t.Fatalf("DialForTarget via app proxy failed: %v", err)
	}
	_ = conn.Close()
	if dec.Action != domain.ActionProxy || dialer.lastUpstream != "socks5://127.0.0.1:10808" {
		t.Fatalf("expected ActionProxy dialing socks5://127.0.0.1:10808, got action=%s upstream=%q", dec.Action, dialer.lastUpstream)
	}

	// 2. LaunchAppWithProxy auto-starts the local mixed proxy, terminates running Chrome, and relaunches it!
	addr, restarted, err := svc.LaunchAppWithProxy(rule.ID)
	if err != nil {
		t.Fatalf("LaunchAppWithProxy failed: %v", err)
	}
	if !restarted || launcher.lastTerminated != "chrome.exe" {
		t.Fatalf("expected running chrome.exe to be terminated before relaunch, restarted=%v terminated=%q", restarted, launcher.lastTerminated)
	}
	if !proxy.IsRunning() || addr != "http://127.0.0.1:10908" {
		t.Fatalf("expected local proxy running at http://127.0.0.1:10908, got running=%v addr=%q", proxy.IsRunning(), addr)
	}
	if launcher.lastExe != rule.ExePath || launcher.lastProxy != "http://127.0.0.1:10908" {
		t.Fatalf("unexpected launcher invocation: %+v", launcher)
	}
}

func TestSystemConnectionsAutoPopulateAppRule(t *testing.T) {
	ctx := context.Background()
	procInsp := &fakeProcessInspector{
		procs: []domain.ProcessInfo{
			{PID: 3000, ParentPID: 100, ExeName: "Antigravity.exe"},
			{PID: 3001, ParentPID: 3000, ExeName: "language_server_windows_x64.exe"},
		},
		conns: []domain.TCPConnectionInfo{
			{PID: 3001, LocalIP: "192.168.70.123", LocalPort: 51111, RemoteIP: "142.250.185.10", RemotePort: 443, State: 5},
		},
	}

	svc, err := NewGatewayService(GatewayDeps{
		Adapters:  &fakeAdapters{},
		Processes: procInsp,
		Dialer:    &fakeDialer{},
		Proxy:     &fakeProxy{},
		Repo:      &fakeRepo{cfg: domain.DefaultConfig()},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	if _, err := svc.AddAppRule(ctx, domain.AppRule{
		Name:            "Antigravity",
		ExeName:         "Antigravity.exe",
		Action:          domain.ActionTunnel,
		IncludeChildren: true,
	}); err != nil {
		t.Fatalf("AddAppRule failed: %v", err)
	}

	// Running ListSystemConnections automatically ingests the child process's IP into Antigravity's DiscoveredIPs!
	conns, err := svc.ListSystemConnections(ctx)
	if err != nil || len(conns) != 1 {
		t.Fatalf("expected 1 system connection, got len=%d err=%v", len(conns), err)
	}

	snap, err := svc.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if len(snap.AppRules) != 1 || len(snap.AppRules[0].DiscoveredIPs) == 0 || snap.AppRules[0].DiscoveredIPs[0] != "142.250.185.10" {
		t.Fatalf("expected 142.250.185.10 auto-added to Antigravity DiscoveredIPs, got %+v", snap.AppRules)
	}
}

func TestAppRuleTestWithCustomProxyAndHTTPStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().String()
	svc, dialer, _, _, _ := newTestGateway(t, false)
	dialer.dialUpstreamFn = func(ctx context.Context, proxyURL, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srvAddr)
	}

	ctx := context.Background()
	rule, err := svc.AddAppRule(ctx, domain.AppRule{
		Name:     "Chrome",
		ExeName:  "chrome.exe",
		Action:   domain.ActionProxy,
		ProxyURL: "socks5://127.0.0.1:10810",
	})
	if err != nil {
		t.Fatalf("AddAppRule failed: %v", err)
	}

	res, err := svc.TestAppRule(ctx, rule.ID, "http://google.com/generate_204")
	if err != nil {
		t.Fatalf("TestAppRule failed: %v", err)
	}
	if !res.Reachable {
		t.Fatalf("expected Reachable=true, got err=%q", res.Error)
	}
	if res.StatusCode != http.StatusNoContent || res.StatusText != "204 No Content" {
		t.Fatalf("expected 204 No Content, got %d (%q)", res.StatusCode, res.StatusText)
	}
	if res.Decision.OutboundName != "Proxy (socks5://127.0.0.1:10810)" {
		t.Fatalf("unexpected OutboundName: %q", res.Decision.OutboundName)
	}
	if dialer.lastUpstream != "socks5://127.0.0.1:10810" || dialer.lastAddr != "google.com:80" {
		t.Fatalf("expected dial via socks5://127.0.0.1:10810 to google.com:80, got upstream=%q addr=%q", dialer.lastUpstream, dialer.lastAddr)
	}

	blockedRule, err := svc.AddAppRule(ctx, domain.AppRule{
		Name:    "BlockedApp",
		ExeName: "blocked.exe",
		Action:  domain.ActionBlock,
	})
	if err != nil {
		t.Fatalf("AddAppRule blocked failed: %v", err)
	}
	blockedRes, err := svc.TestAppRule(ctx, blockedRule.ID, "")
	if err != nil {
		t.Fatalf("TestAppRule blocked failed: %v", err)
	}
	if blockedRes.Reachable || blockedRes.StatusText != "مسدود (Block)" {
		t.Fatalf("expected blocked result, got %+v", blockedRes)
	}
}

func TestResetConfigRestoresDefaultsAndClearsState(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, sessRoutes := newTestGateway(t, true)

	if _, err := svc.AddRule(ctx, "google.com", domain.ActionDirect, "", ""); err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	if _, err := svc.AddAppRule(ctx, domain.AppRule{Name: "Chrome", ExeName: "chrome.exe", Action: domain.ActionProxy, ProxyURL: "127.0.0.1:10810"}); err != nil {
		t.Fatalf("AddAppRule failed: %v", err)
	}
	if err := svc.UpdateSettings(ctx, SettingsUpdate{
		ListenAddr:         "127.0.0.1:10999",
		DefaultAction:      domain.ActionDirect,
		TransparentEnabled: true,
		UpstreamTunnelURL:  "socks5://127.0.0.1:10808",
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	if err := svc.ResetConfig(ctx); err != nil {
		t.Fatalf("ResetConfig failed: %v", err)
	}

	snap, err := svc.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	def := domain.DefaultConfig()
	if len(snap.Rules) != 0 || len(snap.AppRules) != 0 || len(snap.Bridges) != 0 {
		t.Fatalf("expected all rules/apps/bridges cleared, got rules=%d apps=%d bridges=%d", len(snap.Rules), len(snap.AppRules), len(snap.Bridges))
	}
	if snap.ListenAddr != def.ListenAddr || snap.DefaultAction != def.DefaultAction || snap.UpstreamTunnelURL != "" || snap.TransparentEnabled {
		t.Fatalf("expected defaults restored, got listen=%q action=%s upstream=%q transparent=%v", snap.ListenAddr, snap.DefaultAction, snap.UpstreamTunnelURL, snap.TransparentEnabled)
	}
	if len(sessRoutes.routes) != 0 {
		t.Fatalf("expected transparent routes reverted on reset, got %d", len(sessRoutes.routes))
	}
}

type fakeAppUpdater struct {
	info        domain.UpdateInfo
	stagedPath  string
	scheduledTo string
}

func (f *fakeAppUpdater) CheckLatest(_ context.Context, cur string) (domain.UpdateInfo, error) {
	out := f.info
	out.CurrentVersion = domain.NormalizeSemver(cur)
	return out, nil
}

func (f *fakeAppUpdater) DownloadAndVerify(_ context.Context, _ domain.UpdateInfo, onProgress func(int64, int64)) (string, error) {
	if onProgress != nil {
		onProgress(1024, 1024)
	}
	return f.stagedPath, nil
}

func (f *fakeAppUpdater) ScheduleReplaceAndRestart(_ string, targetExePath string, _ int) error {
	f.scheduledTo = targetExePath
	return nil
}

func TestCheckForUpdatesAndThreeDaySnooze(t *testing.T) {
	ctx := context.Background()
	upd := &fakeAppUpdater{
		info: domain.UpdateInfo{
			LatestVersion:   "1.5.0",
			TagName:         "v1.5.0",
			DownloadURL:     "https://example.com/Vexel.exe",
			UpdateAvailable: true,
		},
		stagedPath: "C:\\Temp\\Vexel-1.5.0.exe",
	}
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{},
		Dialer:   &fakeDialer{},
		Proxy:    &fakeProxy{},
		Repo:     repo,
		Updater:  upd,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	// 1. First startup check should prompt for v1.5.0.
	info1, err := svc.CheckForUpdates(ctx, false)
	if err != nil || !info1.UpdateAvailable || !info1.ShouldPrompt {
		t.Fatalf("expected UpdateAvailable=true ShouldPrompt=true on first check, got %+v err=%v", info1, err)
	}

	// 2. User declines / clicks Remind in 3 Days -> persists ~72h snooze and suppresses non-forced prompts.
	until, err := svc.SnoozeUpdateReminder(3)
	if err != nil || until <= 0 {
		t.Fatalf("SnoozeUpdateReminder failed: %v", err)
	}
	info2, err := svc.CheckForUpdates(ctx, false)
	if err != nil || !info2.UpdateAvailable || info2.ShouldPrompt {
		t.Fatalf("expected ShouldPrompt=false while inside 3-day snooze window, got %+v err=%v", info2, err)
	}

	// 3. Forced manual check still sets ShouldPrompt=true.
	info3, err := svc.CheckForUpdates(ctx, true)
	if err != nil || !info3.ShouldPrompt {
		t.Fatalf("expected forced check to set ShouldPrompt=true, got %+v err=%v", info3, err)
	}
}

type fakeHelperService struct {
	available       bool
	instanceID      string
	routes          []domain.SessionRoute
	namespaces      []string
	syncCalls       int
	revertCalls     int
	tunStartCalls   int
	ensureRunCalls  int
}

func (f *fakeHelperService) Status(_ context.Context) domain.ServiceStatus {
	if f.available {
		return domain.ServiceStatus{Installed: true, Running: true, State: "running"}
	}
	return domain.ServiceStatus{Installed: false, Running: false, State: "not_installed"}
}
func (f *fakeHelperService) Install(_ context.Context) error   { f.available = true; return nil }
func (f *fakeHelperService) Uninstall(_ context.Context) error { f.available = false; return nil }
func (f *fakeHelperService) Start(_ context.Context) error     { f.available = true; return nil }
func (f *fakeHelperService) Stop(_ context.Context) error      { f.available = false; return nil }
func (f *fakeHelperService) Restart(_ context.Context) error { f.available = true; return nil }
func (f *fakeHelperService) EnsureRunning()                   { f.ensureRunCalls++; f.available = true }
func (f *fakeHelperService) SyncServiceBinary() (bool, error) { return false, nil }
func (f *fakeHelperService) InstanceID() string {
	if !f.available {
		return ""
	}
	if f.instanceID == "" {
		return "inst-1"
	}
	return f.instanceID
}
func (f *fakeHelperService) IsHelperAvailable() bool { return f.available }
func (f *fakeHelperService) StartStandaloneTUN(_ context.Context, _ domain.CoreMode, _ domain.ProxyConfig, _ *domain.NetworkAdapter, _ []domain.Rule, _ []domain.AppRule, _ bool, _ bool, _ domain.ActiveDirectoryInfo) (string, error) {
	f.tunStartCalls++
	return "Vexel-VPN", nil
}
func (f *fakeHelperService) GetTUNStats(_ context.Context) (domain.TUNStats, error) {
	return domain.TUNStats{}, nil
}
func (f *fakeHelperService) HotSwapStandaloneConfig(_ context.Context, _ domain.ProxyConfig, _ string) error {
	return nil
}
func (f *fakeHelperService) StopStandaloneTUN(_ context.Context) error { return nil }
func (f *fakeHelperService) SetKillSwitch(_ context.Context, _ bool, _ *domain.NetworkAdapter, _ string, _ []domain.Rule, _ bool, _ domain.ActiveDirectoryInfo) error {
	return nil
}
func (f *fakeHelperService) SyncTransparent(_ context.Context, routes []domain.SessionRoute, adDomain string, _ []string, directDomains []string, _ []string) ([]domain.SessionRoute, []string, []string, error) {
	f.syncCalls++
	f.routes = append([]domain.SessionRoute(nil), routes...)
	var ns []string
	if adDomain != "" {
		ns = append(ns, "."+adDomain)
	}
	ns = append(ns, directDomains...)
	f.namespaces = ns
	return f.routes, f.namespaces, nil, nil
}
func (f *fakeHelperService) RevertTransparent(_ context.Context) error {
	f.revertCalls++
	f.routes = nil
	f.namespaces = nil
	return nil
}
func (f *fakeHelperService) DisconnectExternalTunnel(_ context.Context, _ domain.ExternalTunnelInfo) error {
	return nil
}

func TestTransparentRoutingViaHelperServiceWithoutAdmin(t *testing.T) {
	ctx := context.Background()
	helper := &fakeHelperService{available: true}
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{list: []domain.NetworkAdapter{
			{Index: 5, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.50"}, Gateways: []string{"192.168.1.1"}},
		}},
		Dialer:        &fakeDialer{},
		Proxy:         &fakeProxy{},
		Privilege:     &fakePriv{admin: false}, // Non-admin GUI!
		HelperService: helper,
		Repo:          repo,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	if _, err := svc.AddRule(ctx, "10.20.30.40", domain.ActionDirect, "Internal SQL", ""); err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode(true) without Admin should succeed via VexelService, got %v", err)
	}
	if helper.syncCalls == 0 || len(helper.routes) == 0 {
		t.Fatalf("expected SyncTransparent called with routes, got syncCalls=%d routes=%d", helper.syncCalls, len(helper.routes))
	}

	snap, err := svc.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if snap.IsAdmin {
		t.Fatalf("expected IsAdmin=false in non-admin test")
	}
	if !snap.TransparentActive || len(snap.SessionRoutes) == 0 || snap.TransparentWarning != "" {
		t.Fatalf("expected TransparentActive=true with routes and empty warning, got active=%v routes=%d warn=%q",
			snap.TransparentActive, len(snap.SessionRoutes), snap.TransparentWarning)
	}

	// Turning off or exiting MUST call RevertTransparent on the helper service.
	svc.StopAll(ctx)
	if helper.revertCalls == 0 || len(helper.routes) != 0 {
		t.Fatalf("expected RevertTransparent called on StopAll, got revertCalls=%d routes=%d", helper.revertCalls, len(helper.routes))
	}
}

func TestHelperWatchdogRestoresTUNAndRoutesAfterServiceRestart(t *testing.T) {
	ctx := context.Background()
	helper := &fakeHelperService{available: true, instanceID: "inst-1"}
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{list: []domain.NetworkAdapter{
			{Index: 5, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.50"}, Gateways: []string{"192.168.1.1"}},
		}},
		Dialer:        &fakeDialer{},
		Proxy:         &fakeProxy{},
		Privilege:     &fakePriv{admin: false},
		HelperService: helper,
		ConfigEngine:  &fakeConfigEngine{},
		ConfigParser:  &fakeConfigParser{},
		SystemProxy:   &fakeSysProxy{},
		Repo:          repo,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	svc.StartAll(ctx)
	if _, err := svc.AddRule(ctx, "10.20.30.40", domain.ActionDirect, "Internal", ""); err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	if err := svc.SetTransparentMode(ctx, true); err != nil {
		t.Fatalf("SetTransparentMode failed: %v", err)
	}
	if _, err := svc.Configs().AddConfigsRaw(ctx, "vless://uuid@1.2.3.4:443#Node-DE"); err != nil {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}
	mode := domain.CoreModeHybrid
	if err := svc.Configs().UpdateSettings(ctx, CoreSettingsUpdate{CoreMode: &mode}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	if err := svc.Configs().StartStandalone(ctx); err != nil {
		t.Fatalf("StartStandalone failed: %v", err)
	}

	prevSync := helper.syncCalls
	prevTun := helper.tunStartCalls

	// Simulate VexelService crashing & SCM restarting it with a new IPC token/instanceID.
	helper.instanceID = "inst-2"
	svc.checkHelperWatchdogOnce(ctx)

	if helper.syncCalls <= prevSync {
		t.Fatalf("expected watchdog to re-sync Windows routes after service restart (before=%d after=%d)", prevSync, helper.syncCalls)
	}
	if helper.tunStartCalls <= prevTun {
		t.Fatalf("expected watchdog to restore active TUN connection after service restart (before=%d after=%d)", prevTun, helper.tunStartCalls)
	}
}

type fakeExternalTunnelCtrl struct {
	info            *domain.ExternalTunnelInfo
	clearedSysProxy bool
	directDiscCalls int
}

func (f *fakeExternalTunnelCtrl) DetectExternal(_ []domain.NetworkAdapter, _ bool, _ string, _ bool, _ string) *domain.ExternalTunnelInfo {
	if f.info == nil || !f.info.Active {
		return nil
	}
	cp := *f.info
	return &cp
}
func (f *fakeExternalTunnelCtrl) ClearExternalSystemProxy() error {
	f.clearedSysProxy = true
	return nil
}
func (f *fakeExternalTunnelCtrl) DisconnectExternal(_ context.Context, _ domain.ExternalTunnelInfo) error {
	f.directDiscCalls++
	f.info = nil
	return nil
}

func TestExternalTunnelDetectedAndDisconnectedViaHelperWhenNonAdmin(t *testing.T) {
	ctx := context.Background()
	helper := &fakeHelperService{available: true}
	extCtrl := &fakeExternalTunnelCtrl{
		info: &domain.ExternalTunnelInfo{
			Active:       true,
			Kind:         "both",
			AppName:      "Happ",
			AdapterName:  "happ-xray",
			ProxyAddress: "127.0.0.1:10809",
		},
	}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{list: []domain.NetworkAdapter{
			{Index: 5, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.50"}, Gateways: []string{"192.168.1.1"}},
			{Index: 9, Name: "happ-xray", Kind: domain.AdapterKindTunnel, IsUp: true},
		}},
		Dialer:         &fakeDialer{},
		Proxy:          &fakeProxy{},
		Privilege:      &fakePriv{admin: false},
		HelperService:  helper,
		ExternalTunnel: extCtrl,
		Repo:           &fakeRepo{cfg: domain.DefaultConfig()},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	snap, err := svc.StatusWithRoutes(false)
	if err != nil {
		t.Fatalf("StatusWithRoutes failed: %v", err)
	}
	if snap.ExternalTunnel == nil || !snap.ExternalTunnel.Active || snap.ExternalTunnel.AppName != "Happ" {
		t.Fatalf("expected ExternalTunnel Happ in status snapshot, got %+v", snap.ExternalTunnel)
	}

	if err := svc.DisconnectExternalTunnel(ctx); err != nil {
		t.Fatalf("DisconnectExternalTunnel failed: %v", err)
	}
	if !extCtrl.clearedSysProxy {
		t.Fatalf("expected user-session HKCU system proxy to be cleared directly")
	}
	if extCtrl.directDiscCalls != 0 {
		t.Fatalf("expected elevated TUN disconnect to delegate to VexelService, not direct fallback")
	}
}

func TestDNSSinkholePrivateIPNotBypassedAsLANForExternalDomain(t *testing.T) {
	ctx := context.Background()
	cfg := domain.DefaultConfig()
	cfg.BypassLocalNetworks = true
	cfg.DefaultAction = domain.ActionTunnel

	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{list: []domain.NetworkAdapter{
			{Index: 5, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.50"}, Gateways: []string{"192.168.1.1"}},
			{Index: 9, Name: "Vexel-VPN", Kind: domain.AdapterKindTunnel, IsUp: true, IPv4Addrs: []string{"198.18.0.1"}},
		}},
		Resolver: &fakeResolver{records: map[string][]netip.Addr{
			// Simulate ISP DNS poisoning returning RFC1918 sinkhole 10.10.34.34 for blocked external domain.
			"twitter.com": {netip.MustParseAddr("10.10.34.34")},
		}},
		Dialer: &fakeDialer{},
		Proxy:  &fakeProxy{},
		Repo:   &fakeRepo{cfg: cfg},
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	decision, _, _ := svc.evaluateTarget(ctx, "", "twitter.com")
	if decision.Action != domain.ActionTunnel {
		t.Fatalf("ISP DNS sinkhole 10.10.34.34 must NOT bypass tunnel as local LAN; got action=%q reason=%q", decision.Action, decision.Reason)
	}

	// Literal private IPv4 MUST still bypass as local LAN.
	lanDec, _, _ := svc.evaluateTarget(ctx, "", "192.168.1.1")
	if lanDec.Action != domain.ActionDirect {
		t.Fatalf("literal LAN IP 192.168.1.1 should route Direct, got %q", lanDec.Action)
	}
}

func TestImportConfigPreservesConfigsAndSubscriptions(t *testing.T) {
	ctx := context.Background()
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters:     &fakeAdapters{},
		Dialer:       &fakeDialer{},
		Proxy:        &fakeProxy{},
		ConfigParser: &fakeConfigParser{},
		ConfigEngine: &fakeConfigEngine{},
		Repo:         repo,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}

	imp := domain.DefaultConfig()
	imp.Language = "fa"
	imp.Theme = "light"
	imp.Configs = []domain.ProxyConfig{
		{ID: "cfg-1", Name: "DE-Node", Protocol: "vless", Server: "1.2.3.4", Port: 443, RawURI: "vless://uuid@1.2.3.4:443#DE", Enabled: true},
	}
	imp.Subscriptions = []domain.Subscription{
		{ID: "sub-1", Name: "MainSub", URL: "https://sub.example.com/list", Enabled: true},
	}

	if err := svc.ImportConfig(ctx, imp); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	exp := svc.ExportConfig()
	if len(exp.Configs) != 1 || exp.Configs[0].ID != "cfg-1" {
		t.Fatalf("expected imported Configs to be preserved, got %+v", exp.Configs)
	}
	if len(exp.Subscriptions) != 1 || exp.Subscriptions[0].ID != "sub-1" {
		t.Fatalf("expected imported Subscriptions to be preserved, got %+v", exp.Subscriptions)
	}
	if exp.Language != "fa" || exp.Theme != "light" {
		t.Fatalf("expected imported language/theme preserved, got %q/%q", exp.Language, exp.Theme)
	}
}

func TestConcurrentStatusAndSelectStandaloneNoDeadlock(t *testing.T) {
	ctx := context.Background()
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{list: []domain.NetworkAdapter{
			{Index: 5, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.50"}, Gateways: []string{"192.168.1.1"}},
		}},
		Dialer:       &fakeDialer{},
		Proxy:        &fakeProxy{},
		ConfigParser: &fakeConfigParser{},
		ConfigEngine: &fakeConfigEngine{},
		SystemProxy:  &fakeSysProxy{},
		Repo:         repo,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}
	added, err := svc.Configs().AddConfigsRaw(ctx, "vless://uuid@1.2.3.4:443#Node-1")
	if err != nil || len(added) != 1 {
		t.Fatalf("AddConfigsRaw failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			_, _, _ = svc.Configs().Status()
		}
	}()
	for i := 0; i < 40; i++ {
		_ = svc.Configs().SelectStandaloneConfig(ctx, domain.CoreSelectManual, added[0].ID)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("potential AB-BA deadlock detected between Status() and SelectStandaloneConfig()")
	}
}
