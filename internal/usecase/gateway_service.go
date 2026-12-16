package usecase

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

// SettingsUpdate describes mutable user preferences for the middle-layer gateway.
type SettingsUpdate struct {
	ListenAddr             string            `json:"listenAddr"`
	DefaultAction          domain.RuleAction `json:"defaultAction"`
	TunnelAdapterName      string            `json:"tunnelAdapterName"`
	DirectAdapterName      string            `json:"directAdapterName"`
	DirectDNS              string            `json:"directDns"`
	UpstreamTunnelURL      string            `json:"upstreamTunnelUrl"`
	AutoStartProxy         bool              `json:"autoStartProxy"`
	BypassLocalNetworks    bool              `json:"bypassLocalNetworks"`
	TransparentEnabled     bool              `json:"transparentEnabled"`
	Language               string            `json:"language,omitempty"`
	Theme                  string            `json:"theme,omitempty"`
	AutoUpdateCheckEnabled *bool             `json:"autoUpdateCheckEnabled,omitempty"`
	StartWithWindows       *bool             `json:"startWithWindows,omitempty"`
	StartMinimized         *bool             `json:"startMinimized,omitempty"`
	AutoConnectOnLaunch    *bool             `json:"autoConnectOnLaunch,omitempty"`
}

// PreferencesPatch updates UI/startup preference fields without touching adapter/proxy settings.
type PreferencesPatch struct {
	Language               *string `json:"language,omitempty"`
	Theme                  *string `json:"theme,omitempty"`
	AutoUpdateCheckEnabled *bool   `json:"autoUpdateCheckEnabled,omitempty"`
	StartWithWindows       *bool   `json:"startWithWindows,omitempty"`
	StartMinimized         *bool   `json:"startMinimized,omitempty"`
	AutoConnectOnLaunch    *bool   `json:"autoConnectOnLaunch,omitempty"`
}

// BulkAddResult summarizes a batch rule addition operation.
type BulkAddResult struct {
	Added   []domain.Rule `json:"added"`
	Skipped []string      `json:"skipped"`
}

// GatewayService orchestrates:
//  1. Mixed SOCKS5 + HTTP/HTTPS middle-layer proxy (zero OS changes, no Admin)
//  2. Raw TCP Bridge / Port Forwarder for SSMS, SQL Server, RDP, SSH (zero OS changes, no Admin)
//  3. Optional Transparent Session Mode for proxy-unaware apps using original IPs (in-memory only, auto-reverted on exit)
type GatewayService struct {
	mu          sync.RWMutex
	adapters       ports.AdapterDiscovery
	adDiscovery    ports.ActiveDirectoryDiscovery
	launcher       ports.AppLauncher
	filePicker     ports.FilePicker
	proxyDiscovery ports.ProxyDiscovery
	iconExtractor  ports.IconExtractor
	dialer         ports.OutboundDialer
	proxy       ports.ProxyServer
	bridges     ports.BridgeManager
	repo        ports.ConfigRepository
	countries   ports.CountryStore
	countryMu   sync.Mutex
	resolver    ports.HostResolver
	ifResolver  ports.InterfaceResolver
	recorder    ports.TrafficRecorder
	priv           ports.PrivilegeManager
	helperService  ports.HelperServiceManager
	externalTunnel ports.ExternalTunnelController
	autoStart      ports.AutoStartManager
	updater        ports.AppUpdater
	appLogPath     string
	serviceLogPath string
	transparent    *TransparentSession
	appTracker  *AppTracker
	policy      *PolicyEngine
	configs     *ConfigOrchestrator

	cfg       domain.AppConfig
	lastError string

	helperStoppedByUser atomic.Bool
	lastHelperInstID    string
	lastDirectNetSig    string

	updateMu       sync.Mutex
	lastUpdateInfo *domain.UpdateInfo
	updateApply    domain.UpdateApplyStatus

	cacheMu             sync.RWMutex
	cachedAdapters      []domain.NetworkAdapter
	cachedAdaptersAt    time.Time
	cachedAD            domain.ActiveDirectoryInfo
	cachedADAt          time.Time
	cachedSvcStatus     domain.ServiceStatus
	cachedSvcStatusAt   time.Time
	cachedExtTunnel     *domain.ExternalTunnelInfo
	cachedExtTunnelAt   time.Time
	lastAppRouteHash    string
}

// GatewayDeps groups injected port dependencies for clean construction.
type GatewayDeps struct {
	Adapters       ports.AdapterDiscovery
	ADDiscovery    ports.ActiveDirectoryDiscovery
	Processes      ports.ProcessInspector
	Launcher       ports.AppLauncher
	FilePicker     ports.FilePicker
	ProxyDiscovery ports.ProxyDiscovery
	IconExtractor  ports.IconExtractor
	Dialer         ports.OutboundDialer
	Proxy         ports.ProxyServer
	Bridges       ports.BridgeManager
	SessionRoutes ports.SessionRouteTable
	SessionDNS    ports.SessionDNSManager
	LocalDNS      ports.LocalDNSServer
	Privilege     ports.PrivilegeManager
	Repo          ports.ConfigRepository
	Countries     ports.CountryStore
	Resolver       ports.HostResolver
	IfResolver     ports.InterfaceResolver
	Recorder       ports.TrafficRecorder
	ConfigParser   ports.ConfigParser
	SubFetcher     ports.SubscriptionFetcher
	ConfigEngine   ports.ConfigRuntimeEngine
	SystemProxy    ports.SystemProxyManager
	HelperService  ports.HelperServiceManager
	ExternalTunnel ports.ExternalTunnelController
	AutoStart      ports.AutoStartManager
	Updater        ports.AppUpdater
	AppLogPath     string
	ServiceLogPath string
}

// NewGatewayService constructs a GatewayService with injected port dependencies.
func NewGatewayService(deps GatewayDeps) (*GatewayService, error) {
	cfg, err := deps.Repo.Load()
	if err != nil {
		return nil, err
	}

	svc := &GatewayService{
		adapters:       deps.Adapters,
		adDiscovery:    deps.ADDiscovery,
		launcher:       deps.Launcher,
		filePicker:     deps.FilePicker,
		proxyDiscovery: deps.ProxyDiscovery,
		iconExtractor:  deps.IconExtractor,
		dialer:         deps.Dialer,
		proxy:          deps.Proxy,
		bridges:        deps.Bridges,
		repo:           deps.Repo,
		countries:      deps.Countries,
		resolver:       deps.Resolver,
		ifResolver:     deps.IfResolver,
		recorder:       deps.Recorder,
		priv:           deps.Privilege,
		helperService:  deps.HelperService,
		externalTunnel: deps.ExternalTunnel,
		autoStart:      deps.AutoStart,
		updater:        deps.Updater,
		appLogPath:     deps.AppLogPath,
		serviceLogPath: deps.ServiceLogPath,
		transparent:    NewTransparentSession(deps.SessionRoutes, deps.SessionDNS, deps.LocalDNS, deps.Resolver, deps.IfResolver, deps.Privilege),
		appTracker:     NewAppTracker(deps.Processes),
		policy:         NewPolicyEngine(),
		cfg:            cfg,
	}
	for i := range svc.cfg.Rules {
		r := &svc.cfg.Rules[i]
		if r.TargetKind == domain.TargetCountry {
			if err := svc.loadCountryRule(context.Background(), r, false); err != nil {
				// Keep the row available for repair without claiming an active policy.
				r.Enabled = false
				r.CountryCount, r.CountryIPs = 0, nil
			}
		}
	}
	svc.transparent.SetHelperService(deps.HelperService)
	svc.configs = newConfigOrchestrator(svc, deps.ConfigParser, deps.SubFetcher, deps.ConfigEngine, deps.SystemProxy)
	return svc, nil
}

// Configs returns the ConfigOrchestrator managing proxy configs, subscriptions, standalone Core, and failover.
func (s *GatewayService) Configs() *ConfigOrchestrator {
	return s.configs
}

// StartConfigMonitor starts background subscription auto-updates and mid-connection health/geo failover.
func (s *GatewayService) StartConfigMonitor(ctx context.Context) {
	if s.configs != nil {
		s.configs.StartMonitor(ctx)
	}
}

// StartAppMonitor periodically scans configured AppRules' process trees for new child processes
// and remote IPs, syncing Transparent Session Mode automatically when new IPs appear.
func (s *GatewayService) StartAppMonitor(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.RLock()
			appRules := append([]domain.AppRule(nil), s.cfg.AppRules...)
			transparentOn := s.cfg.TransparentEnabled
			s.mu.RUnlock()

			if len(appRules) == 0 {
				continue
			}

			_, discovered := s.appTracker.ScanAppRules(appRules, true)
			if !transparentOn || !s.transparent.CanManageRoutes() {
				continue
			}

			hash := hashAppRoutes(discovered)
			s.cacheMu.Lock()
			changed := hash != s.lastAppRouteHash
			s.lastAppRouteHash = hash
			s.cacheMu.Unlock()

			if changed {
				go func() {
					defer recoverPanic("sysconn-transparent-sync")
					syncCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					_ = s.syncTransparentIfEnabled(syncCtx)
				}()
			}
		}
	}
}

// StartAll starts the middle-layer services only if AutoStartProxy is explicitly enabled,
// plus Transparent Session Mode if explicitly enabled. Standalone Config Core always stays disconnected on launch until the user connects manually.
func (s *GatewayService) StartAll(ctx context.Context) {
	if s.helperService != nil {
		// Record current helper instance ID synchronously (local file read, <1ms) so watchdog baselines immediately.
		s.mu.Lock()
		s.lastHelperInstID = s.helperService.InstanceID()
		s.mu.Unlock()
	}

	if s.AutoStartEnabled() {
		_ = s.StartGateway()
	}

	s.mu.Lock()
	autoConn := s.cfg.AutoConnectOnLaunch && len(s.cfg.Configs) > 0
	if s.cfg.CoreEnabled {
		s.cfg.CoreEnabled = false
		_ = s.repo.Save(s.cfg)
	}
	s.mu.Unlock()

	// Run potentially slow startup maintenance (service binary sync, SCM start, transparent route/DNS sync)
	// asynchronously so the UI window opens immediately even when another VPN/proxy is active.
	go func() {
		defer recoverPanic("startup-sync")
		if s.helperService != nil {
			_, _ = s.helperService.SyncServiceBinary()
			s.helperService.EnsureRunning()
			if inst := s.helperService.InstanceID(); inst != "" {
				s.mu.Lock()
				s.lastHelperInstID = inst
				s.mu.Unlock()
			}
		}
		_ = s.syncTransparentIfEnabled(ctx)
	}()

	if autoConn && s.configs != nil {
		go func() {
			defer recoverPanic("auto-connect")
			select {
			case <-ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
			_ = s.configs.StartStandalone(ctx)
		}()
	}
}

// StartHelperWatchdog watches VexelService in the background:
//  1. If the service stopped unexpectedly (not stopped by user), restarts it without UAC.
//  2. Whenever VexelService restarts (new InstanceID), restores active TUN / Kill-Switch / Windows routes.
func (s *GatewayService) StartHelperWatchdog(ctx context.Context) {
	if s.helperService == nil {
		return
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.checkHelperWatchdogOnce(ctx)
		}
	}
}

func (s *GatewayService) checkHelperWatchdogOnce(ctx context.Context) {
	if s.helperService == nil {
		return
	}
	if !s.helperStoppedByUser.Load() {
		st := s.helperService.Status(ctx)
		if st.Installed && !st.Running && st.State == "stopped" {
			s.helperService.EnsureRunning()
		}
	}

	curID := s.helperService.InstanceID()
	if curID == "" {
		return
	}
	s.mu.Lock()
	prevID := s.lastHelperInstID
	if curID == prevID {
		s.mu.Unlock()
		return
	}
	s.lastHelperInstID = curID
	s.mu.Unlock()

	if !s.helperService.IsHelperAvailable() {
		return
	}
	s.syncTransparentIfEnabled(ctx)
	if s.configs != nil {
		_ = s.configs.RecoverStandaloneAfterServiceRestart(ctx)
	}
}

// StopAll cleanly shuts down the proxy, standalone TUN/system proxy, all TCP bridges, and temporary session routes.
func (s *GatewayService) StopAll(ctx context.Context) {
	if s.configs != nil {
		_ = s.configs.StopStandalone(ctx, false)
		_ = s.configs.DisableKillSwitch(ctx)
		if s.configs.engine != nil {
			_ = s.configs.engine.Close()
		}
	}
	_ = s.proxy.Stop(ctx)
	if s.bridges != nil {
		_ = s.bridges.StopAll(ctx)
	}
	_ = s.transparent.RevertAll()
}

// StartGateway starts the local mixed SOCKS5/HTTP proxy listener.
func (s *GatewayService) StartGateway() error {
	s.mu.RLock()
	listenAddr := s.cfg.ListenAddr
	allowLAN := s.cfg.CoreAllowLAN
	s.mu.RUnlock()

	bindAddr := effectiveProxyBindAddr(listenAddr, allowLAN)
	if err := s.proxy.Start(bindAddr, s); err != nil {
		s.setLastError(err.Error())
		return err
	}
	s.setLastError("")
	return nil
}

func effectiveProxyBindAddr(listenAddr string, allowLAN bool) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return listenAddr
	}
	if allowLAN && (host == "" || host == "127.0.0.1" || strings.EqualFold(host, "localhost") || host == "::1") {
		return net.JoinHostPort("0.0.0.0", port)
	}
	return listenAddr
}

func localLoopbackAddr(listenAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return listenAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "::1" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return listenAddr
}

func collectLANProxyAddrs(adapters []domain.NetworkAdapter, listenAddr string) []string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, ad := range adapters {
		if !ad.IsUp || ad.Kind == domain.AdapterKindLoopback {
			continue
		}
		for _, ipStr := range ad.IPv4Addrs {
			if ipStr == "" || strings.HasPrefix(ipStr, "127.") || strings.HasPrefix(ipStr, "169.254.") {
				continue
			}
			addr := net.JoinHostPort(ipStr, port)
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				out = append(out, addr)
			}
		}
	}
	return out
}

// StopGateway stops the local mixed SOCKS5/HTTP proxy listener cleanly.
func (s *GatewayService) StopGateway(ctx context.Context) error {
	return s.proxy.Stop(ctx)
}

// AutoStartEnabled reports whether the middle-layer listener should start on launch.
func (s *GatewayService) AutoStartEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.AutoStartProxy
}

// SetTransparentMode enables or disables Transparent Session Mode (auto-reverts routes when disabled).
func (s *GatewayService) SetTransparentMode(ctx context.Context, enabled bool) error {
	s.mu.Lock()
	s.cfg.TransparentEnabled = enabled
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()
	if saveErr != nil {
		return saveErr
	}

	if !enabled {
		return s.transparent.RevertAll()
	}

	adapters, err := s.discoverAdapters(true)
	if err != nil {
		return err
	}
	s.mu.RLock()
	rules := append([]domain.Rule(nil), s.cfg.Rules...)
	appRules := append([]domain.AppRule(nil), s.cfg.AppRules...)
	tunnelName := s.cfg.TunnelAdapterName
	directName := s.cfg.DirectAdapterName
	directDNS := s.cfg.DirectDNS
	bypassLocal := s.cfg.BypassLocalNetworks
	s.mu.RUnlock()

	tunnel := pickTunnelAdapter(adapters, tunnelName)
	direct := pickDirectAdapter(adapters, directName, tunnel)
	ad := s.discoverAD(true, direct, directDNS)
	_, appRoutes := s.appTracker.ScanAppRules(appRules, true)
	return s.transparent.Sync(ctx, rules, appRoutes, tunnel, direct, directDNS, bypassLocal, ad)
}

// SetBypassLocal toggles bypassing all private/local LAN IPs (10/8, 172.16/12, 192.168/16).
func (s *GatewayService) SetBypassLocal(ctx context.Context, enabled bool) error {
	s.mu.Lock()
	s.cfg.BypassLocalNetworks = enabled
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()
	if saveErr != nil {
		return saveErr
	}
	s.syncRoutingRuntime(ctx)
	return nil
}

// RequestElevation relaunches the app as Administrator (only needed for Transparent Session Mode).
func (s *GatewayService) RequestElevation() error {
	if s.priv == nil {
		return domain.ErrNotAdmin
	}
	return s.priv.ElevateSelf()
}

// Status returns a complete live snapshot of adapters, rules, bridges, session routes, and telemetry.
func (s *GatewayService) Status() (domain.StatusSnapshot, error) {
	return s.StatusWithRoutes(true)
}

func (s *GatewayService) StatusWithRoutes(includeRoutes bool) (domain.StatusSnapshot, error) {
	adapters, err := s.discoverAdapters(false)
	if err != nil {
		return domain.StatusSnapshot{}, err
	}

	s.mu.RLock()
	cfg := s.cfg
	rulesCopy := append([]domain.Rule(nil), cfg.Rules...)
	appRulesCopy := append([]domain.AppRule(nil), cfg.AppRules...)
	bridgesCopy := append([]domain.TCPBridge(nil), cfg.Bridges...)
	lastErr := s.lastError
	s.mu.RUnlock()

	appStatuses, _ := s.appTracker.ScanAppRules(appRulesCopy, false)

	tunnel := pickTunnelAdapter(adapters, cfg.TunnelAdapterName)
	direct := pickDirectAdapter(adapters, cfg.DirectAdapterName, tunnel)

	var stats domain.TrafficStats
	var logs []domain.ConnectionLog
	if s.recorder != nil {
		stats, logs = s.recorder.Snapshot(80)
	}

	bridgeStates := make(map[string]ports.BridgeRuntimeState)
	if s.bridges != nil {
		bridgeStates = s.bridges.States()
	}
	bridgeStatuses := make([]domain.BridgeStatus, 0, len(bridgesCopy))
	for _, b := range bridgesCopy {
		st := bridgeStates[b.ID]
		bridgeStatuses = append(bridgeStatuses, domain.BridgeStatus{
			TCPBridge:        b,
			Running:          st.Running,
			Error:            st.Error,
			ActiveConns:      st.ActiveConns,
			TotalConns:       st.TotalConns,
			BytesSent:        st.BytesSent,
			BytesRecv:        st.BytesRecv,
			LastOutbound:     st.LastOutbound,
			LastLocalIP:      st.LastLocalIP,
			LastError:        st.LastError,
			LastActivityUnix: st.LastActivityUnix,
		})
	}

	sessionRoutes, routeCount, transparentWarn := s.transparent.snapshot(includeRoutes)
	adInfo := s.discoverAD(false, direct, cfg.DirectDNS)
	nrptNS := s.transparent.ActiveNRPTNamespaces()
	adInfo.NRPTNamespaces = nrptNS
	adInfo.NRPTActive = len(nrptNS) > 0

	listenAddr := cfg.ListenAddr
	proxyRunning := s.proxy != nil && s.proxy.IsRunning()
	if proxyRunning && s.proxy.ListenAddr() != "" {
		listenAddr = localLoopbackAddr(s.proxy.ListenAddr())
	}

	configsCopy := append([]domain.ProxyConfig(nil), cfg.Configs...)
	subsCopy := append([]domain.Subscription(nil), cfg.Subscriptions...)
	blockedCopy := append([]string(nil), cfg.BlockedCountries...)

	var coreStatus domain.CoreStatus
	var appActiveIDs, appGeoLabels map[string]string
	if s.configs != nil {
		coreStatus, appActiveIDs, appGeoLabels = s.configs.Status()
	}
	coreStatus.AllowLAN = cfg.CoreAllowLAN
	if cfg.CoreAllowLAN && proxyRunning {
		coreStatus.LANProxyAddrs = collectLANProxyAddrs(adapters, listenAddr)
	}
	if coreStatus.Active && coreStatus.TunnelActive {
		stats.TotalBytesSent += coreStatus.BytesSent
		stats.TotalBytesRecv += coreStatus.BytesRecv
		stats.ActiveConnections += coreStatus.ActiveTunConns
	}

	nameByID := make(map[string]string, len(configsCopy))
	for _, c := range configsCopy {
		nameByID[c.ID] = c.Name
	}
	for i := range appStatuses {
		aid := appStatuses[i].ID
		if cid, ok := appActiveIDs[aid]; ok && cid != "" {
			appStatuses[i].ActiveConfigID = cid
			appStatuses[i].ActiveConfigName = nameByID[cid]
			appStatuses[i].ActiveConfigGeo = appGeoLabels[aid]
		} else if appStatuses[i].Action == domain.ActionConfig && appStatuses[i].ConfigMode == domain.AppConfigSpecific && appStatuses[i].ConfigID != "" {
			appStatuses[i].ActiveConfigID = appStatuses[i].ConfigID
			appStatuses[i].ActiveConfigName = nameByID[appStatuses[i].ConfigID]
		}
	}

	var svcStatus domain.ServiceStatus
	if s.helperService != nil {
		s.cacheMu.RLock()
		if !s.cachedSvcStatusAt.IsZero() && time.Since(s.cachedSvcStatusAt) < 2*time.Second {
			svcStatus = s.cachedSvcStatus
			s.cacheMu.RUnlock()
		} else {
			s.cacheMu.RUnlock()
			sCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			svcStatus = s.helperService.Status(sCtx)
			cancel()
			s.cacheMu.Lock()
			s.cachedSvcStatus = svcStatus
			s.cachedSvcStatusAt = time.Now()
			s.cacheMu.Unlock()
		}
	} else {
		svcStatus = domain.ServiceStatus{State: "not_installed"}
	}

	var extTunnel *domain.ExternalTunnelInfo
	if s.externalTunnel != nil {
		s.cacheMu.RLock()
		if !s.cachedExtTunnelAt.IsZero() && time.Since(s.cachedExtTunnelAt) < 2500*time.Millisecond {
			if s.cachedExtTunnel != nil {
				cp := *s.cachedExtTunnel
				extTunnel = &cp
			}
			s.cacheMu.RUnlock()
		} else {
			s.cacheMu.RUnlock()
			extTunnel = s.externalTunnel.DetectExternal(
				adapters,
				coreStatus.Active && coreStatus.TunnelActive,
				coreStatus.TunInterface,
				coreStatus.Active && coreStatus.SystemProxySet,
				listenAddr,
			)
			s.cacheMu.Lock()
			if extTunnel != nil {
				cp := *extTunnel
				s.cachedExtTunnel = &cp
			} else {
				s.cachedExtTunnel = nil
			}
			s.cachedExtTunnelAt = time.Now()
			s.cacheMu.Unlock()
		}
	}

	return domain.StatusSnapshot{
		Running:              proxyRunning,
		ListenAddr:           listenAddr,
		DefaultAction:        cfg.DefaultAction,
		DirectDNS:            cfg.DirectDNS,
		UpstreamTunnelURL:    cfg.UpstreamTunnelURL,
		AutoStartProxy:       cfg.AutoStartProxy,
		BypassLocalNetworks:  cfg.BypassLocalNetworks,
		ActiveDirectory:      adInfo,
		IsAdmin:              s.transparent.IsAdmin(),
		TransparentEnabled:   cfg.TransparentEnabled,
		TransparentActive:    routeCount > 0,
		SessionRouteCount:    routeCount,
		SessionRoutes:        sessionRoutes,
		TransparentWarning:   transparentWarn,
		ConfigPath:           s.repo.Path(),
		TunnelConnected:      (tunnel != nil && tunnel.IsUp) || strings.TrimSpace(cfg.UpstreamTunnelURL) != "" || coreStatus.Active,
		TunnelAdapter:        tunnel,
		ExternalTunnel:       extTunnel,
		DirectAdapter:        direct,
		Adapters:             adapters,
		Rules:                rulesCopy,
		AppRules:             appStatuses,
		Bridges:              bridgeStatuses,
		Configs:              configsCopy,
		Subscriptions:        subsCopy,
		SubAutoUpdateEnabled: cfg.SubAutoUpdateEnabled,
		SubAutoUpdateMinutes: cfg.SubAutoUpdateMinutes,
		CoreSelectionMode:    cfg.CoreSelectionMode,
		CoreSelectedConfigID: cfg.CoreSelectedConfigID,
		CoreSetSystemProxy:     cfg.CoreSetSystemProxy,
		CoreAllowLAN:           cfg.CoreAllowLAN,
		CoreKillSwitch:         cfg.CoreKillSwitch,
		CoreBlockIPv6:          cfg.CoreBlockIPv6,
		StartWithWindows:       cfg.StartWithWindows,
		StartMinimized:         cfg.StartMinimized,
		AutoConnectOnLaunch:    cfg.AutoConnectOnLaunch,
		HealthCheckURL:         cfg.HealthCheckURL,
		BlockedCountries:       blockedCopy,
		Language:               domain.NormalizeLanguage(cfg.Language),
		Theme:                  domain.NormalizeTheme(cfg.Theme),
		AppVersion:             domain.NormalizeSemver(domain.AppVersion),
		AutoUpdateCheckEnabled: cfg.AutoUpdateCheckEnabled,
		UpdateSnoozeUntilUnix:  cfg.UpdateSnoozeUntilUnix,
		ServiceStatus:          svcStatus,
		CoreStatus:           coreStatus,
		Stats:                stats,
		RecentLogs:           logs,
		LastError:            lastErr,
	}, nil
}

// DisconnectExternalTunnel disconnects any active third-party VPN tunnel or external Windows system proxy
// outside Vexel, delegating elevated TUN/service teardown to VexelService when running without Admin.
func (s *GatewayService) DisconnectExternalTunnel(ctx context.Context) error {
	if s.externalTunnel == nil {
		return fmt.Errorf("external tunnel controller not configured")
	}
	adapters, err := s.discoverAdapters(true)
	if err != nil {
		return err
	}

	s.mu.RLock()
	listenAddr := s.cfg.ListenAddr
	s.mu.RUnlock()
	if s.proxy.IsRunning() && s.proxy.ListenAddr() != "" {
		listenAddr = localLoopbackAddr(s.proxy.ListenAddr())
	}

	var coreStatus domain.CoreStatus
	if s.configs != nil {
		coreStatus, _, _ = s.configs.Status()
	}

	ext := s.externalTunnel.DetectExternal(
		adapters,
		coreStatus.Active && coreStatus.TunnelActive,
		coreStatus.TunInterface,
		coreStatus.Active && coreStatus.SystemProxySet,
		listenAddr,
	)
	if ext == nil || !ext.Active {
		return nil
	}

	// Clear HKCU per-user Windows system proxy directly in the user session (LocalSystem has a different HKCU).
	if ext.ProxyAddress != "" || ext.Kind == "proxy" || ext.Kind == "both" {
		_ = s.externalTunnel.ClearExternalSystemProxy()
	}

	var discErr error
	if ext.AdapterName != "" {
		if !s.transparent.IsAdmin() && s.helperService != nil && s.helperService.IsHelperAvailable() {
			discErr = s.helperService.DisconnectExternalTunnel(ctx, *ext)
			if discErr != nil {
				// Graceful fallback (e.g. if VexelService hasn't synced the new endpoint yet or user-mode VPN).
				if directErr := s.externalTunnel.DisconnectExternal(ctx, *ext); directErr == nil {
					discErr = nil
				}
			}
		} else {
			discErr = s.externalTunnel.DisconnectExternal(ctx, *ext)
		}
	}

	_, _ = s.discoverAdapters(true)
	return discErr
}

// DialForTarget implements ports.ConnectionRouter for proxy connections.
func (s *GatewayService) DialForTarget(ctx context.Context, clientAddr string, host string, port string) (net.Conn, domain.RouteDecision, error) {
	decision, resolvedIP, matchedAppID := s.evaluateTarget(ctx, clientAddr, host)
	if matchedAppID != "" {
		s.appTracker.RecordObservedTarget(matchedAppID, host, resolvedIP)
	}
	if decision.Action == domain.ActionBlock {
		return nil, decision, domain.ErrConnectionBlocked
	}
	conn, finalDec, err := s.dialWithDecision(ctx, decision, host, resolvedIP, port)
	if matchedAppID != "" && finalDec.ResolvedIP != "" {
		s.appTracker.RecordObservedTarget(matchedAppID, host, finalDec.ResolvedIP)
	}
	return conn, finalDec, err
}

// DialByAction implements ports.BridgeDialer for raw TCP Bridge forwarding.
func (s *GatewayService) DialByAction(ctx context.Context, action domain.RuleAction, host string, port string) (net.Conn, domain.RouteDecision, error) {
	var resolvedIP string
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		resolvedIP = ip.String()
	} else if s.resolver != nil {
		if addrs, err := s.resolver.ResolveIPv4(ctx, host); err == nil && len(addrs) > 0 {
			resolvedIP = addrs[0].String()
		}
	}

	decision := domain.RouteDecision{
		Action:     action,
		ResolvedIP: resolvedIP,
		Reason:     fmt.Sprintf("TCP Bridge (%s)", action),
	}
	return s.dialWithDecision(ctx, decision, host, resolvedIP, port)
}

func (s *GatewayService) dialWithDecision(
	ctx context.Context,
	decision domain.RouteDecision,
	host string,
	resolvedIP string,
	port string,
) (net.Conn, domain.RouteDecision, error) {
	s.mu.RLock()
	tunnelName := s.cfg.TunnelAdapterName
	directName := s.cfg.DirectAdapterName
	directDNS := s.cfg.DirectDNS
	upstreamURL := strings.TrimSpace(s.cfg.UpstreamTunnelURL)
	coreSelMode := s.cfg.CoreSelectionMode
	coreSelID := s.cfg.CoreSelectedConfigID
	healthURL := s.cfg.HealthCheckURL
	s.mu.RUnlock()

	// Route via built-in Xray config (ActionConfig) or active standalone Core fallback for ActionTunnel.
	useConfig := decision.Action == domain.ActionConfig ||
		(decision.Action == domain.ActionTunnel && upstreamURL == "" && s.configs != nil && s.configs.isStandaloneActive())
	if useConfig && s.configs != nil {
		scopeKey := decision.MatchedRuleID
		mode := decision.ConfigMode
		pinnedID := decision.ConfigID
		testURL := decision.ConfigTestURL
		if decision.Action == domain.ActionTunnel || scopeKey == "" {
			scopeKey = "standalone"
			if coreSelMode == domain.CoreSelectManual {
				mode = domain.AppConfigSpecific
				pinnedID = coreSelID
			} else {
				mode = domain.AppConfigAuto
			}
			testURL = healthURL
		}
		conn, chosenCfg, err := s.configs.DialViaConfig(ctx, scopeKey, mode, pinnedID, testURL, host, port)
		if chosenCfg.Name != "" {
			decision.OutboundName = "Config (" + chosenCfg.Name + ")"
			decision.ConfigID = chosenCfg.ID
		} else {
			decision.OutboundName = "Config (Auto)"
		}
		if err != nil {
			return nil, decision, err
		}
		return conn, decision, nil
	}

	// Route via explicit per-app custom proxy (ActionProxy).
	if decision.Action == domain.ActionProxy {
		proxyTarget := strings.TrimSpace(decision.ProxyURL)
		if proxyTarget == "" {
			proxyTarget = upstreamURL
		}
		if proxyTarget == "" {
			return nil, decision, fmt.Errorf("%w: آدرس پروکسی (socks5:// یا http://) برای این برنامه تنظیم نشده است", domain.ErrAdapterUnavailable)
		}
		decision.OutboundName = "Proxy (" + proxyTarget + ")"
		conn, err := s.dialer.DialUpstreamProxy(ctx, proxyTarget, net.JoinHostPort(host, port))
		if err != nil {
			return nil, decision, err
		}
		if conn.LocalAddr() != nil {
			decision.OutboundLocalIP = conn.LocalAddr().String()
		}
		return conn, decision, nil
	}

	if decision.Action == domain.ActionTunnel && upstreamURL != "" {
		decision.OutboundName = "Upstream (" + upstreamURL + ")"
		conn, err := s.dialer.DialUpstreamProxy(ctx, upstreamURL, net.JoinHostPort(host, port))
		if err != nil {
			return nil, decision, err
		}
		if conn.LocalAddr() != nil {
			decision.OutboundLocalIP = conn.LocalAddr().String()
		}
		return conn, decision, nil
	}

	adapters, err := s.discoverAdapters(false)
	if err != nil {
		return nil, decision, err
	}

	tunnel := pickTunnelAdapter(adapters, tunnelName)
	direct := pickDirectAdapter(adapters, directName, tunnel)

	var chosen *domain.NetworkAdapter
	switch decision.Action {
	case domain.ActionTunnel:
		chosen = tunnel
		if chosen == nil || !chosen.IsUp {
			return nil, decision, fmt.Errorf("%w: tunnel adapter is not connected", domain.ErrAdapterUnavailable)
		}
	case domain.ActionDirect:
		chosen = direct
		if chosen == nil || !chosen.IsUp {
			return nil, decision, fmt.Errorf("%w: direct physical adapter is not connected", domain.ErrAdapterUnavailable)
		}
	}

	decision.OutboundName = chosen.Name
	if ip, ok := chosen.PrimaryIPv4(); ok {
		decision.OutboundLocalIP = ip.String()
	}

	// For Direct domains, resolve DNS directly over the Direct adapter (via IP_UNICAST_IF)
	// so tunnel DNS hijacking/FakeIP cannot break Iranian or corporate domains.
	dialHost := host
	if resolvedIP != "" {
		dialHost = resolvedIP
	} else if decision.Action == domain.ActionDirect && s.ifResolver != nil {
		if addrs, rErr := s.ifResolver.ResolveIPv4ViaAdapter(ctx, host, *chosen, directDNS); rErr == nil && len(addrs) > 0 {
			dialHost = addrs[0].String()
			decision.ResolvedIP = dialHost
		}
	}

	conn, err := s.dialer.DialInterface(ctx, *chosen, net.JoinHostPort(dialHost, port))
	if err != nil {
		return nil, decision, err
	}
	return conn, decision, nil
}

// ProbeTarget evaluates rules and performs a real outbound TCP dial to verify connectivity and path.
func (s *GatewayService) ProbeTarget(ctx context.Context, rawQuery string, port string) (domain.ProbeResult, error) {
	normalized, kind, err := domain.NormalizeAndClassifyTarget(rawQuery)
	if err != nil {
		return domain.ProbeResult{}, err
	}
	if port == "" {
		port = "443"
	}

	queryHost := normalized
	if kind == domain.TargetCIDR {
		queryHost = netip.MustParsePrefix(normalized).Addr().String()
	}

	started := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	conn, decision, dialErr := s.DialForTarget(probeCtx, "", queryHost, port)
	elapsed := time.Since(started).Milliseconds()

	res := domain.ProbeResult{
		Query:     rawQuery,
		Port:      port,
		Decision:  decision,
		LatencyMs: elapsed,
	}
	if dialErr != nil {
		res.Reachable = false
		res.Error = dialErr.Error()
		return res, nil
	}
	defer func() { _ = conn.Close() }()

	res.Reachable = true
	if conn.LocalAddr() != nil {
		res.ActualLocalAddr = conn.LocalAddr().String()
	}
	return res, nil
}

// Language returns the active UI language ("en" or "fa").
func (s *GatewayService) Language() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return domain.NormalizeLanguage(s.cfg.Language)
}

// InstallHelperService installs and starts the Vexel background Windows Service.
func (s *GatewayService) InstallHelperService(ctx context.Context) error {
	if s.helperService == nil {
		return fmt.Errorf("helper service manager not configured")
	}
	s.helperStoppedByUser.Store(false)
	if err := s.helperService.Install(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastHelperInstID = s.helperService.InstanceID()
	s.mu.Unlock()
	s.syncTransparentIfEnabled(ctx)
	return nil
}

// UninstallHelperService stops and removes the Vexel background Windows Service.
func (s *GatewayService) UninstallHelperService(ctx context.Context) error {
	if s.helperService == nil {
		return fmt.Errorf("helper service manager not configured")
	}
	s.helperStoppedByUser.Store(true)
	if !s.transparent.IsAdmin() {
		_ = s.transparent.RevertAll()
	}
	return s.helperService.Uninstall(ctx)
}

// StartHelperService starts the installed Vexel background Windows Service.
func (s *GatewayService) StartHelperService(ctx context.Context) error {
	if s.helperService == nil {
		return fmt.Errorf("helper service manager not configured")
	}
	s.helperStoppedByUser.Store(false)
	if err := s.helperService.Start(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastHelperInstID = s.helperService.InstanceID()
	s.mu.Unlock()
	s.syncTransparentIfEnabled(ctx)
	return nil
}

// StopHelperService stops the running Vexel background Windows Service.
func (s *GatewayService) StopHelperService(ctx context.Context) error {
	if s.helperService == nil {
		return fmt.Errorf("helper service manager not configured")
	}
	s.helperStoppedByUser.Store(true)
	if !s.transparent.IsAdmin() {
		_ = s.transparent.RevertAll()
	}
	return s.helperService.Stop(ctx)
}

// RestartHelperService restarts the installed Vexel background Windows Service.
func (s *GatewayService) RestartHelperService(ctx context.Context) error {
	if s.helperService == nil {
		return fmt.Errorf("helper service manager not configured")
	}
	s.helperStoppedByUser.Store(false)
	if err := s.helperService.Restart(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastHelperInstID = s.helperService.InstanceID()
	s.mu.Unlock()
	s.syncTransparentIfEnabled(ctx)
	if s.configs != nil {
		_ = s.configs.RecoverStandaloneAfterServiceRestart(ctx)
	}
	return nil
}

// UpdateSettings updates gateway settings and re-syncs listener & Transparent Session Mode if needed.
func (s *GatewayService) UpdateSettings(ctx context.Context, upd SettingsUpdate) error {
	listenAddr := strings.TrimSpace(upd.ListenAddr)
	if listenAddr == "" {
		listenAddr = domain.DefaultConfig().ListenAddr
	}
	if _, _, err := net.SplitHostPort(listenAddr); err != nil {
		return domain.ErrInvalidListenAddr
	}
	if err := domain.ValidateDefaultAction(upd.DefaultAction); err != nil {
		return err
	}
	upstreamURL := strings.TrimSpace(upd.UpstreamTunnelURL)
	if upstreamURL != "" {
		cleanUp, err := domain.ValidateProxyURL(upstreamURL)
		if err != nil {
			return err
		}
		if isSelfProxyLoop(cleanUp, listenAddr) {
			return fmt.Errorf("%w: upstream proxy cannot point to Vexel's own listener", domain.ErrInvalidListenAddr)
		}
		upstreamURL = cleanUp
	}

	s.mu.Lock()
	prevListen := s.cfg.ListenAddr
	prevBypassLocal := s.cfg.BypassLocalNetworks
	prevDirect := s.cfg.DirectAdapterName
	prevTunnel := s.cfg.TunnelAdapterName
	s.cfg.ListenAddr = listenAddr
	s.cfg.DefaultAction = upd.DefaultAction
	s.cfg.TunnelAdapterName = strings.TrimSpace(upd.TunnelAdapterName)
	s.cfg.DirectAdapterName = strings.TrimSpace(upd.DirectAdapterName)
	s.cfg.DirectDNS = strings.TrimSpace(upd.DirectDNS)
	s.cfg.UpstreamTunnelURL = upstreamURL
	s.cfg.AutoStartProxy = upd.AutoStartProxy
	s.cfg.BypassLocalNetworks = upd.BypassLocalNetworks
	s.cfg.TransparentEnabled = upd.TransparentEnabled
	if upd.Language != "" {
		s.cfg.Language = domain.NormalizeLanguage(upd.Language)
	}
	if upd.Theme != "" {
		s.cfg.Theme = domain.NormalizeTheme(upd.Theme)
	}
	if upd.AutoUpdateCheckEnabled != nil {
		s.cfg.AutoUpdateCheckEnabled = *upd.AutoUpdateCheckEnabled
	}
	prevStartWin := s.cfg.StartWithWindows
	prevStartMin := s.cfg.StartMinimized
	if upd.StartWithWindows != nil {
		s.cfg.StartWithWindows = *upd.StartWithWindows
	}
	if upd.StartMinimized != nil {
		s.cfg.StartMinimized = *upd.StartMinimized
	}
	if upd.AutoConnectOnLaunch != nil {
		s.cfg.AutoConnectOnLaunch = *upd.AutoConnectOnLaunch
	}
	newStartWin := s.cfg.StartWithWindows
	newStartMin := s.cfg.StartMinimized
	err := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if err != nil {
		return err
	}

	if s.autoStart != nil && (prevStartWin != newStartWin || (newStartWin && prevStartMin != newStartMin)) {
		if aErr := s.autoStart.SetEnabled(newStartWin, newStartMin); aErr != nil {
			s.setLastError(aErr.Error())
		}
	}

	if prevListen != listenAddr && s.proxy != nil && s.proxy.IsRunning() {
		_ = s.proxy.Stop(ctx)
		if startErr := s.StartGateway(); startErr != nil {
			s.setLastError(startErr.Error())
			return startErr
		}
		s.setLastError("")
	}

	if upd.TransparentEnabled {
		s.syncTransparentIfEnabled(ctx)
	} else if s.transparent != nil {
		_ = s.transparent.RevertAll()
	}
	if prevBypassLocal != upd.BypassLocalNetworks || prevDirect != strings.TrimSpace(upd.DirectAdapterName) || prevTunnel != strings.TrimSpace(upd.TunnelAdapterName) {
		s.syncStandaloneRulesIfActive(ctx)
	}
	return nil
}

// PatchPreferences atomically updates only the specified UI/startup preference fields,
// leaving any unsaved network adapter or proxy inputs untouched.
func (s *GatewayService) PatchPreferences(_ context.Context, patch PreferencesPatch) error {
	s.mu.Lock()
	prevStartWin := s.cfg.StartWithWindows
	prevStartMin := s.cfg.StartMinimized
	if patch.Language != nil {
		s.cfg.Language = domain.NormalizeLanguage(*patch.Language)
	}
	if patch.Theme != nil {
		s.cfg.Theme = domain.NormalizeTheme(*patch.Theme)
	}
	if patch.AutoUpdateCheckEnabled != nil {
		s.cfg.AutoUpdateCheckEnabled = *patch.AutoUpdateCheckEnabled
	}
	if patch.StartWithWindows != nil {
		s.cfg.StartWithWindows = *patch.StartWithWindows
	}
	if patch.StartMinimized != nil {
		s.cfg.StartMinimized = *patch.StartMinimized
	}
	if patch.AutoConnectOnLaunch != nil {
		s.cfg.AutoConnectOnLaunch = *patch.AutoConnectOnLaunch
	}
	newStartWin := s.cfg.StartWithWindows
	newStartMin := s.cfg.StartMinimized
	err := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if err != nil {
		return err
	}
	if s.autoStart != nil && (prevStartWin != newStartWin || (newStartWin && prevStartMin != newStartMin)) {
		if aErr := s.autoStart.SetEnabled(newStartWin, newStartMin); aErr != nil {
			s.setLastError(aErr.Error())
		}
	}
	return nil
}

// AddRule validates and persists a new IP, CIDR, or domain rule (with optional CustomIP for internal domains).
func (s *GatewayService) AddRule(ctx context.Context, rawTarget string, action domain.RuleAction, note string, customIP string) (domain.Rule, error) {
	rule, err := s.addRuleNoSync(rawTarget, action, note, customIP)
	if err != nil {
		return domain.Rule{}, err
	}
	return rule, s.syncSavedRules(ctx)
}

func (s *GatewayService) addRuleNoSync(rawTarget string, action domain.RuleAction, note string, customIP string) (domain.Rule, error) {
	if err := domain.ValidateAction(action); err != nil {
		return domain.Rule{}, err
	}
	normalized, kind, err := domain.NormalizeAndClassifyTargetWithCustomIP(rawTarget, customIP)
	if err != nil {
		return domain.Rule{}, err
	}
	cleanCustomIP, err := domain.ValidateOptionalIPv4(customIP)
	if err != nil {
		return domain.Rule{}, err
	}
	if kind != domain.TargetDomain {
		cleanCustomIP = ""
	}

	s.mu.Lock()
	for _, existing := range s.cfg.Rules {
		if strings.EqualFold(existing.Target, normalized) {
			s.mu.Unlock()
			return domain.Rule{}, domain.ErrDuplicateRule
		}
	}

	rule := domain.Rule{
		ID:         generateID(),
		Target:     normalized,
		TargetKind: kind,
		Action:     action,
		CustomIP:   cleanCustomIP,
		Enabled:    true,
		Note:       strings.TrimSpace(note),
		CreatedAt:  time.Now().UTC(),
	}
	s.cfg.Rules = append(s.cfg.Rules, rule)
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return domain.Rule{}, saveErr
	}
	return rule, nil
}

// AddRulesBulk adds multiple targets in one batch.
func (s *GatewayService) AddRulesBulk(ctx context.Context, targets []string, action domain.RuleAction, note string) (BulkAddResult, error) {
	if err := domain.ValidateAction(action); err != nil {
		return BulkAddResult{}, err
	}

	var result BulkAddResult
	for _, raw := range targets {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Optional "domain ip" or "domain=ip" syntax in bulk paste!
		targetPart := trimmed
		customIP := ""
		if fields := strings.Fields(trimmed); len(fields) == 2 {
			targetPart = fields[0]
			customIP = fields[1]
		} else if idx := strings.IndexByte(trimmed, '='); idx > 0 {
			targetPart = strings.TrimSpace(trimmed[:idx])
			customIP = strings.TrimSpace(trimmed[idx+1:])
		}
		rule, err := s.addRuleNoSync(targetPart, action, note, customIP)
		if err != nil {
			result.Skipped = append(result.Skipped, fmt.Sprintf("%s (%v)", trimmed, err))
			continue
		}
		result.Added = append(result.Added, rule)
	}
	if len(result.Added) > 0 {
		return result, s.syncSavedRules(ctx)
	}
	return result, nil
}

// UpdateRule toggles or edits an existing rule.
func (s *GatewayService) UpdateRule(ctx context.Context, id string, enabled *bool, action *domain.RuleAction, note *string, customIP *string) (domain.Rule, error) {
	if action != nil {
		if err := domain.ValidateAction(*action); err != nil {
			return domain.Rule{}, err
		}
	}
	var cleanCustomIP *string
	if customIP != nil {
		v, err := domain.ValidateOptionalIPv4(*customIP)
		if err != nil {
			return domain.Rule{}, err
		}
		cleanCustomIP = &v
	}

	s.mu.Lock()
	idx := -1
	for i := range s.cfg.Rules {
		if s.cfg.Rules[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		s.mu.Unlock()
		return domain.Rule{}, domain.ErrRuleNotFound
	}

	if r := s.cfg.Rules[idx]; r.TargetKind == domain.TargetCountry {
		if action != nil && domain.ValidateDefaultAction(*action) != nil {
			s.mu.Unlock()
			return domain.Rule{}, domain.ErrInvalidAction
		}
		if enabled != nil && *enabled && r.CountryIPs == nil {
			s.mu.Unlock()
			return domain.Rule{}, fmt.Errorf("download the IPv4 list for %s first", r.Target)
		}
	}
	if enabled != nil {
		s.cfg.Rules[idx].Enabled = *enabled
	}
	if action != nil {
		s.cfg.Rules[idx].Action = *action
	}
	if note != nil {
		s.cfg.Rules[idx].Note = strings.TrimSpace(*note)
	}
	if cleanCustomIP != nil && s.cfg.Rules[idx].TargetKind == domain.TargetDomain {
		s.cfg.Rules[idx].CustomIP = *cleanCustomIP
	}

	updated := s.cfg.Rules[idx]
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return domain.Rule{}, saveErr
	}
	return updated, s.syncSavedRules(ctx)
}

// DeleteRule removes a rule by ID.
func (s *GatewayService) DeleteRule(ctx context.Context, id string) error {
	s.mu.Lock()
	idx := -1
	for i := range s.cfg.Rules {
		if s.cfg.Rules[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		s.mu.Unlock()
		return domain.ErrRuleNotFound
	}

	s.cfg.Rules = append(s.cfg.Rules[:idx], s.cfg.Rules[idx+1:]...)
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}
	return s.syncSavedRules(ctx)
}

// --- Application Split-Tunneling Rules (Process + Child Process Trees) ---

// ListRunningApps returns grouped running desktop applications for easy GUI selection.
func (s *GatewayService) ListRunningApps() ([]domain.RunningApp, error) {
	return s.appTracker.ListRunningApps()
}

// PickExecutable opens a native OS file dialog to select an executable path.
func (s *GatewayService) PickExecutable() (string, error) {
	if s.filePicker == nil {
		return "", fmt.Errorf("file picker is not available")
	}
	return s.filePicker.PickExecutable()
}

// ListActiveProxies returns active local/system proxies discovered on the host.
func (s *GatewayService) ListActiveProxies() ([]domain.ActiveProxyInfo, error) {
	if s.proxyDiscovery == nil {
		return []domain.ActiveProxyInfo{}, nil
	}
	return s.proxyDiscovery.ListActiveProxies()
}

// GetAppIconPNG extracts an application's embedded icon as PNG bytes, resolving exePath
// from running processes if only exeName is provided.
func (s *GatewayService) GetAppIconPNG(exePath string, exeName string) ([]byte, error) {
	if s.iconExtractor == nil {
		return nil, fmt.Errorf("icon extractor is not available")
	}
	targetPath := strings.TrimSpace(exePath)
	if targetPath == "" && strings.TrimSpace(exeName) != "" {
		if running, err := s.appTracker.ListRunningApps(); err == nil {
			for _, a := range running {
				if strings.EqualFold(a.ExeName, exeName) && a.ExePath != "" {
					targetPath = a.ExePath
					break
				}
			}
		}
	}
	if targetPath == "" {
		return nil, fmt.Errorf("executable path unavailable")
	}
	return s.iconExtractor.ExtractIconPNG(targetPath)
}

// ListSystemConnections returns all active external TCP connections across the OS with process & domain info,
// and automatically feeds any connections belonging to configured AppRules into their discovered IP/domain lists.
func (s *GatewayService) ListSystemConnections(ctx context.Context) ([]domain.SystemConnection, error) {
	conns, err := s.appTracker.ListSystemConnections()
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	appRules := append([]domain.AppRule(nil), s.cfg.AppRules...)
	transparentOn := s.cfg.TransparentEnabled
	s.mu.RUnlock()

	if len(appRules) > 0 {
		_, discovered := s.appTracker.ScanAppRules(appRules, false)
		if transparentOn && s.transparent.CanManageRoutes() {
			hash := hashAppRoutes(discovered)
			s.cacheMu.Lock()
			changed := hash != s.lastAppRouteHash
			s.lastAppRouteHash = hash
			s.cacheMu.Unlock()
			if changed {
				go func() {
					defer recoverPanic("sysconn-transparent-sync")
					syncCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					_ = s.syncTransparentIfEnabled(syncCtx)
				}()
			}
		}
	}

	return conns, nil
}

// AddAppRule validates, persists, and immediately activates an application-level routing policy.
func (s *GatewayService) AddAppRule(ctx context.Context, raw domain.AppRule) (domain.AppRule, error) {
	clean, err := domain.NormalizeAppRule(raw)
	if err != nil {
		return domain.AppRule{}, err
	}

	if clean.ExePath == "" {
		if running, rErr := s.appTracker.ListRunningApps(); rErr == nil {
			for _, a := range running {
				if strings.EqualFold(a.ExeName, clean.ExeName) && a.ExePath != "" {
					clean.ExePath = a.ExePath
					break
				}
			}
		}
	}

	s.mu.Lock()
	for _, existing := range s.cfg.AppRules {
		if strings.EqualFold(existing.ExeName, clean.ExeName) && strings.EqualFold(existing.ExePath, clean.ExePath) {
			s.mu.Unlock()
			return domain.AppRule{}, domain.ErrDuplicateAppRule
		}
	}
	clean.ID = generateID()
	clean.Enabled = true
	clean.CreatedAt = time.Now().UTC()
	s.cfg.AppRules = append(s.cfg.AppRules, clean)
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return domain.AppRule{}, saveErr
	}
	s.syncRoutingRuntime(ctx)
	return clean, nil
}

// UpdateAppRule toggles enabled/includeChildren or edits name, note, action, proxyUrl, and config failover settings.
func (s *GatewayService) UpdateAppRule(
	ctx context.Context,
	id string,
	enabled *bool,
	action *domain.RuleAction,
	includeChildren *bool,
	proxyURL *string,
	name *string,
	note *string,
	configMode *domain.AppConfigMode,
	configID *string,
	configTestURL *string,
) (domain.AppRule, error) {
	if action != nil {
		if err := domain.ValidateAppAction(*action); err != nil {
			return domain.AppRule{}, err
		}
	}
	var cleanProxyURL *string
	if proxyURL != nil {
		v, err := domain.ValidateProxyURL(*proxyURL)
		if err != nil {
			return domain.AppRule{}, err
		}
		cleanProxyURL = &v
	}

	s.mu.Lock()
	idx := -1
	for i := range s.cfg.AppRules {
		if s.cfg.AppRules[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		s.mu.Unlock()
		return domain.AppRule{}, domain.ErrAppRuleNotFound
	}

	if enabled != nil {
		s.cfg.AppRules[idx].Enabled = *enabled
	}
	if action != nil {
		s.cfg.AppRules[idx].Action = *action
	}
	if includeChildren != nil {
		s.cfg.AppRules[idx].IncludeChildren = *includeChildren
	}
	if cleanProxyURL != nil {
		s.cfg.AppRules[idx].ProxyURL = *cleanProxyURL
	}
	if name != nil {
		if n := strings.TrimSpace(*name); n != "" {
			s.cfg.AppRules[idx].Name = n
		}
	}
	if note != nil {
		s.cfg.AppRules[idx].Note = strings.TrimSpace(*note)
	}
	if configMode != nil {
		s.cfg.AppRules[idx].ConfigMode = domain.NormalizeAppConfigMode(string(*configMode))
	}
	if configID != nil {
		s.cfg.AppRules[idx].ConfigID = strings.TrimSpace(*configID)
	}
	if configTestURL != nil {
		s.cfg.AppRules[idx].ConfigTestURL = strings.TrimSpace(*configTestURL)
	}
	updated := s.cfg.AppRules[idx]
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return domain.AppRule{}, saveErr
	}
	s.syncRoutingRuntime(ctx)
	return updated, nil
}

// LaunchAppWithProxy starts TunnelRouter's local mixed proxy (if stopped), closes any currently
// running instance of the app if needed, and launches it wired through TunnelRouter's proxy.
func (s *GatewayService) LaunchAppWithProxy(id string) (string, bool, error) {
	if s.launcher == nil {
		return "", false, fmt.Errorf("app launcher is not configured")
	}

	s.mu.RLock()
	var rule *domain.AppRule
	for i := range s.cfg.AppRules {
		if s.cfg.AppRules[i].ID == id {
			cp := s.cfg.AppRules[i]
			rule = &cp
			break
		}
	}
	listenAddr := s.cfg.ListenAddr
	s.mu.RUnlock()

	if rule == nil {
		return "", false, domain.ErrAppRuleNotFound
	}

	// If this app uses built-in V2Ray/Xray config routing, verify a usable (and if Auto,
	// non-geo-blocked) config exists BEFORE terminating or launching the app.
	if rule.Action == domain.ActionConfig {
		if s.configs == nil {
			if s.Language() == "fa" {
				return "", false, fmt.Errorf("هسته کانفیگ برای بررسی و اجرای این برنامه آماده نیست")
			}
			return "", false, fmt.Errorf("config manager is not available")
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, cfgErr := s.configs.EnsureAppConfigReady(probeCtx, *rule)
		cancel()
		if cfgErr != nil {
			if s.Language() == "fa" {
				return "", false, fmt.Errorf("تا زمانی که کانفیگ سالم و بدون محدودیت لوکیشن پیدا نشود، برنامه اجرا نمی‌شود: %w", cfgErr)
			}
			return "", false, fmt.Errorf("cannot launch app until a healthy unrestricted config is available: %w", cfgErr)
		}
	}

	// Ensure local mixed proxy is running so the launched app can immediately route through it.
	if !s.proxy.IsRunning() {
		if err := s.StartGateway(); err != nil {
			return "", false, fmt.Errorf("failed to start local proxy before launch: %w", err)
		}
	}
	if activeAddr := s.proxy.ListenAddr(); activeAddr != "" {
		listenAddr = localLoopbackAddr(activeAddr)
	}

	exePath := rule.ExePath
	isRunning := false
	if running, err := s.appTracker.ListRunningApps(); err == nil {
		for _, a := range running {
			if strings.EqualFold(a.ExeName, rule.ExeName) {
				isRunning = true
				if exePath == "" && a.ExePath != "" {
					exePath = a.ExePath
				}
				break
			}
		}
	}
	if exePath == "" {
		exePath = rule.ExeName
	}

	restarted := false
	if isRunning {
		if err := s.launcher.TerminateByExeName(rule.ExeName); err != nil {
			return "", false, err
		}
		restarted = true
	}

	proxyAddr := "http://" + listenAddr
	if err := s.launcher.LaunchWithProxy(exePath, proxyAddr); err != nil {
		return "", restarted, err
	}
	return proxyAddr, restarted, nil
}

// TestAppRule tests connectivity to a target URL through the app rule's configured route/proxy
// and returns the HTTP status code, latency, and outbound path.
func (s *GatewayService) TestAppRule(ctx context.Context, id string, targetURL string) (domain.AppTestResult, error) {
	s.mu.RLock()
	var rule *domain.AppRule
	for i := range s.cfg.AppRules {
		if s.cfg.AppRules[i].ID == id {
			cp := s.cfg.AppRules[i]
			rule = &cp
			break
		}
	}
	s.mu.RUnlock()

	if rule == nil {
		return domain.AppTestResult{}, domain.ErrAppRuleNotFound
	}

	raw := strings.TrimSpace(targetURL)
	if raw == "" {
		raw = "https://www.google.com/generate_204"
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return domain.AppTestResult{}, domain.ErrInvalidTarget
	}

	decision := domain.RouteDecision{
		Action:        rule.Action,
		MatchedRuleID: rule.ID,
		ProxyURL:      rule.ProxyURL,
		ConfigMode:    rule.ConfigMode,
		ConfigID:      rule.ConfigID,
		ConfigTestURL: rule.ConfigTestURL,
		Reason:        fmt.Sprintf("تست اتصال برنامه (%s)", rule.ExeName),
	}

	res := domain.AppTestResult{
		AppID:     rule.ID,
		ExeName:   rule.ExeName,
		TargetURL: parsed.String(),
		Decision:  decision,
	}

	if rule.Action == domain.ActionBlock {
		res.Reachable = false
		res.StatusText = "مسدود (Block)"
		res.Error = "اتصال این برنامه مسدود شده است"
		return res, nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	var mu sync.Mutex
	finalDecision := decision

	transport := &http.Transport{
		DisableKeepAlives: true,
		// Connectivity probe skips certificate verification so bare IP targets and internal/self-signed
		// endpoints still return their actual HTTP status through the selected proxy/route.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // intentional for connectivity probe
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			reqHost, reqPort, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				reqHost = parsed.Hostname()
				reqPort = parsed.Port()
				if reqPort == "" {
					if strings.EqualFold(parsed.Scheme, "http") {
						reqPort = "80"
					} else {
						reqPort = "443"
					}
				}
			}
			conn, dec, dialErr := s.dialWithDecision(dCtx, decision, reqHost, "", reqPort)
			mu.Lock()
			finalDecision = dec
			mu.Unlock()
			return conn, dialErr
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return domain.AppTestResult{}, domain.ErrInvalidTarget
	}
	req.Header.Set("User-Agent", "Vexel-Probe/1.0")

	started := time.Now()
	resp, doErr := client.Do(req)
	res.LatencyMs = time.Since(started).Milliseconds()

	mu.Lock()
	res.Decision = finalDecision
	mu.Unlock()

	if doErr != nil {
		res.Reachable = false
		res.Error = doErr.Error()
		return res, nil
	}
	defer func() { _ = resp.Body.Close() }()

	res.Reachable = true
	res.StatusCode = resp.StatusCode
	res.StatusText = resp.Status
	return res, nil
}

// DeleteAppRule removes an AppRule and cleans up its runtime tracking and transparent routes.
func (s *GatewayService) DeleteAppRule(ctx context.Context, id string) error {
	s.mu.Lock()
	idx := -1
	for i := range s.cfg.AppRules {
		if s.cfg.AppRules[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		s.mu.Unlock()
		return domain.ErrAppRuleNotFound
	}

	s.cfg.AppRules = append(s.cfg.AppRules[:idx], s.cfg.AppRules[idx+1:]...)
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	s.appTracker.ForgetApp(id)
	if saveErr != nil {
		return saveErr
	}
	s.syncRoutingRuntime(ctx)
	return nil
}

// --- TCP Bridge CRUD ---

// AddBridge validates, persists, and immediately starts a new raw TCP bridge.
func (s *GatewayService) AddBridge(raw domain.TCPBridge) (domain.TCPBridge, error) {
	clean, err := domain.ValidateTCPBridge(raw)
	if err != nil {
		return domain.TCPBridge{}, err
	}

	s.mu.Lock()
	for _, existing := range s.cfg.Bridges {
		if strings.EqualFold(existing.ListenAddr, clean.ListenAddr) {
			s.mu.Unlock()
			return domain.TCPBridge{}, domain.ErrDuplicateBridge
		}
	}
	clean.ID = generateID()
	clean.Enabled = true
	s.cfg.Bridges = append(s.cfg.Bridges, clean)
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return domain.TCPBridge{}, saveErr
	}
	s.syncBridges()
	return clean, nil
}

// UpdateBridge enables/disables, changes route action, or updates service type of an existing TCP bridge.
func (s *GatewayService) UpdateBridge(id string, enabled *bool, action *domain.RuleAction, serviceType *string) (domain.TCPBridge, error) {
	if action != nil {
		if err := domain.ValidateDefaultAction(*action); err != nil {
			return domain.TCPBridge{}, err
		}
	}

	s.mu.Lock()
	idx := -1
	for i := range s.cfg.Bridges {
		if s.cfg.Bridges[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		s.mu.Unlock()
		return domain.TCPBridge{}, domain.ErrBridgeNotFound
	}

	if enabled != nil {
		s.cfg.Bridges[idx].Enabled = *enabled
	}
	if action != nil {
		s.cfg.Bridges[idx].Action = *action
	}
	if serviceType != nil {
		s.cfg.Bridges[idx].ServiceType = domain.NormalizeBridgeServiceType(*serviceType)
	}
	updated := s.cfg.Bridges[idx]
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return domain.TCPBridge{}, saveErr
	}
	s.syncBridges()
	return updated, nil
}

// DeleteBridge stops and removes a TCP bridge by ID.
func (s *GatewayService) DeleteBridge(id string) error {
	s.mu.Lock()
	idx := -1
	for i := range s.cfg.Bridges {
		if s.cfg.Bridges[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		s.mu.Unlock()
		return domain.ErrBridgeNotFound
	}

	s.cfg.Bridges = append(s.cfg.Bridges[:idx], s.cfg.Bridges[idx+1:]...)
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}
	s.syncBridges()
	return nil
}

// TestBridge actively probes a configured TCP bridge's outbound path and verifies its local listener is active.
func (s *GatewayService) TestBridge(ctx context.Context, id string) (domain.BridgeTestResult, error) {
	s.mu.RLock()
	var target *domain.TCPBridge
	for i := range s.cfg.Bridges {
		if s.cfg.Bridges[i].ID == id {
			b := s.cfg.Bridges[i]
			target = &b
			break
		}
	}
	s.mu.RUnlock()
	if target == nil {
		return domain.BridgeTestResult{}, domain.ErrBridgeNotFound
	}

	var st ports.BridgeRuntimeState
	if s.bridges != nil {
		st = s.bridges.States()[id]
	}

	res := domain.BridgeTestResult{
		BridgeID:      target.ID,
		ListenAddr:    target.ListenAddr,
		ListenRunning: st.Running,
		TargetHost:    target.TargetHost,
		TargetPort:    target.TargetPort,
		Action:        target.Action,
	}

	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	started := time.Now()
	conn, dec, dialErr := s.DialByAction(probeCtx, target.Action, target.TargetHost, target.TargetPort)
	res.LatencyMs = time.Since(started).Milliseconds()
	res.OutboundName = dec.OutboundName
	res.OutboundLocalIP = dec.OutboundLocalIP
	res.ResolvedIP = dec.ResolvedIP

	type probeRecorder interface {
		RecordProbe(id, outboundName, outboundLocalIP, errMsg string)
	}

	if dialErr != nil {
		res.Reachable = false
		res.Error = dialErr.Error()
		if pr, ok := s.bridges.(probeRecorder); ok {
			pr.RecordProbe(id, dec.OutboundName, dec.OutboundLocalIP, res.Error)
		}
		return res, nil
	}
	if conn.LocalAddr() != nil {
		res.ActualLocalAddr = conn.LocalAddr().String()
	}
	_ = conn.Close()

	res.Reachable = true
	if pr, ok := s.bridges.(probeRecorder); ok {
		pr.RecordProbe(id, dec.OutboundName, dec.OutboundLocalIP, "")
	}
	return res, nil
}

// ClearLogs clears live connection logs and counters in memory.
func (s *GatewayService) ClearLogs() {
	if s.recorder != nil {
		s.recorder.Clear()
	}
}

// ExportConfig returns a deep copy of AppConfig for backup/sharing.
func (s *GatewayService) ExportConfig() domain.AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := s.cfg
	out.Rules = append([]domain.Rule(nil), s.cfg.Rules...)
	out.AppRules = append([]domain.AppRule(nil), s.cfg.AppRules...)
	out.Bridges = append([]domain.TCPBridge(nil), s.cfg.Bridges...)
	out.Configs = append([]domain.ProxyConfig(nil), s.cfg.Configs...)
	out.Subscriptions = append([]domain.Subscription(nil), s.cfg.Subscriptions...)
	out.BlockedCountries = append([]string(nil), s.cfg.BlockedCountries...)
	return out
}

// ImportConfig replaces rules, bridges, and settings from an imported config after validation.
func (s *GatewayService) ImportConfig(ctx context.Context, imported domain.AppConfig) error {
	s.countryMu.Lock()
	defer s.countryMu.Unlock()
	cleanRules := make([]domain.Rule, 0, len(imported.Rules))
	seenRules := make(map[string]struct{})
	for _, r := range imported.Rules {
		if r.TargetKind == domain.TargetCountry {
			if err := s.loadCountryRule(ctx, &r, true); err != nil {
				return err
			}
			if _, dup := seenRules[r.Target]; dup {
				continue
			}
			seenRules[r.Target] = struct{}{}
			if r.ID == "" {
				r.ID = generateID()
			}
			if r.CreatedAt.IsZero() {
				r.CreatedAt = time.Now().UTC()
			}
			cleanRules = append(cleanRules, r)
			continue
		}
		if err := domain.ValidateAction(r.Action); err != nil {
			continue
		}
		norm, kind, err := domain.NormalizeAndClassifyTarget(r.Target)
		if err != nil {
			continue
		}
		key := strings.ToLower(norm)
		if _, dup := seenRules[key]; dup {
			continue
		}
		seenRules[key] = struct{}{}

		id := r.ID
		if id == "" {
			id = generateID()
		}
		created := r.CreatedAt
		if created.IsZero() {
			created = time.Now().UTC()
		}
		cleanCustomIP, _ := domain.ValidateOptionalIPv4(r.CustomIP)
		if kind != domain.TargetDomain {
			cleanCustomIP = ""
		}
		cleanRules = append(cleanRules, domain.Rule{
			ID:         id,
			Target:     norm,
			TargetKind: kind,
			Action:     r.Action,
			CustomIP:   cleanCustomIP,
			Enabled:    r.Enabled,
			Note:       strings.TrimSpace(r.Note),
			CreatedAt:  created,
		})
	}

	cleanBridges := make([]domain.TCPBridge, 0, len(imported.Bridges))
	seenBridges := make(map[string]struct{})
	for _, b := range imported.Bridges {
		cb, err := domain.ValidateTCPBridge(b)
		if err != nil {
			continue
		}
		key := strings.ToLower(cb.ListenAddr)
		if _, dup := seenBridges[key]; dup {
			continue
		}
		seenBridges[key] = struct{}{}
		if cb.ID == "" {
			cb.ID = generateID()
		}
		cleanBridges = append(cleanBridges, cb)
	}

	cleanAppRules := make([]domain.AppRule, 0, len(imported.AppRules))
	seenApps := make(map[string]struct{})
	for _, ar := range imported.AppRules {
		clean, err := domain.NormalizeAppRule(ar)
		if err != nil {
			continue
		}
		key := strings.ToLower(clean.ExeName + "|" + clean.ExePath)
		if _, dup := seenApps[key]; dup {
			continue
		}
		seenApps[key] = struct{}{}
		if clean.ID == "" {
			clean.ID = generateID()
		}
		if clean.CreatedAt.IsZero() {
			clean.CreatedAt = time.Now().UTC()
		}
		cleanAppRules = append(cleanAppRules, clean)
	}

	cleanConfigs := make([]domain.ProxyConfig, 0, len(imported.Configs))
	seenCfgURI := make(map[string]struct{}, len(imported.Configs))
	for _, c := range imported.Configs {
		raw := strings.TrimSpace(c.RawURI)
		if raw == "" {
			continue
		}
		if _, dup := seenCfgURI[raw]; dup {
			continue
		}
		seenCfgURI[raw] = struct{}{}
		if c.ID == "" {
			c.ID = generateID()
		}
		if c.CreatedAt.IsZero() {
			c.CreatedAt = time.Now().UTC()
		}
		cleanConfigs = append(cleanConfigs, c)
	}

	cleanSubs := make([]domain.Subscription, 0, len(imported.Subscriptions))
	seenSubURL := make(map[string]struct{}, len(imported.Subscriptions))
	for _, sub := range imported.Subscriptions {
		u := strings.TrimSpace(sub.URL)
		if u == "" || (!strings.HasPrefix(strings.ToLower(u), "http://") && !strings.HasPrefix(strings.ToLower(u), "https://")) {
			continue
		}
		if _, dup := seenSubURL[strings.ToLower(u)]; dup {
			continue
		}
		seenSubURL[strings.ToLower(u)] = struct{}{}
		sub.URL = u
		if sub.ID == "" {
			sub.ID = generateID()
		}
		cleanSubs = append(cleanSubs, sub)
	}

	s.mu.Lock()
	prevListen := s.cfg.ListenAddr
	if imported.ListenAddr != "" {
		if _, _, err := net.SplitHostPort(imported.ListenAddr); err == nil {
			s.cfg.ListenAddr = imported.ListenAddr
		}
	}
	if err := domain.ValidateDefaultAction(imported.DefaultAction); err == nil {
		s.cfg.DefaultAction = imported.DefaultAction
	}
	if imported.TunnelAdapterName != "" {
		s.cfg.TunnelAdapterName = imported.TunnelAdapterName
	}
	if imported.DirectAdapterName != "" {
		s.cfg.DirectAdapterName = imported.DirectAdapterName
	}
	if imported.DirectDNS != "" {
		s.cfg.DirectDNS = strings.TrimSpace(imported.DirectDNS)
	}
	if up := strings.TrimSpace(imported.UpstreamTunnelURL); up != "" {
		if cleanUp, err := domain.ValidateProxyURL(up); err == nil && !isSelfProxyLoop(cleanUp, s.cfg.ListenAddr) {
			s.cfg.UpstreamTunnelURL = cleanUp
		}
	} else {
		s.cfg.UpstreamTunnelURL = ""
	}
	s.cfg.Rules = cleanRules
	if len(imported.AppRules) > 0 {
		s.cfg.AppRules = cleanAppRules
	}
	if len(imported.Bridges) > 0 {
		s.cfg.Bridges = cleanBridges
	}
	if len(cleanConfigs) > 0 {
		s.cfg.Configs = cleanConfigs
	}
	if len(cleanSubs) > 0 {
		s.cfg.Subscriptions = cleanSubs
	}
	if len(imported.BlockedCountries) > 0 {
		s.cfg.BlockedCountries = append([]string(nil), imported.BlockedCountries...)
	}
	if imported.HealthCheckURL != "" {
		s.cfg.HealthCheckURL = strings.TrimSpace(imported.HealthCheckURL)
	}
	if err := domain.ValidateCoreMode(imported.CoreMode); err == nil {
		s.cfg.CoreMode = imported.CoreMode
	}
	if imported.CoreSelectionMode == domain.CoreSelectAuto || imported.CoreSelectionMode == domain.CoreSelectManual {
		s.cfg.CoreSelectionMode = imported.CoreSelectionMode
	}
	if imported.CoreSelectedConfigID != "" {
		s.cfg.CoreSelectedConfigID = imported.CoreSelectedConfigID
	}
	if imported.SubAutoUpdateMinutes > 0 {
		s.cfg.SubAutoUpdateMinutes = imported.SubAutoUpdateMinutes
	}
	if imported.Language != "" {
		s.cfg.Language = domain.NormalizeLanguage(imported.Language)
	}
	if imported.Theme != "" {
		s.cfg.Theme = domain.NormalizeTheme(imported.Theme)
	}
	newListen := s.cfg.ListenAddr
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}
	if s.proxy != nil && s.proxy.IsRunning() && prevListen != newListen {
		_ = s.proxy.Stop(ctx)
		_ = s.StartGateway()
	}
	s.syncBridges()
	return s.syncSavedRules(ctx)
}

// ResetConfig restores all rules, app rules, bridges, and settings to defaults and persists them.
func (s *GatewayService) ResetConfig(ctx context.Context) error {
	if s.configs != nil {
		_ = s.configs.StopStandalone(ctx, false)
		_ = s.configs.DisableKillSwitch(ctx)
		s.configs.ResetRuntimeState()
	}
	if s.autoStart != nil {
		_ = s.autoStart.SetEnabled(false, false)
	}
	def := domain.DefaultConfig()

	s.mu.Lock()
	prevListen := s.cfg.ListenAddr
	prevTransparent := s.cfg.TransparentEnabled
	prevAppIDs := make([]string, 0, len(s.cfg.AppRules))
	for _, a := range s.cfg.AppRules {
		prevAppIDs = append(prevAppIDs, a.ID)
	}
	s.cfg = def
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}

	if s.appTracker != nil {
		for _, id := range prevAppIDs {
			s.appTracker.ForgetApp(id)
		}
	}
	if prevTransparent && !def.TransparentEnabled && s.transparent != nil {
		_ = s.transparent.RevertAll()
	}
	s.syncBridges()
	s.syncTransparentIfEnabled(ctx)

	if s.proxy != nil && s.proxy.IsRunning() && prevListen != def.ListenAddr {
		_ = s.proxy.Stop(ctx)
		_ = s.StartGateway()
	}
	return nil
}

// CheckForUpdates queries GitHub Releases for a newer version of Vexel and evaluates 3-day snooze state.
func (s *GatewayService) CheckForUpdates(ctx context.Context, force bool) (domain.UpdateInfo, error) {
	if s.updater == nil {
		return domain.UpdateInfo{}, fmt.Errorf("app updater not configured")
	}

	s.mu.RLock()
	autoEnabled := s.cfg.AutoUpdateCheckEnabled
	snoozeUntil := s.cfg.UpdateSnoozeUntilUnix
	s.mu.RUnlock()

	curNorm := domain.NormalizeSemver(domain.AppVersion)
	if !force && !autoEnabled {
		return domain.UpdateInfo{
			CurrentVersion: curNorm,
			LatestVersion:  curNorm,
			TagName:        "v" + curNorm,
			SnoozedUntil:   snoozeUntil,
			CheckedAtUnix:  time.Now().Unix(),
		}, nil
	}

	info, err := s.updater.CheckLatest(ctx, domain.AppVersion)
	if err != nil {
		return domain.UpdateInfo{
			CurrentVersion: curNorm,
			LatestVersion:  curNorm,
			SnoozedUntil:   snoozeUntil,
			CheckedAtUnix:  time.Now().Unix(),
			Error:          err.Error(),
		}, err
	}

	now := time.Now().Unix()
	if !info.UpdateAvailable && snoozeUntil > 0 {
		s.mu.Lock()
		s.cfg.UpdateSnoozeUntilUnix = 0
		_ = s.repo.Save(s.cfg)
		s.mu.Unlock()
		snoozeUntil = 0
	}
	info.SnoozedUntil = snoozeUntil
	info.ShouldPrompt = info.UpdateAvailable && (force || now >= snoozeUntil)

	s.updateMu.Lock()
	cp := info
	s.lastUpdateInfo = &cp
	s.updateMu.Unlock()
	return info, nil
}

// GetUpdateState returns the cached update check info and live download/apply progress.
func (s *GatewayService) GetUpdateState() (domain.UpdateInfo, domain.UpdateApplyStatus) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	var info domain.UpdateInfo
	if s.lastUpdateInfo != nil {
		info = *s.lastUpdateInfo
	} else {
		curNorm := domain.NormalizeSemver(domain.AppVersion)
		info = domain.UpdateInfo{
			CurrentVersion: curNorm,
			LatestVersion:  curNorm,
		}
	}
	st := s.updateApply
	if st.State == "" {
		st.State = "idle"
	}
	return info, st
}

// SnoozeUpdateReminder defers automatic update prompts for the requested number of days (default 3 days).
func (s *GatewayService) SnoozeUpdateReminder(days int) (int64, error) {
	if days <= 0 {
		days = 3
	}
	until := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()

	s.mu.Lock()
	s.cfg.UpdateSnoozeUntilUnix = until
	saveErr := s.repo.Save(s.cfg)
	s.mu.Unlock()
	if saveErr != nil {
		return 0, saveErr
	}

	s.updateMu.Lock()
	if s.lastUpdateInfo != nil {
		s.lastUpdateInfo.ShouldPrompt = false
		s.lastUpdateInfo.SnoozedUntil = until
	}
	s.updateMu.Unlock()
	return until, nil
}

// StartAppUpdate downloads, verifies, schedules replacement of the running binary, and invokes onReadyForRestart.
func (s *GatewayService) StartAppUpdate(ctx context.Context, onReadyForRestart func()) error {
	if s.updater == nil {
		return fmt.Errorf("app updater not configured")
	}

	s.updateMu.Lock()
	curState := s.updateApply.State
	if curState == "downloading" || curState == "verifying" || curState == "applying" || curState == "restarting" {
		s.updateMu.Unlock()
		return fmt.Errorf("update already in progress")
	}
	var cached *domain.UpdateInfo
	if s.lastUpdateInfo != nil {
		cp := *s.lastUpdateInfo
		cached = &cp
	}
	s.updateMu.Unlock()

	var info domain.UpdateInfo
	if cached != nil && cached.UpdateAvailable && cached.DownloadURL != "" {
		info = *cached
	} else {
		var err error
		info, err = s.CheckForUpdates(ctx, true)
		if err != nil {
			return err
		}
	}
	if !info.UpdateAvailable {
		return fmt.Errorf("already running the latest version (%s)", info.CurrentVersion)
	}
	if strings.TrimSpace(info.DownloadURL) == "" {
		return fmt.Errorf("no downloadable Windows binary found for release %s", info.TagName)
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to resolve executable path: %w", err)
	}

	s.updateMu.Lock()
	s.updateApply = domain.UpdateApplyStatus{
		State:           "downloading",
		ProgressPercent: 0,
		TotalBytes:      info.AssetSize,
	}
	s.updateMu.Unlock()

	go func() {
		defer recoverPanic("app-update")
		dlCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		stagedPath, dlErr := s.updater.DownloadAndVerify(dlCtx, info, func(dl, tot int64) {
			pct := 0
			if tot > 0 {
				pct = int((dl * 100) / tot)
				if pct > 99 {
					pct = 99
				}
			}
			s.updateMu.Lock()
			s.updateApply.State = "downloading"
			s.updateApply.DownloadedBytes = dl
			if tot > 0 {
				s.updateApply.TotalBytes = tot
			}
			s.updateApply.ProgressPercent = pct
			s.updateMu.Unlock()
		})
		if dlErr != nil {
			s.updateMu.Lock()
			s.updateApply = domain.UpdateApplyStatus{
				State: "error",
				Error: dlErr.Error(),
			}
			s.updateMu.Unlock()
			return
		}

		s.updateMu.Lock()
		s.updateApply.State = "applying"
		s.updateApply.ProgressPercent = 99
		s.updateMu.Unlock()

		if schedErr := s.updater.ScheduleReplaceAndRestart(stagedPath, exePath, os.Getpid()); schedErr != nil {
			s.updateMu.Lock()
			s.updateApply = domain.UpdateApplyStatus{
				State: "error",
				Error: schedErr.Error(),
			}
			s.updateMu.Unlock()
			return
		}

		s.updateMu.Lock()
		s.updateApply.State = "restarting"
		s.updateApply.ProgressPercent = 100
		s.updateMu.Unlock()

		if onReadyForRestart != nil {
			time.Sleep(350 * time.Millisecond)
			onReadyForRestart()
		}
	}()

	return nil
}

func (s *GatewayService) syncStandaloneRulesIfActive(ctx context.Context) error {
	if s.configs != nil {
		return s.configs.SyncStandaloneRules(ctx)
	}
	return nil
}

func (s *GatewayService) syncRoutingRuntime(ctx context.Context) error {
	return errors.Join(s.syncTransparentIfEnabled(ctx), s.syncStandaloneRulesIfActive(ctx))
}

// RuleSyncError distinguishes a persisted edit from a validation or save failure.
type RuleSyncError struct{ Cause error }

func (e *RuleSyncError) Error() string { return "rules saved, routing sync failed: " + e.Cause.Error() }
func (e *RuleSyncError) Unwrap() error { return e.Cause }

func (s *GatewayService) syncSavedRules(ctx context.Context) error {
	if err := s.syncRoutingRuntime(ctx); err != nil {
		return &RuleSyncError{Cause: err}
	}
	return nil
}

func (s *GatewayService) syncBridges() {
	if s.bridges == nil {
		return
	}
	s.mu.RLock()
	bridgesCopy := append([]domain.TCPBridge(nil), s.cfg.Bridges...)
	s.mu.RUnlock()
	s.bridges.Sync(bridgesCopy, s)
}

func (s *GatewayService) syncTransparentIfEnabled(ctx context.Context) error {
	s.mu.RLock()
	enabled := s.cfg.TransparentEnabled
	rules := append([]domain.Rule(nil), s.cfg.Rules...)
	appRules := append([]domain.AppRule(nil), s.cfg.AppRules...)
	tunnelName := s.cfg.TunnelAdapterName
	directName := s.cfg.DirectAdapterName
	directDNS := s.cfg.DirectDNS
	bypassLocal := s.cfg.BypassLocalNetworks
	s.mu.RUnlock()

	if !enabled {
		return nil
	}
	adapters, err := s.discoverAdapters(true)
	if err != nil {
		return err
	}
	tunnel := pickTunnelAdapter(adapters, tunnelName)
	direct := pickDirectAdapter(adapters, directName, tunnel)
	ad := s.discoverAD(true, direct, directDNS)
	_, appRoutes := s.appTracker.ScanAppRules(appRules, true)
	return s.transparent.Sync(ctx, rules, appRoutes, tunnel, direct, directDNS, bypassLocal, ad)
}

func (s *GatewayService) evaluateTarget(ctx context.Context, clientAddr string, host string) (domain.RouteDecision, string, string) {
	s.mu.RLock()
	rules := append([]domain.Rule(nil), s.cfg.Rules...)
	appRules := append([]domain.AppRule(nil), s.cfg.AppRules...)
	defaultAction := s.cfg.DefaultAction
	bypassLocal := s.cfg.BypassLocalNetworks
	directDNS := s.cfg.DirectDNS
	s.mu.RUnlock()

	var ad domain.ActiveDirectoryInfo
	if bypassLocal {
		ad = s.discoverAD(false, nil, directDNS)
	}

	// Identify calling process & walk parent chain for AppRules.
	matchedApp, procName := s.appTracker.IdentifyClientApp(clientAddr, appRules)
	matchedAppID := ""
	if matchedApp != nil {
		matchedAppID = matchedApp.ID
	}

	attachProc := func(d domain.RouteDecision) domain.RouteDecision {
		d.ProcessName = procName
		if matchedApp != nil {
			d.MatchedAppName = matchedApp.Name
		}
		return d
	}

	// 1. Explicit IP / CIDR / Domain rules take top priority.
	if dec, matched := s.policy.EvaluateHost(host, rules); matched {
		resolved := dec.ResolvedIP
		if resolved == "" {
			if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
				resolved = ip.String()
				dec.ResolvedIP = resolved
			}
		}
		return attachProc(dec), resolved, matchedAppID
	}

	// 2. Application Rule (matching the calling process or any parent process in its tree).
	if matchedApp != nil {
		resolved := ""
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
			resolved = ip.String()
		}
		reason := fmt.Sprintf("App rule: %s (%s)", matchedApp.Name, procName)
		if matchedApp.Action == domain.ActionProxy && matchedApp.ProxyURL != "" {
			reason = fmt.Sprintf("App proxy: %s -> %s", matchedApp.Name, matchedApp.ProxyURL)
		} else if matchedApp.Action == domain.ActionConfig {
			reason = fmt.Sprintf("App config (%s): %s", matchedApp.ConfigMode, matchedApp.Name)
		}
		dec := domain.RouteDecision{
			Action:          matchedApp.Action,
			MatchedRuleID:   matchedApp.ID,
			MatchedTarget:   matchedApp.ExeName,
			MatchedRuleNote: matchedApp.Note,
			ResolvedIP:      resolved,
			ProxyURL:        matchedApp.ProxyURL,
			ConfigMode:      matchedApp.ConfigMode,
			ConfigID:        matchedApp.ConfigID,
			ConfigTestURL:   matchedApp.ConfigTestURL,
			Reason:          reason,
		}
		return attachProc(dec), resolved, matchedAppID
	}

	// 3. Literal IP or local/AD hostname bypass.
	var parsedIP netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		parsedIP = ip
		if dec, matched := s.policy.EvaluateLocalBypass(host, parsedIP, bypassLocal, ad); matched {
			return attachProc(dec), parsedIP.String(), matchedAppID
		}
		return attachProc(s.defaultTrafficDecision(defaultAction, parsedIP.String())), parsedIP.String(), matchedAppID
	}

	if dec, matched := s.policy.EvaluateLocalBypass(host, netip.Addr{}, bypassLocal, ad); matched {
		return attachProc(dec), "", matchedAppID
	}

	// 4. Only pre-resolve domain locally when enabled IP/CIDR/Country rules exist (avoids leaking
	//    every domain to local/ISP DNS in default-tunnel mode). NEVER apply EvaluateLocalBypass
	//    to the resolved IP of a public domain — otherwise ISP DNS sinkholes like 10.10.34.34
	//    (RFC 1918) or DNS-rebinding attackers resolving to 127.0.0.1 bypass the tunnel directly!
	var resolvedIP string
	hasIPRules := false
	for _, r := range rules {
		if r.Enabled && (r.TargetKind == domain.TargetIP || r.TargetKind == domain.TargetCIDR || r.TargetKind == domain.TargetCountry) {
			hasIPRules = true
			break
		}
	}
	if s.resolver != nil && (hasIPRules || defaultAction == domain.ActionDirect) {
		if addrs, err := s.resolver.ResolveIPv4(ctx, host); err == nil && len(addrs) > 0 {
			resolvedIP = addrs[0].String()
			for _, addr := range addrs {
				if dec, matched := s.policy.EvaluateIP(addr, rules); matched {
					return attachProc(dec), addr.String(), matchedAppID
				}
			}
		}
	}

	return attachProc(s.defaultTrafficDecision(defaultAction, resolvedIP)), resolvedIP, matchedAppID
}

func isSelfProxyLoop(proxyURL, listenAddr string) bool {
	u, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || u.Host == "" {
		return false
	}
	pHost, pPort, err := net.SplitHostPort(u.Host)
	if err != nil {
		return false
	}
	_, lPort, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || pPort != lPort {
		return false
	}
	h := strings.Trim(strings.ToLower(pHost), "[]")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *GatewayService) defaultTrafficDecision(defaultAction domain.RuleAction, resolvedIP string) domain.RouteDecision {
	if defaultAction != domain.ActionBlock && s.configs != nil && s.configs.isStandaloneActive() {
		return domain.RouteDecision{
			Action:     domain.ActionTunnel,
			ResolvedIP: resolvedIP,
			Reason:     "Standalone Config Core",
		}
	}
	return s.policy.DefaultDecision(defaultAction, resolvedIP)
}

func hashAppRoutes(routes []AppDiscoveredRoute) string {
	if len(routes) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range routes {
		b.WriteString(r.AppID)
		b.WriteByte('|')
		b.WriteString(r.IP.String())
		b.WriteByte('|')
		b.WriteString(string(r.Action))
		b.WriteByte(';')
	}
	return b.String()
}

func (s *GatewayService) discoverAD(forceRefresh bool, direct *domain.NetworkAdapter, customDirectDNS string) domain.ActiveDirectoryInfo {
	var info domain.ActiveDirectoryInfo
	if s.adDiscovery != nil {
		if !forceRefresh {
			s.cacheMu.RLock()
			if time.Since(s.cachedADAt) < 15*time.Second && !s.cachedADAt.IsZero() {
				info = s.cachedAD
				s.cacheMu.RUnlock()
				info.DNSServers = collectADDNSServers(info.DCAddress, customDirectDNS, direct)
				return info
			}
			s.cacheMu.RUnlock()
		}

		info = s.adDiscovery.Discover()
		s.cacheMu.Lock()
		s.cachedAD = info
		s.cachedADAt = time.Now()
		s.cacheMu.Unlock()
	}

	info.DNSServers = collectADDNSServers(info.DCAddress, customDirectDNS, direct)
	return info
}

func collectADDNSServers(dcIP string, customDirectDNS string, direct *domain.NetworkAdapter) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() && !ip.IsUnspecified() {
			s := ip.String()
			if _, dup := seen[s]; !dup {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	add(dcIP)
	add(customDirectDNS)
	if direct != nil {
		for _, srv := range direct.DNSServers {
			add(srv)
		}
	}
	return out
}

func (s *GatewayService) discoverAdapters(forceRefresh bool) ([]domain.NetworkAdapter, error) {
	if !forceRefresh {
		s.cacheMu.RLock()
		if time.Since(s.cachedAdaptersAt) < 2*time.Second && len(s.cachedAdapters) > 0 {
			out := append([]domain.NetworkAdapter(nil), s.cachedAdapters...)
			s.cacheMu.RUnlock()
			return out, nil
		}
		s.cacheMu.RUnlock()
	}

	list, err := s.adapters.ListAdapters()
	if err != nil {
		return nil, err
	}

	s.cacheMu.Lock()
	s.cachedAdapters = list
	s.cachedAdaptersAt = time.Now()
	s.cacheMu.Unlock()
	return list, nil
}

func (s *GatewayService) setLastError(msg string) {
	s.mu.Lock()
	s.lastError = msg
	s.mu.Unlock()
}

func pickTunnelAdapter(adapters []domain.NetworkAdapter, preferredName string) *domain.NetworkAdapter {
	if preferredName != "" {
		for i := range adapters {
			if strings.EqualFold(adapters[i].Name, preferredName) {
				cp := adapters[i]
				return &cp
			}
		}
	}
	for i := range adapters {
		if adapters[i].Kind == domain.AdapterKindTunnel && adapters[i].IsUp {
			cp := adapters[i]
			return &cp
		}
	}
	for i := range adapters {
		if adapters[i].Kind == domain.AdapterKindTunnel {
			cp := adapters[i]
			return &cp
		}
	}
	return nil
}

func pickDirectAdapter(adapters []domain.NetworkAdapter, preferredName string, tunnel *domain.NetworkAdapter) *domain.NetworkAdapter {
	if preferredName != "" {
		for i := range adapters {
			if strings.EqualFold(adapters[i].Name, preferredName) {
				cp := adapters[i]
				return &cp
			}
		}
	}
	for i := range adapters {
		a := adapters[i]
		if tunnel != nil && a.Index == tunnel.Index {
			continue
		}
		if a.Kind == domain.AdapterKindPhysical && a.IsUp && len(a.Gateways) > 0 {
			cp := a
			return &cp
		}
	}
	for i := range adapters {
		a := adapters[i]
		if tunnel != nil && a.Index == tunnel.Index {
			continue
		}
		if a.IsUp && len(a.Gateways) > 0 {
			cp := a
			return &cp
		}
	}
	return nil
}

func generateID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("r-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
