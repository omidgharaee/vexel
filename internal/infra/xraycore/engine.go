//go:build windows

package xraycore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	confSerial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/winnet"
)

const (
	maxCachedInstances   = 32
	cachedInstanceMaxTTL = 90 * time.Second
)

type cachedInstance struct {
	key      string
	inst     *core.Instance
	lastUsed time.Time
}

// Engine executes built-in Xray configurations for zero-port per-app dialing,
// latency/geo-restriction health probing, and standalone TUN/Proxy/Hybrid operation.
type Engine struct {
	mu       sync.Mutex
	cache    map[string]*cachedInstance
	stopCh   chan struct{}
	stopOnce sync.Once

	opMu          sync.Mutex // serializes StartStandalone / HotSwapStandaloneConfig / StopStandalone transitions
	tunMu         sync.Mutex
	standalone    *core.Instance
	tunHandler    *closableTunHandler
	standaloneKey string
	activeTunName string
	tunSeq        int
	tunCfg        *windowsTunConfigurator
	killSwitch    *winnet.WindowsKillSwitch
	ksDirect      *domain.NetworkAdapter
	ksRules       []domain.Rule
	ksBypassLocal bool
	ksAD          domain.ActiveDirectoryInfo
}

// NewEngine constructs an Engine instance with background idle dialer cache sweeping.
func NewEngine() *Engine {
	e := &Engine{
		cache:      make(map[string]*cachedInstance),
		stopCh:     make(chan struct{}),
		tunCfg:     newWindowsTunConfigurator(),
		killSwitch: winnet.NewWindowsKillSwitch(),
	}
	go e.sweepIdleCacheLoop()
	return e
}

func (e *Engine) sweepIdleCacheLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			now := time.Now()
			var stale []*core.Instance
			e.mu.Lock()
			for k, v := range e.cache {
				if now.Sub(v.lastUsed) > cachedInstanceMaxTTL {
					stale = append(stale, v.inst)
					delete(e.cache, k)
				}
			}
			e.mu.Unlock()
			for _, inst := range stale {
				if inst != nil {
					_ = inst.Close()
				}
			}
		}
	}
}

// DialThroughConfig establishes a TCP or UDP connection through the given ProxyConfig via Xray core.Dial.
func (e *Engine) DialThroughConfig(
	ctx context.Context,
	cfg domain.ProxyConfig,
	directIface string,
	network, host, port string,
) (net.Conn, error) {
	inst, err := e.getOrCreateDialerInstance(cfg, directIface)
	if err != nil {
		return nil, err
	}

	prt, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || prt <= 0 || prt > 65535 {
		prt = 443
	}

	netType := xrayNet.Network_TCP
	if strings.HasPrefix(strings.ToLower(network), "udp") {
		netType = xrayNet.Network_UDP
	}
	dest := xrayNet.Destination{
		Network: netType,
		Address: xrayNet.ParseAddress(host),
		Port:    xrayNet.Port(prt),
	}
	conn, err := core.Dial(ctx, inst, dest)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ProbeConfig tests connectivity, HTTP status, latency, exit IP, and geo/location restrictions for a ProxyConfig.
func (e *Engine) ProbeConfig(
	ctx context.Context,
	cfg domain.ProxyConfig,
	directIface string,
	targetURL string,
	blockedCountries []string,
) domain.ConfigHealthResult {
	now := time.Now().UTC()
	target := strings.TrimSpace(targetURL)
	if target == "" {
		target = domain.DefaultHealthCheckURL
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}

	res := domain.ConfigHealthResult{
		ConfigID:  cfg.ID,
		TargetURL: target,
		TestedAt:  now,
	}

	parsedTarget, pErr := url.Parse(target)
	if pErr != nil || parsedTarget.Hostname() == "" {
		res.Error = "invalid health check URL"
		return res
	}

	if _, err := e.getOrCreateDialerInstance(cfg, directIface); err != nil {
		res.Error = err.Error()
		return res
	}

	probeCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()

	// Query lightweight exit IP + country in parallel with the HTTP health request.
	type geoInfo struct {
		country string
		exitIP  string
	}
	geoCh := make(chan geoInfo, 1)
	go func() {
		ctry, ip := e.probeExitCountry(probeCtx, cfg, directIface)
		geoCh <- geoInfo{country: ctry, exitIP: ip}
	}()

	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // intentional for node latency/geo check
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				h = parsedTarget.Hostname()
				p = "443"
				if strings.EqualFold(parsedTarget.Scheme, "http") {
					p = "80"
				}
			}
			return e.DialThroughConfig(dCtx, cfg, directIface, network, h, p)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   6500 * time.Millisecond,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, parsedTarget.String(), nil)
	if reqErr != nil {
		res.Error = reqErr.Error()
		return res
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 Vexel-Probe/2.0")

	started := time.Now()
	resp, doErr := client.Do(req)
	res.LatencyMs = time.Since(started).Milliseconds()

	if doErr != nil {
		res.Reachable = false
		res.Error = doErr.Error()
		return res
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	res.Reachable = true
	res.StatusCode = resp.StatusCode
	res.StatusText = resp.Status

	geoBlocked, geoReason := detectHTTPGeoBlock(resp.StatusCode, resp.Header, bodyBytes)

	select {
	case gi := <-geoCh:
		if gi.country != "" {
			res.CountryCode = gi.country
			res.ExitIP = gi.exitIP
			if !geoBlocked && isCountryRestricted(gi.country, blockedCountries) {
				geoBlocked = true
				geoReason = fmt.Sprintf("Geo-restricted exit location (%s)", gi.country)
			}
		}
	case <-time.After(1200 * time.Millisecond):
	}

	res.GeoBlocked = geoBlocked
	res.GeoReason = geoReason
	return res
}

func (e *Engine) probeExitCountry(ctx context.Context, cfg domain.ProxyConfig, directIface string) (country string, ip string) {
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				h, p = "www.cloudflare.com", "443"
			}
			return e.DialThroughConfig(dCtx, cfg, directIface, network, h, p)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	for _, line := range strings.Split(string(raw), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "loc":
			country = strings.ToUpper(strings.TrimSpace(kv[1]))
		case "ip":
			ip = strings.TrimSpace(kv[1])
		}
	}
	return country, ip
}

// StartStandalone starts Wintun TUN mode (for CoreModeTunnel / CoreModeHybrid) or ensures the node
// works in CoreModeProxy (which uses TunnelRouter's mixed proxy without creating a TUN adapter).
func (e *Engine) StartStandalone(
	ctx context.Context,
	mode domain.CoreMode,
	cfg domain.ProxyConfig,
	directAdapter *domain.NetworkAdapter,
	rules []domain.Rule,
	appRules []domain.AppRule,
	bypassLocal bool,
	blockIPv6 bool,
	ad domain.ActiveDirectoryInfo,
) (string, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	_ = e.stopStandaloneLocked(ctx)

	if mode == domain.CoreModeProxy {
		// Proxy-only mode: warm up Xray outbound dialer in memory; no Wintun adapter needed.
		directIface := ""
		if directAdapter != nil {
			directIface = directAdapter.Name
		}
		if _, err := e.getOrCreateDialerInstance(cfg, directIface); err != nil {
			return "", err
		}
		return "", nil
	}

	if _, err := EnsureWintunDLL(); err != nil {
		return "", err
	}

	directIface := ""
	if directAdapter != nil {
		directIface = directAdapter.Name
	}

	// Pre-resolve upstream node server IPv4 BEFORE installing 0.0.0.0/1 TUN routes to guarantee loop freedom.
	serverIPs := resolveServerIPv4s(ctx, cfg.Server, directAdapter)
	directDNSIP := firstDirectDNSIPv4(directAdapter, ad)

	var directNRPTDomains []string
	if cfg.Server != "" && net.ParseIP(cfg.Server) == nil {
		directNRPTDomains = append(directNRPTDomains, cfg.Server)
	}
	seenServerHosts := map[string]bool{strings.ToLower(strings.TrimSpace(cfg.Server)): true}
	for _, ar := range appRules {
		if !ar.Enabled || (ar.Action != domain.ActionConfig && ar.Action != domain.ActionProxy) {
			continue
		}
		if host := extractHostFromRawTarget(ar.ProxyURL); host != "" {
			lh := strings.ToLower(host)
			if !seenServerHosts[lh] {
				seenServerHosts[lh] = true
				if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
					serverIPs = append(serverIPs, resolveServerIPv4s(ctx, host, directAdapter)...)
					if ip == nil {
						directNRPTDomains = append(directNRPTDomains, host)
					}
				}
			}
		}
	}
	for _, r := range rules {
		if r.Enabled && r.Action == domain.ActionDirect && r.TargetKind == domain.TargetDomain {
			directNRPTDomains = append(directNRPTDomains, r.Target)
		}
	}

	tunName := tunAdapterName
	var inst *core.Instance
	var th *closableTunHandler
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		pbConfig, appOutboundTags, err := buildStandaloneTunCoreConfig(cfg, tunName, directIface, directDNSIP, rules, appRules, bypassLocal, ad)
		if err != nil {
			return "", err
		}
		inst, err = core.New(pbConfig)
		if err == nil {
			if sErr := inst.Start(); sErr == nil {
				im, _ := inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
				if im == nil {
					_ = inst.Close()
					inst = nil
					return "", fmt.Errorf("xray core inbound manager unavailable")
				}
				var thErr error
				th, thErr = createClosableTunHandler(inst, "tun-in", tunName, tunDefaultMTU, rules, appRules, appOutboundTags, blockIPv6)
				if thErr != nil {
					_ = inst.Close()
					inst = nil
					return "", fmt.Errorf("failed to create Xray TUN handler: %w", thErr)
				}
				if aErr := im.AddHandler(ctx, th); aErr == nil {
					lastErr = nil
					break
				} else {
					_ = th.Close()
					_ = inst.Close()
					th = nil
					inst = nil
					lastErr = fmt.Errorf("failed to start Xray TUN adapter: %w", aErr)
				}
			} else {
				_ = inst.Close()
				inst = nil
				lastErr = fmt.Errorf("failed to start Xray TUN core: %w", sErr)
			}
		} else {
			lastErr = fmt.Errorf("failed to initialize Xray TUN core: %w", err)
		}

		if !isWintunAlreadyInitErr(lastErr) {
			return "", lastErr
		}
		time.Sleep(400 * time.Millisecond)
		e.tunMu.Lock()
		e.tunSeq++
		tunName = fmt.Sprintf("%s-%d", tunAdapterName, e.tunSeq+1)
		e.tunMu.Unlock()
	}
	if lastErr != nil {
		return "", lastErr
	}

	if err := e.tunCfg.Configure(tunName, directAdapter, serverIPs, bypassLocal, blockIPv6, ad, directNRPTDomains, rules); err != nil {
		if th != nil {
			_ = th.Close()
		}
		_ = inst.Close()
		e.tunCfg.Cleanup()
		return "", err
	}

	e.tunMu.Lock()
	e.standalone = inst
	e.tunHandler = th
	e.standaloneKey = directIface
	e.activeTunName = tunName
	if directAdapter != nil {
		cp := *directAdapter
		e.ksDirect = &cp
	}
	e.ksRules = append([]domain.Rule(nil), rules...)
	e.ksBypassLocal = bypassLocal
	e.ksAD = ad
	ksActive := e.killSwitch != nil && e.killSwitch.IsActive()
	e.tunMu.Unlock()

	if e.killSwitch != nil {
		e.killSwitch.SetTUNInterfaceLUID(e.tunCfg.TUNLUID())
	}
	if ksActive && directAdapter != nil {
		_ = e.killSwitch.Enable(directAdapter, serverIPs, rules, bypassLocal, ad)
	}

	return tunName, nil
}

// HotSwapStandaloneConfig switches the running Xray TUN outbound to a new ProxyConfig without dropping Wintun.
func (e *Engine) HotSwapStandaloneConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.tunMu.Lock()
	inst := e.standalone
	th := e.tunHandler
	iface := e.standaloneKey
	if directIface != "" {
		iface = directIface
	}
	e.tunMu.Unlock()

	if inst == nil {
		_, err := e.getOrCreateDialerInstance(cfg, iface)
		return err
	}

	// Ensure the new upstream server IPv4 has a /32 physical-NIC bypass route and direct DNS exception.
	directAd := e.tunCfg.DirectAdapter()
	serverIPs := resolveServerIPv4s(ctx, cfg.Server, directAd)
	if len(serverIPs) > 0 {
		e.tunCfg.EnsureServerRoutes(serverIPs)
	}
	if err := e.tunCfg.EnsureServerDNSBypass(cfg.Server); err != nil {
		return fmt.Errorf("update TUN DNS exception: %w", err)
	}

	e.tunMu.Lock()
	ksActive := e.killSwitch != nil && e.killSwitch.IsActive()
	ksDir := e.ksDirect
	ksRules := append([]domain.Rule(nil), e.ksRules...)
	ksBypass := e.ksBypassLocal
	ksAD := e.ksAD
	e.tunMu.Unlock()
	if ksActive && ksDir != nil {
		_ = e.killSwitch.Enable(ksDir, serverIPs, ksRules, ksBypass, ksAD)
	}

	obMap, err := BuildOutboundMap(cfg, iface)
	if err != nil {
		return err
	}
	rawCfg := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": []any{obMap},
	}
	rawBytes, err := json.Marshal(rawCfg)
	if err != nil {
		return err
	}
	pbCfg, err := confSerial.LoadJSONConfig(bytes.NewReader(rawBytes))
	if err != nil || len(pbCfg.Outbound) == 0 {
		return fmt.Errorf("failed to build outbound for hot-swap: %w", err)
	}
	if ConfigWantsAllowInsecure(cfg.RawURI) {
		applyAllowInsecureToConfig(pbCfg)
	}

	obMgrRaw := inst.GetFeature(outbound.ManagerType())
	if obMgrRaw == nil {
		return fmt.Errorf("outbound manager unavailable in running TUN instance")
	}
	obMgr := obMgrRaw.(outbound.Manager)
	oldHandler := obMgr.GetHandler("proxy")
	_ = obMgr.RemoveHandler(ctx, "proxy")
	if err := core.AddOutboundHandler(inst, pbCfg.Outbound[0]); err != nil {
		if oldHandler != nil {
			_ = obMgr.AddHandler(ctx, oldHandler)
		}
		return err
	}
	if oldHandler != nil {
		_ = oldHandler.Close()
	}
	if th != nil {
		th.ResetActiveSessions()
	}
	winnet.FlushWindowsDNSCache()
	return nil
}

func resolveServerIPv4s(ctx context.Context, server string, directAdapter *domain.NetworkAdapter) []netip.Addr {
	server = strings.TrimSpace(server)
	if server == "" {
		return nil
	}
	if ip, err := netip.ParseAddr(server); err == nil && ip.Is4() {
		return []netip.Addr{ip}
	}
	if directAdapter != nil && directAdapter.IsUp {
		d := winnet.NewWindowsInterfaceDialer(4 * time.Second)
		if addrs, err := d.ResolveIPv4ViaAdapter(ctx, server, *directAdapter, ""); err == nil && len(addrs) > 0 {
			return addrs
		}
	}
	lCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(lCtx, "ip4", server)
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if addr, ok := netip.AddrFromSlice(a.To4()); ok {
			out = append(out, addr)
		}
	}
	return out
}

func firstDirectDNSIPv4(directAdapter *domain.NetworkAdapter, ad domain.ActiveDirectoryInfo) string {
	list := collectDirectDNSv4(directAdapter, ad)
	if len(list) > 0 {
		return list[0]
	}
	return ""
}

// StopStandalone stops the Wintun Xray TUN instance and removes injected OS routes cleanly.
func (e *Engine) StopStandalone(ctx context.Context) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	return e.stopStandaloneLocked(ctx)
}

func (e *Engine) stopStandaloneLocked(_ context.Context) error {
	e.tunMu.Lock()
	inst := e.standalone
	th := e.tunHandler
	tunName := e.activeTunName
	e.standalone = nil
	e.tunHandler = nil
	e.activeTunName = ""
	e.tunMu.Unlock()

	if e.killSwitch != nil {
		e.killSwitch.SetTUNInterfaceLUID(0)
	}
	e.tunCfg.Cleanup()
	if th != nil {
		_ = th.Close()
	}
	if inst != nil {
		_ = inst.Close()
	}
	if th != nil || inst != nil {
		e.tunCfg.waitForAdapterGone(tunName, 2500*time.Millisecond)
	}
	return nil
}

// TUNStats returns live atomic connection and byte counters from the active Wintun/gVisor stack.
func (e *Engine) TUNStats() domain.TUNStats {
	e.tunMu.Lock()
	th := e.tunHandler
	e.tunMu.Unlock()
	if th == nil {
		return domain.TUNStats{}
	}
	return th.Stats()
}

func isWintunAlreadyInitErr(err error) bool {
	if err == nil {
		return false
	}
	// Check locale-independent Win32 error codes first (works on Persian/Arabic/CJK/etc. Windows).
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) ||
		errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) ||
		errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already been completed") ||
		strings.Contains(msg, "already initialized") ||
		strings.Contains(msg, "already exists")
}

func extractHostFromRawTarget(rawTarget string) string {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var ob map[string]any
		if err := json.Unmarshal([]byte(trimmed), &ob); err == nil {
			host, _ := extractServerPortFromJSON(ob)
			return strings.TrimSpace(host)
		}
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
		return strings.TrimSpace(u.Hostname())
	}
	return ""
}

// SetKillSwitch enables or disables the outbound physical-NIC Windows Firewall Kill-Switch.
func (e *Engine) SetKillSwitch(
	ctx context.Context,
	enabled bool,
	directAdapter *domain.NetworkAdapter,
	serverHost string,
	rules []domain.Rule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) error {
	if e.killSwitch == nil {
		return nil
	}
	if !enabled {
		return e.killSwitch.Disable()
	}
	if directAdapter == nil {
		directAdapter = e.tunCfg.DirectAdapter()
	}
	serverIPs := resolveServerIPv4s(ctx, serverHost, directAdapter)
	e.tunMu.Lock()
	if directAdapter != nil {
		cp := *directAdapter
		e.ksDirect = &cp
	}
	e.ksRules = append([]domain.Rule(nil), rules...)
	e.ksBypassLocal = bypassLocal
	e.ksAD = ad
	e.tunMu.Unlock()
	return e.killSwitch.Enable(directAdapter, serverIPs, rules, bypassLocal, ad)
}

// Close shuts down standalone TUN, removes any Kill-Switch rule, and closes cached Xray instances cleanly.
func (e *Engine) Close() error {
	e.stopOnce.Do(func() { close(e.stopCh) })
	if e.killSwitch != nil {
		_ = e.killSwitch.Disable()
	}
	_ = e.StopStandalone(context.Background())

	e.mu.Lock()
	items := make([]*cachedInstance, 0, len(e.cache))
	for k, v := range e.cache {
		items = append(items, v)
		delete(e.cache, k)
	}
	e.mu.Unlock()

	for _, it := range items {
		if it.inst != nil {
			_ = it.inst.Close()
		}
	}
	return nil
}

func (e *Engine) getOrCreateDialerInstance(cfg domain.ProxyConfig, directIface string) (*core.Instance, error) {
	key := cfg.ID + ":" + ConfigFingerprint(cfg, directIface)

	e.mu.Lock()
	if hit, ok := e.cache[key]; ok && hit.inst != nil {
		hit.lastUsed = time.Now()
		inst := hit.inst
		e.mu.Unlock()
		return inst, nil
	}
	e.mu.Unlock()

	obMap, err := BuildOutboundMap(cfg, directIface)
	if err != nil {
		return nil, err
	}
	cfgJSON := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": []any{obMap},
	}
	rawBytes, err := json.Marshal(cfgJSON)
	if err != nil {
		return nil, err
	}
	pbConfig, err := confSerial.LoadJSONConfig(bytes.NewReader(rawBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidConfigURI, err)
	}
	if ConfigWantsAllowInsecure(cfg.RawURI) {
		applyAllowInsecureToConfig(pbConfig)
	}
	inst, err := core.New(pbConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create Xray instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("failed to start Xray outbound: %w", err)
	}

	var evicted *core.Instance
	e.mu.Lock()
	if existing, ok := e.cache[key]; ok && existing.inst != nil {
		e.mu.Unlock()
		_ = inst.Close()
		return existing.inst, nil
	}
	if len(e.cache) >= maxCachedInstances {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range e.cache {
			if oldestKey == "" || v.lastUsed.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastUsed
			}
		}
		if oldestKey != "" {
			evicted = e.cache[oldestKey].inst
			delete(e.cache, oldestKey)
		}
	}
	e.cache[key] = &cachedInstance{
		key:      key,
		inst:     inst,
		lastUsed: time.Now(),
	}
	e.mu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}
	return inst, nil
}

func buildStandaloneTunCoreConfig(
	cfg domain.ProxyConfig,
	tunName string,
	directIface string,
	directDNSIP string,
	rules []domain.Rule,
	appRules []domain.AppRule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) (*core.Config, map[string]bool, error) {
	if tunName == "" {
		tunName = tunAdapterName
	}
	proxyOb, err := BuildOutboundMap(cfg, directIface)
	if err != nil {
		return nil, nil, err
	}

	directOb := map[string]any{
		"tag":      "direct",
		"protocol": "freedom",
	}
	if directIface != "" {
		directOb["streamSettings"] = map[string]any{
			"sockopt": map[string]any{"interface": directIface},
		}
	}

	outbounds := []any{
		proxyOb,
		directOb,
		map[string]any{"tag": "block", "protocol": "blackhole"},
		map[string]any{"tag": "dns-out", "protocol": "dns"},
	}

	routingRules := []any{
		map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-in"},
			"port":        53,
			"outboundTag": "dns-out",
		},
		map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-direct"},
			"outboundTag": "direct",
		},
		map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-proxy"},
			"outboundTag": "proxy",
		},
	}

	// Build dedicated outbounds for per-app ActionConfig / ActionProxy rules so TUN natively honors
	// each application's custom Xray node or external proxy instead of forcing everything to global proxy.
	appOutboundTags := make(map[string]bool)
	allowInsecureTags := make(map[string]bool)
	if ConfigWantsAllowInsecure(cfg.RawURI) {
		allowInsecureTags["proxy"] = true
	}
	var appServerHosts []string
	for _, ar := range appRules {
		if !ar.Enabled || (ar.Action != domain.ActionProxy && ar.Action != domain.ActionConfig) {
			continue
		}
		rawTarget := strings.TrimSpace(ar.ProxyURL)
		if rawTarget == "" {
			continue
		}
		obMap, obErr := BuildOutboundMap(domain.ProxyConfig{RawURI: rawTarget}, directIface)
		if obErr != nil {
			continue
		}
		obTag := "app-" + ar.ID
		obMap["tag"] = obTag
		outbounds = append(outbounds, obMap)
		appOutboundTags[ar.ID] = true
		if ConfigWantsAllowInsecure(rawTarget) {
			allowInsecureTags[obTag] = true
		}
		if host := extractHostFromRawTarget(rawTarget); host != "" && net.ParseIP(host) == nil {
			appServerHosts = append(appServerHosts, host)
		}
		routingRules = append(routingRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-app-" + ar.ID},
			"outboundTag": obTag,
		})
	}

	var (
		directDomains, directIPs []string
		tunnelDomains, tunnelIPs []string
		blockDomains, blockIPs   []string
		directDNSDomains         []string
	)
	dnsHosts := make(map[string]string)

	if ad.Joined && ad.DomainName != "" {
		directDomains = append(directDomains, "domain:"+ad.DomainName)
		directDNSDomains = append(directDNSDomains, "domain:"+ad.DomainName)
		if ad.DCName != "" && ad.DCAddress != "" {
			dnsHosts[ad.DCName] = ad.DCAddress
		}
	}
	if cfg.Server != "" && net.ParseIP(cfg.Server) == nil {
		directDNSDomains = append(directDNSDomains, "full:"+cfg.Server)
	}
	for _, ah := range appServerHosts {
		directDNSDomains = append(directDNSDomains, "full:"+ah)
	}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.Action {
		case domain.ActionDirect:
			if r.TargetKind == domain.TargetDomain {
				domPattern := "domain:" + strings.TrimPrefix(r.Target, "*.")
				directDomains = append(directDomains, domPattern)
				directDNSDomains = append(directDNSDomains, domPattern)
				if r.CustomIP != "" {
					dnsHosts[strings.TrimPrefix(r.Target, "*.")] = r.CustomIP
				}
			} else {
				directIPs = append(directIPs, r.Target)
			}
		case domain.ActionTunnel:
			// Emit explicit Tunnel rules BEFORE Direct/LocalBypass so specific overrides (e.g. git.company.ir -> Tunnel
			// over company.ir -> Direct) work consistently with PolicyEngine!
			if r.TargetKind == domain.TargetDomain {
				tunnelDomains = append(tunnelDomains, "domain:"+strings.TrimPrefix(r.Target, "*."))
			} else {
				tunnelIPs = append(tunnelIPs, r.Target)
			}
		case domain.ActionBlock:
			if r.TargetKind == domain.TargetDomain {
				blockDomains = append(blockDomains, "domain:"+strings.TrimPrefix(r.Target, "*."))
			} else {
				blockIPs = append(blockIPs, r.Target)
			}
		}
	}

	// Explicit user rules take priority over generic Local/LAN private CIDR bypass.
	if len(blockDomains) > 0 {
		routingRules = append(routingRules, map[string]any{"type": "field", "domain": blockDomains, "outboundTag": "block"})
	}
	if len(blockIPs) > 0 {
		routingRules = append(routingRules, map[string]any{"type": "field", "ip": blockIPs, "outboundTag": "block"})
	}
	if len(tunnelDomains) > 0 {
		routingRules = append(routingRules, map[string]any{"type": "field", "domain": tunnelDomains, "outboundTag": "proxy"})
	}
	if len(tunnelIPs) > 0 {
		routingRules = append(routingRules, map[string]any{"type": "field", "ip": tunnelIPs, "outboundTag": "proxy"})
	}
	if len(directDomains) > 0 {
		routingRules = append(routingRules, map[string]any{"type": "field", "domain": directDomains, "outboundTag": "direct"})
	}
	if len(directIPs) > 0 {
		routingRules = append(routingRules, map[string]any{"type": "field", "ip": directIPs, "outboundTag": "direct"})
	}

	if bypassLocal {
		privateCIDRs := make([]string, 0, len(domain.LocalLANPrefixes())+2)
		privateCIDRs = append(privateCIDRs, "127.0.0.0/8", "169.254.0.0/16")
		for _, p := range domain.LocalLANPrefixes() {
			privateCIDRs = append(privateCIDRs, p.Masked().String())
		}
		routingRules = append(routingRules, map[string]any{
			"type":        "field",
			"ip":          privateCIDRs,
			"outboundTag": "direct",
		})
	}

	routingRules = append(routingRules, map[string]any{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": "proxy",
	})

	dnsServers := make([]any, 0, 5)
	if len(directDNSDomains) > 0 {
		directAddr := "localhost"
		if strings.TrimSpace(directDNSIP) != "" {
			directAddr = strings.TrimSpace(directDNSIP)
		}
		dnsServers = append(dnsServers, map[string]any{
			"address":      directAddr,
			"domains":      directDNSDomains,
			"skipFallback": true,
		})
	}
	dnsServers = append(dnsServers,
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
		"tcp://8.8.8.8",
		"tcp://1.1.1.1",
	)
	dnsCfg := map[string]any{
		"servers":       dnsServers,
		"queryStrategy": "UseIPv4",
	}
	if len(dnsHosts) > 0 {
		dnsCfg["hosts"] = dnsHosts
	}

	xrayCfg := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"dns":       dnsCfg,
		"inbounds":  []any{},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules":          routingRules,
		},
	}

	rawBytes, err := json.Marshal(xrayCfg)
	if err != nil {
		return nil, nil, err
	}
	pbCfg, err := confSerial.LoadJSONConfig(bytes.NewReader(rawBytes))
	if err != nil {
		return nil, nil, err
	}
	if len(allowInsecureTags) > 0 {
		applyAllowInsecureToTags(pbCfg, allowInsecureTags)
	}
	return pbCfg, appOutboundTags, nil
}

func applyAllowInsecureToConfig(pbCfg *core.Config) {
	applyAllowInsecureToTags(pbCfg, nil)
}

func applyAllowInsecureToTags(pbCfg *core.Config, tags map[string]bool) {
	if pbCfg == nil {
		return
	}
	for _, ob := range pbCfg.Outbound {
		if ob == nil || ob.SenderSettings == nil {
			continue
		}
		if len(tags) > 0 && !tags[ob.Tag] {
			continue
		}
		rawSender, err := ob.SenderSettings.GetInstance()
		if err != nil {
			continue
		}
		sc, ok := rawSender.(*proxyman.SenderConfig)
		if !ok || sc.StreamSettings == nil {
			continue
		}
		changed := false
		for i, secMsg := range sc.StreamSettings.SecuritySettings {
			if secMsg == nil {
				continue
			}
			inst, err := secMsg.GetInstance()
			if err != nil {
				continue
			}
			if tlsCfg, ok := inst.(*xrayTLS.Config); ok {
				tlsCfg.AllowInsecure = true
				sc.StreamSettings.SecuritySettings[i] = serial.ToTypedMessage(tlsCfg)
				changed = true
			}
		}
		if changed {
			ob.SenderSettings = serial.ToTypedMessage(sc)
		}
	}
}

func detectHTTPGeoBlock(status int, headers http.Header, body []byte) (bool, string) {
	if status == http.StatusUnavailableForLegalReasons {
		return true, "Geo/legal restriction (HTTP 451)"
	}

	if loc := strings.ToLower(headers.Get("Location")); loc != "" {
		if strings.Contains(loc, "unsupported") || strings.Contains(loc, "country") ||
			strings.Contains(loc, "unavailable") || strings.Contains(loc, "geo") {
			return true, "Geo-restriction redirect (" + headers.Get("Location") + ")"
		}
	}

	lowerBody := strings.ToLower(string(body))
	geoPhrases := []string{
		"unsupported_country",
		"unsupported country",
		"not available in your country",
		"not available in your region",
		"not supported in your country",
		"region is not supported",
		"location is not supported",
		"country is restricted",
		"blocked in your country",
		"access denied from your country",
		"error 1009",
		"geo-blocked",
		"geoblocked",
		"location_restricted",
		"forbidden country",
	}
	for _, phrase := range geoPhrases {
		if strings.Contains(lowerBody, phrase) {
			return true, fmt.Sprintf("Geo-restriction detected (HTTP %d: %s)", status, phrase)
		}
	}

	if status == http.StatusForbidden && (strings.Contains(lowerBody, "country") || strings.Contains(lowerBody, "region")) {
		return true, fmt.Sprintf("Access denied from exit location (HTTP %d)", status)
	}
	return false, ""
}

func isCountryRestricted(country string, blocked []string) bool {
	if country == "" || len(blocked) == 0 {
		return false
	}
	for _, b := range blocked {
		if strings.EqualFold(strings.TrimSpace(b), country) {
			return true
		}
	}
	return false
}
