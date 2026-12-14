package usecase

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
)

var (
	diagProxyURIRedactRe  = regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ss|hy2|hysteria2|wireguard)://[^\s"'<>]+`)
	diagAuthURLRedactRe   = regexp.MustCompile(`(?i)\b(https?|socks5h?)://([^:@\s/]+):([^@\s/]+)@`)
	diagTokenQueryRedact  = regexp.MustCompile(`(?i)([?&](?:token|key|secret|password|auth|pbk|sid|uuid)=)[^&\s"'<>]+`)
	diagUUIDRedactRe      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

func sanitizeDiagnosticText(raw string) string {
	s := diagProxyURIRedactRe.ReplaceAllString(raw, "$1://[REDACTED]")
	s = diagAuthURLRedactRe.ReplaceAllString(s, "$1://[REDACTED]:[REDACTED]@")
	s = diagTokenQueryRedact.ReplaceAllString(s, "${1}[REDACTED]")
	s = diagUUIDRedactRe.ReplaceAllString(s, "[REDACTED-UUID]")
	return s
}

// OnNetworkOrPowerChange reacts to Windows IP/adapter changes or Sleep/Wake resume events.
// It refreshes adapter/AD caches and re-syncs Windows routes and active TUN / Kill-Switch when
// the physical Direct adapter or its IP/gateway changed (or when force is true on Sleep/Wake).
func (s *GatewayService) OnNetworkOrPowerChange(ctx context.Context, force bool) {
	adapters, err := s.discoverAdapters(true)
	if err != nil {
		return
	}

	s.mu.RLock()
	tName := s.cfg.TunnelAdapterName
	dName := s.cfg.DirectAdapterName
	s.mu.RUnlock()

	tunnel := pickTunnelAdapter(adapters, tName)
	direct := pickDirectAdapter(adapters, dName, tunnel)

	sig := directAdapterSignature(direct)
	s.mu.Lock()
	prevSig := s.lastDirectNetSig
	s.lastDirectNetSig = sig
	s.mu.Unlock()

	// Skip spurious events triggered by Wintun's own bring-up when the physical Direct NIC hasn't changed.
	if !force && prevSig != "" && sig == prevSig {
		return
	}
	// If there is no up Direct adapter yet (e.g. mid Wi-Fi reconnect), wait for the next event.
	if direct == nil || !direct.IsUp {
		return
	}

	s.syncTransparentIfEnabled(ctx)
	if s.configs != nil {
		_ = s.configs.SyncStandaloneRules(ctx)
	}
}

func directAdapterSignature(ad *domain.NetworkAdapter) string {
	if ad == nil {
		return "none"
	}
	ip, _ := ad.PrimaryIPv4()
	gw, _ := ad.PrimaryGateway()
	return fmt.Sprintf("%d|%s|%v|%s|%s", ad.Index, ad.Name, ad.IsUp, ip.String(), gw.String())
}

// StartMinimizedEnabled reports whether the user configured Vexel to launch hidden in the tray.
func (s *GatewayService) StartMinimizedEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.StartMinimized
}

// ApplyRulePreset adds a curated set of rules ("iran_direct" or "adblock"), skipping duplicates.
func (s *GatewayService) ApplyRulePreset(ctx context.Context, preset string) (int, error) {
	var (
		targets []string
		action  domain.RuleAction
		note    string
	)
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "iran_direct":
		action = domain.ActionDirect
		note = "Preset: Iran Direct"
		targets = []string{
			".ir",
			"aparat.com",
			"digikala.com",
			"torob.com",
			"sheypoor.com",
			"eitaa.com",
			"bale.ai",
			"neshan.org",
			"snappfood.ir",
			"filimo.com",
			"namava.ir",
			"telewebion.com",
			"varzesh3.com",
			"zoomit.ir",
		}
	case "adblock":
		action = domain.ActionBlock
		note = "Preset: AdBlock"
		targets = []string{
			"doubleclick.net",
			"googlesyndication.com",
			"googleadservices.com",
			"adservice.google.com",
			"pagead2.googlesyndication.com",
			"analytics.google.com",
			"ads.youtube.com",
			"adnxs.com",
			"adsrvr.org",
			"taboola.com",
			"outbrain.com",
			"criteo.com",
			"pubmatic.com",
			"rubiconproject.com",
			"openx.net",
			"scorecardresearch.com",
			"moatads.com",
			"unityads.unity3d.com",
			"applovin.com",
			"adjust.com",
			"appsflyer.com",
			"branch.io",
			"ads.tiktok.com",
			"pixel.facebook.com",
			"an.facebook.com",
			"telemetry.microsoft.com",
			"vortex.data.microsoft.com",
			"ads.twitter.com",
			"yektanet.com",
			"tapsell.ir",
			"sabavision.com",
			"mediaad.org",
		}
	default:
		return 0, fmt.Errorf("unknown preset %q", preset)
	}

	res, err := s.AddRulesBulk(ctx, targets, action, note)
	if err != nil {
		return 0, err
	}
	return len(res.Added), nil
}

// ReadDiagnosticLogs reads the recent tail (up to 64 KB) of the app and background service logs.
func (s *GatewayService) ReadDiagnosticLogs() domain.DiagnosticLogs {
	return domain.DiagnosticLogs{
		AppLogPath:     s.appLogPath,
		AppLog:         readLogTail(s.appLogPath, 64<<10),
		ServiceLogPath: s.serviceLogPath,
		ServiceLog:     readLogTail(s.serviceLogPath, 64<<10),
	}
}

// ClearAppLog truncates the app log file cleanly (non-admin user writable).
func (s *GatewayService) ClearAppLog() error {
	if s.appLogPath == "" {
		return nil
	}
	return os.Truncate(s.appLogPath, 0)
}

// BuildDiagnosticsBundle constructs a sanitized plain-text diagnostics report safe for troubleshooting.
func (s *GatewayService) BuildDiagnosticsBundle() string {
	snap, _ := s.Status()
	logs := s.ReadDiagnosticLogs()

	var b strings.Builder
	fmt.Fprintf(&b, "=== Vexel Diagnostics Report (%s) ===\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "App Version: %s\n", snap.AppVersion)
	fmt.Fprintf(&b, "IsAdmin: %v\n", snap.IsAdmin)
	fmt.Fprintf(&b, "Service: installed=%v running=%v state=%s version=%s\n",
		snap.ServiceStatus.Installed, snap.ServiceStatus.Running, snap.ServiceStatus.State, snap.ServiceStatus.Version)
	fmt.Fprintf(&b, "Core: active=%v mode=%s tun=%s ipv6Blocked=%v killSwitch=%v\n",
		snap.CoreStatus.Active, snap.CoreStatus.Mode, snap.CoreStatus.TunInterface,
		snap.CoreStatus.IPv6Blocked, snap.CoreStatus.KillSwitchActive)
	fmt.Fprintf(&b, "Proxy: running=%v listen=%s sysProxy=%v allowLAN=%v\n",
		snap.Running, snap.ListenAddr, snap.CoreStatus.SystemProxySet, snap.CoreAllowLAN)
	fmt.Fprintf(&b, "Windows Routing: enabled=%v active=%v routes=%d warn=%q\n",
		snap.TransparentEnabled, snap.TransparentActive, snap.SessionRouteCount, snap.TransparentWarning)
	if snap.DirectAdapter != nil {
		fmt.Fprintf(&b, "Direct NIC: %s (idx=%d up=%v ips=%v gws=%v dns=%v)\n",
			snap.DirectAdapter.Name, snap.DirectAdapter.Index, snap.DirectAdapter.IsUp,
			snap.DirectAdapter.IPv4Addrs, snap.DirectAdapter.Gateways, snap.DirectAdapter.DNSServers)
	}
	fmt.Fprintf(&b, "Counts: configs=%d subs=%d rules=%d apps=%d bridges=%d\n\n",
		len(snap.Configs), len(snap.Subscriptions), len(snap.Rules), len(snap.AppRules), len(snap.Bridges))

	fmt.Fprintf(&b, "=== App Log (%s) ===\n%s\n\n", logs.AppLogPath, sanitizeDiagnosticText(logs.AppLog))
	fmt.Fprintf(&b, "=== Service Log (%s) ===\n%s\n", logs.ServiceLogPath, sanitizeDiagnosticText(logs.ServiceLog))
	return b.String()
}

func readLogTail(path string, maxBytes int64) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return ""
	}
	start := st.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	text := string(raw)
	if start > 0 {
		if nl := strings.IndexByte(text, '\n'); nl >= 0 && nl+1 < len(text) {
			text = text[nl+1:]
		}
	}
	return text
}
