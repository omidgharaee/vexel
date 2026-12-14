//go:build windows

package winnet

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

type externalVPNProfile struct {
	AppName         string
	AdapterKeywords []string
	CoreExes        []string // Daemon / tunnel core executables (stopped first)
	AppExes         []string // Parent VPN client executables (stopped if adapter stays UP)
	ServiceNames    []string // Windows services to stop cleanly if running
}

var externalVPNProfiles = []externalVPNProfile{
	{
		AppName:         "Happ",
		AdapterKeywords: []string{"happ"},
		CoreExes:        []string{"happd.exe", "xray.exe", "sing-box.exe"},
		AppExes:         []string{"happ.exe"},
		ServiceNames:    []string{"HappService", "happd"},
	},
	{
		AppName:         "Hiddify",
		AdapterKeywords: []string{"hiddify"},
		CoreExes:        []string{"hiddifycli.exe", "sing-box.exe"},
		AppExes:         []string{"hiddify.exe", "hiddifynext.exe"},
		ServiceNames:    []string{"HiddifyTunnelService"},
	},
	{
		AppName:         "NekoBox",
		AdapterKeywords: []string{"nekobox", "nekoray", "sing-tun"},
		CoreExes:        []string{"nekobox_core.exe", "sing-box.exe"},
		AppExes:         []string{"nekobox.exe", "nekoray.exe"},
	},
	{
		AppName:         "v2rayN",
		AdapterKeywords: []string{"v2rayn", "singbox_tun"},
		CoreExes:        []string{"xray.exe", "sing-box.exe", "v2ray.exe", "mihomo.exe"},
		AppExes:         []string{"v2rayn.exe"},
	},
	{
		AppName:         "Clash",
		AdapterKeywords: []string{"clash", "mihomo", "flclash", "meta"},
		CoreExes:        []string{"mihomo.exe", "clash.exe", "clash-meta.exe", "clash-verge-service.exe"},
		AppExes:         []string{"clash-verge.exe", "clash for windows.exe", "clash-nyanpasu.exe", "flclash.exe"},
		ServiceNames:    []string{"clash_verge_service", "Clash Verge Service"},
	},
	{
		AppName:         "WireGuard",
		AdapterKeywords: []string{"wireguard"},
		AppExes:         []string{"wireguard.exe"},
		ServiceNames:    []string{"WireGuardManager"},
	},
	{
		AppName:         "Cloudflare WARP",
		AdapterKeywords: []string{"cloudflare", "warp"},
		CoreExes:        []string{"warp-svc.exe"},
		AppExes:         []string{"cloudflare warp.exe"},
		ServiceNames:    []string{"CloudflareWARP"},
	},
	{
		AppName:         "Tailscale",
		AdapterKeywords: []string{"tailscale"},
		CoreExes:        []string{"tailscaled.exe"},
		AppExes:         []string{"tailscale-ipn.exe"},
		ServiceNames:    []string{"Tailscale"},
	},
	{
		AppName:         "OpenVPN",
		AdapterKeywords: []string{"openvpn", "tap-windows"},
		CoreExes:        []string{"openvpn.exe"},
		AppExes:         []string{"openvpn-gui.exe"},
		ServiceNames:    []string{"OpenVPNService", "OpenVPNServiceInteractive"},
	},
	{
		AppName:         "Outline",
		AdapterKeywords: []string{"outline"},
		CoreExes:        []string{"tun2socks.exe"},
		AppExes:         []string{"outline.exe"},
		ServiceNames:    []string{"OutlineService"},
	},
	{
		AppName:         "AmneziaVPN",
		AdapterKeywords: []string{"amnezia"},
		CoreExes:        []string{"amneziavpn-service.exe"},
		AppExes:         []string{"amneziavpn.exe"},
		ServiceNames:    []string{"AmneziaVPN-service"},
	},
	{
		AppName:         "ProtonVPN",
		AdapterKeywords: []string{"proton"},
		AppExes:         []string{"protonvpn.exe"},
		ServiceNames:    []string{"ProtonVPN Service", "ProtonVPN WireGuard"},
	},
	{
		AppName:         "NordVPN",
		AdapterKeywords: []string{"nordlynx", "nordvpn"},
		AppExes:         []string{"nordvpn.exe"},
		ServiceNames:    []string{"nordvpn-service"},
	},
	{
		AppName:         "Cisco AnyConnect",
		AdapterKeywords: []string{"cisco", "anyconnect"},
		AppExes:         []string{"vpnui.exe"},
		ServiceNames:    []string{"vpnagent"},
	},
	{
		AppName:         "FortiClient",
		AdapterKeywords: []string{"forti"},
		AppExes:         []string{"forticlient.exe", "fortisslvpnclient.exe"},
		ServiceNames:    []string{"FortiClientVPN", "FA_Scheduler"},
	},
	{
		AppName:         "sing-box",
		AdapterKeywords: []string{"sing-box", "singbox"},
		CoreExes:        []string{"sing-box.exe"},
	},
	{
		AppName:         "Xray / V2Ray",
		AdapterKeywords: []string{"xray", "v2ray"},
		CoreExes:        []string{"xray.exe", "v2ray.exe"},
	},
}

// WindowsExternalTunnelController detects and disconnects third-party VPN tunnels and external system proxies.
type WindowsExternalTunnelController struct {
	adapters  ports.AdapterDiscovery
	inspector ports.ProcessInspector
}

// NewWindowsExternalTunnelController creates a WindowsExternalTunnelController.
func NewWindowsExternalTunnelController(adapters ports.AdapterDiscovery, inspector ports.ProcessInspector) *WindowsExternalTunnelController {
	return &WindowsExternalTunnelController{
		adapters:  adapters,
		inspector: inspector,
	}
}

// DetectExternal identifies any active third-party TUN/VPN adapter or external Windows System Proxy outside Vexel.
func (c *WindowsExternalTunnelController) DetectExternal(
	adapters []domain.NetworkAdapter,
	vexelTunActive bool,
	vexelTunName string,
	vexelProxyActive bool,
	vexelListenAddr string,
) *domain.ExternalTunnelInfo {
	var extAdapter *domain.NetworkAdapter
	for i := range adapters {
		a := adapters[i]
		if !a.IsUp || a.Kind != domain.AdapterKindTunnel {
			continue
		}
		if isVexelOwnedAdapter(a.Name, vexelTunActive, vexelTunName) {
			continue
		}
		cp := a
		extAdapter = &cp
		break
	}

	var extProxyAddr string
	for _, sysItem := range readWindowsSystemProxy() {
		if sysItem.Address == "" {
			continue
		}
		if isVexelProxyAddress(sysItem.Address, vexelProxyActive, vexelListenAddr) {
			continue
		}
		extProxyAddr = sysItem.Address
		break
	}

	if extAdapter == nil && extProxyAddr == "" {
		return nil
	}

	info := &domain.ExternalTunnelInfo{
		Active: true,
	}
	if extAdapter != nil && extProxyAddr != "" {
		info.Kind = "both"
	} else if extAdapter != nil {
		info.Kind = "tun"
	} else {
		info.Kind = "proxy"
	}
	if extAdapter != nil {
		info.AdapterName = extAdapter.Name
		info.AdapterDesc = extAdapter.Description
	}
	info.ProxyAddress = extProxyAddr

	var procs []domain.ProcessInfo
	if c.inspector != nil {
		procs, _ = c.inspector.ListProcesses()
	}
	runningLower := make(map[string]bool, len(procs))
	procByPID := make(map[uint32]string, len(procs))
	for _, p := range procs {
		low := strings.ToLower(strings.TrimSpace(p.ExeName))
		if low != "" {
			runningLower[low] = true
			procByPID[p.PID] = low
		}
	}

	// Match external proxy owner by TCP listening port first (most exact for proxy-mode apps).
	var proxyOwnerExe string
	if extProxyAddr != "" && c.inspector != nil {
		if _, portStr, err := net.SplitHostPort(extProxyAddr); err == nil {
			if conns, err := c.inspector.ListTCPConnections(); err == nil {
				for _, cn := range conns {
					if cn.State == tcpStateListen && fmt.Sprintf("%d", cn.LocalPort) == portStr {
						if exe := procByPID[cn.PID]; exe != "" && !isVexelExe(exe) {
							proxyOwnerExe = exe
							break
						}
					}
				}
			}
		}
	}

	matched := matchExternalVPNProfile(extAdapter, runningLower, proxyOwnerExe)
	if matched != nil {
		info.AppName = matched.AppName
		seen := make(map[string]bool)
		for _, exe := range append(append([]string(nil), matched.CoreExes...), matched.AppExes...) {
			low := strings.ToLower(exe)
			if runningLower[low] && !seen[low] {
				seen[low] = true
				info.ProcessNames = append(info.ProcessNames, exe)
			}
		}
	}

	if info.AppName == "" {
		switch {
		case proxyOwnerExe != "":
			info.AppName = strings.TrimSuffix(proxyOwnerExe, ".exe")
			info.ProcessNames = []string{proxyOwnerExe}
		case extAdapter != nil && strings.TrimSpace(extAdapter.Name) != "":
			info.AppName = extAdapter.Name
		default:
			info.AppName = extProxyAddr
		}
	}

	return info
}

// ClearExternalSystemProxy disables Windows WinINET per-user System Proxy (HKCU) and refreshes WinINET.
func (c *WindowsExternalTunnelController) ClearExternalSystemProxy() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("failed to open Windows Internet Settings: %w", err)
	}
	defer func() { _ = k.Close() }()

	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return fmt.Errorf("failed to disable Windows system proxy: %w", err)
	}
	notifyWinINetChanged()
	return nil
}

// DisconnectExternal cleanly disconnects an external VPN tunnel adapter, matching VPN service/core,
// Windows RAS VPN, and/or external system proxy.
func (c *WindowsExternalTunnelController) DisconnectExternal(ctx context.Context, info domain.ExternalTunnelInfo) error {
	if info.ProxyAddress != "" || info.Kind == "proxy" || info.Kind == "both" {
		_ = c.ClearExternalSystemProxy()
	}

	if info.AdapterName == "" {
		return nil
	}

	// 1. Disconnect native Windows RAS/IKEv2/L2TP/PPTP VPN if applicable (works without Admin).
	_ = runHiddenCmd(ctx, 4*time.Second, "rasdial", info.AdapterName, "/disconnect")
	if c.waitAdapterDown(info.AdapterName, 450*time.Millisecond) {
		return nil
	}

	// 2. Stop matching Windows VPN services cleanly via SCM (works as Admin or LocalSystem VexelService).
	profile := findProfileByNameOrAdapter(info.AppName, info.AdapterName, info.AdapterDesc)
	var svcNames []string
	if profile != nil {
		svcNames = append(svcNames, profile.ServiceNames...)
	}
	if strings.Contains(strings.ToLower(info.AppName+" "+info.AdapterName+" "+info.AdapterDesc), "wireguard") {
		svcNames = append([]string{"WireGuardTunnel$" + info.AdapterName}, svcNames...)
	}
	for _, svcName := range svcNames {
		_ = stopWindowsServiceIfRunning(ctx, svcName)
	}
	if len(svcNames) > 0 && c.waitAdapterDown(info.AdapterName, 600*time.Millisecond) {
		return nil
	}

	// 3. Stop matched external VPN tunnel core/daemon processes first (Wintun tears down automatically).
	var coreTargets, appTargets []string
	if profile != nil {
		coreTargets = append(coreTargets, profile.CoreExes...)
		appTargets = append(appTargets, profile.AppExes...)
	} else {
		for _, p := range info.ProcessNames {
			if isAllowedExternalVPNExe(p) {
				coreTargets = append(coreTargets, p)
			}
		}
	}

	var permErr error
	if len(coreTargets) > 0 {
		if err := c.terminateMatchingExes(coreTargets); err != nil && permErr == nil {
			permErr = err
		}
		if c.waitAdapterDown(info.AdapterName, 700*time.Millisecond) {
			return nil
		}
	}

	// 4. If the parent VPN app itself owns the Wintun handle or auto-restarted its core, stop it cleanly.
	if len(appTargets) > 0 {
		if err := c.terminateMatchingExes(appTargets); err != nil && permErr == nil {
			permErr = err
		}
		if c.waitAdapterDown(info.AdapterName, 800*time.Millisecond) {
			return nil
		}
	}

	// 5. Fallback: disable the external virtual network adapter via netsh ONLY after verifying
	// that AdapterName is an actual non-Vexel tunnel adapter (never a physical NIC like Ethernet/Wi-Fi).
	if c.isVerifiedExternalTunnelAdapter(info.AdapterName) {
		if err := runHiddenCmd(ctx, 5*time.Second, "netsh", "interface", "set", "interface", "name="+info.AdapterName, "admin=disable"); err != nil && permErr == nil {
			permErr = err
		}
		if c.waitAdapterDown(info.AdapterName, 1200*time.Millisecond) {
			return nil
		}
	}

	if permErr != nil {
		return fmt.Errorf("unable to disconnect external tunnel %q (run as Administrator or ensure Vexel Service is running): %w", info.AdapterName, permErr)
	}
	return fmt.Errorf("external tunnel %q is still active; Administrator rights or Vexel Service may be required", info.AdapterName)
}

func (c *WindowsExternalTunnelController) isVerifiedExternalTunnelAdapter(adapterName string) bool {
	if c.adapters == nil || strings.TrimSpace(adapterName) == "" {
		return false
	}
	if isVexelOwnedAdapter(adapterName, false, "") {
		return false
	}
	list, err := c.adapters.ListAdapters()
	if err != nil {
		return false
	}
	for _, a := range list {
		if strings.EqualFold(a.Name, adapterName) && a.Kind == domain.AdapterKindTunnel {
			return true
		}
	}
	return false
}

func (c *WindowsExternalTunnelController) waitAdapterDown(adapterName string, maxWait time.Duration) bool {
	if c.adapters == nil || adapterName == "" {
		return false
	}
	deadline := time.Now().Add(maxWait)
	for {
		list, err := c.adapters.ListAdapters()
		if err == nil {
			stillUp := false
			for _, a := range list {
				if strings.EqualFold(a.Name, adapterName) && a.IsUp {
					stillUp = true
					break
				}
			}
			if !stillUp {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(120 * time.Millisecond)
	}
}

func (c *WindowsExternalTunnelController) terminateMatchingExes(targets []string) error {
	if c.inspector == nil || len(targets) == 0 {
		return nil
	}
	want := make(map[string]bool, len(targets))
	for _, exe := range targets {
		low := strings.ToLower(strings.TrimSpace(exe))
		if low != "" && isAllowedExternalVPNExe(low) {
			want[low] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	procs, err := c.inspector.ListProcesses()
	if err != nil {
		return err
	}
	var lastErr error
	for _, p := range procs {
		low := strings.ToLower(strings.TrimSpace(p.ExeName))
		if !want[low] || p.PID == 0 {
			continue
		}
		h, oErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, p.PID)
		if oErr != nil {
			lastErr = oErr
			continue
		}
		if tErr := windows.TerminateProcess(h, 0); tErr != nil {
			lastErr = tErr
		}
		_ = windows.CloseHandle(h)
	}
	return lastErr
}

func stopWindowsServiceIfRunning(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()

	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	status, err := s.Query()
	if err != nil || status.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		q, qErr := s.Query()
		if qErr != nil || q.State == svc.Stopped {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return nil
}

func runHiddenCmd(ctx context.Context, timeout time.Duration, name string, args ...string) error {
	cCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cCtx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func isVexelOwnedAdapter(name string, vexelTunActive bool, vexelTunName string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "vexel-vpn") || strings.HasPrefix(low, "vexel_") {
		return true
	}
	if vexelTunActive && vexelTunName != "" && strings.EqualFold(low, strings.TrimSpace(vexelTunName)) {
		return true
	}
	return false
}

func isVexelProxyAddress(addr string, vexelProxyActive bool, vexelListenAddr string) bool {
	if !vexelProxyActive || strings.TrimSpace(vexelListenAddr) == "" {
		return false
	}
	_, p1, err1 := net.SplitHostPort(strings.TrimSpace(addr))
	_, p2, err2 := net.SplitHostPort(strings.TrimSpace(vexelListenAddr))
	return err1 == nil && err2 == nil && p1 != "" && p1 == p2
}

func isVexelExe(exeLower string) bool {
	return exeLower == "vexel.exe" || exeLower == "vexelservice.exe" || exeLower == "tunnelrouter.exe"
}

func isAllowedExternalVPNExe(exeLower string) bool {
	low := strings.ToLower(strings.TrimSpace(exeLower))
	if low == "" || isVexelExe(low) {
		return false
	}
	for _, p := range externalVPNProfiles {
		for _, e := range p.CoreExes {
			if strings.EqualFold(e, low) {
				return true
			}
		}
		for _, e := range p.AppExes {
			if strings.EqualFold(e, low) {
				return true
			}
		}
	}
	return false
}

func matchExternalVPNProfile(adapter *domain.NetworkAdapter, runningLower map[string]bool, proxyOwnerExe string) *externalVPNProfile {
	// 1. Direct match by adapter name / description keywords.
	if adapter != nil {
		combined := strings.ToLower(adapter.Name + " " + adapter.Description)
		for i := range externalVPNProfiles {
			for _, kw := range externalVPNProfiles[i].AdapterKeywords {
				if strings.Contains(combined, kw) {
					return &externalVPNProfiles[i]
				}
			}
		}
	}
	// 2. Match by explicit proxy listener process owner.
	if proxyOwnerExe != "" {
		for i := range externalVPNProfiles {
			p := &externalVPNProfiles[i]
			for _, e := range p.AppExes {
				if strings.EqualFold(e, proxyOwnerExe) {
					return p
				}
			}
		}
		for i := range externalVPNProfiles {
			p := &externalVPNProfiles[i]
			for _, e := range p.CoreExes {
				if strings.EqualFold(e, proxyOwnerExe) {
					// Prefer a running parent GUI VPN app (e.g. Happ owning xray.exe) if present.
					for j := range externalVPNProfiles {
						cand := &externalVPNProfiles[j]
						for _, appExe := range cand.AppExes {
							if runningLower[strings.ToLower(appExe)] {
								for _, ce := range cand.CoreExes {
									if strings.EqualFold(ce, proxyOwnerExe) {
										return cand
									}
								}
							}
						}
					}
					return p
				}
			}
		}
	}
	// 3. Generic Wintun/TUN adapter: match running parent VPN app first, then running core exe.
	if adapter != nil {
		for i := range externalVPNProfiles {
			p := &externalVPNProfiles[i]
			for _, appExe := range p.AppExes {
				if runningLower[strings.ToLower(appExe)] {
					return p
				}
			}
		}
		for i := range externalVPNProfiles {
			p := &externalVPNProfiles[i]
			for _, coreExe := range p.CoreExes {
				if runningLower[strings.ToLower(coreExe)] {
					return p
				}
			}
		}
	}
	return nil
}

func findProfileByNameOrAdapter(appName, adapterName, adapterDesc string) *externalVPNProfile {
	for i := range externalVPNProfiles {
		if strings.EqualFold(externalVPNProfiles[i].AppName, appName) {
			return &externalVPNProfiles[i]
		}
	}
	combined := strings.ToLower(appName + " " + adapterName + " " + adapterDesc)
	for i := range externalVPNProfiles {
		for _, kw := range externalVPNProfiles[i].AdapterKeywords {
			if strings.Contains(combined, kw) {
				return &externalVPNProfiles[i]
			}
		}
	}
	return nil
}
