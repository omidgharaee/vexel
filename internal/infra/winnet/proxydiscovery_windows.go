//go:build windows

package winnet

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"golang.org/x/sys/windows/registry"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

const tcpStateListen = 2

var knownProxyProcesses = map[string]struct{}{
	"xray.exe":       {},
	"happd.exe":      {},
	"happ.exe":       {},
	"v2ray.exe":      {},
	"sing-box.exe":   {},
	"clash.exe":      {},
	"clash-meta.exe": {},
	"mihomo.exe":     {},
	"hiddify.exe":    {},
	"nekobox.exe":    {},
	"nekoray.exe":    {},
	"v2rayn.exe":     {},
	"privoxy.exe":    {},
	"ss-local.exe":   {},
	"tor.exe":        {},
	"nym-vpnd.exe":   {},
	"outline.exe":    {},
	"shadowsocks.exe": {},
}

var commonProxyPorts = map[uint16]string{
	1080:  "socks5",
	1081:  "socks5",
	2080:  "socks5",
	2081:  "http",
	7890:  "http",
	7891:  "socks5",
	8080:  "http",
	8888:  "http",
	9050:  "socks5",
	9150:  "socks5",
	10808: "socks5",
	10809: "http",
	10810: "socks5",
	20808: "socks5",
}

// WindowsProxyDiscovery implements ports.ProxyDiscovery by inspecting both
// Windows Internet Settings System Proxy and active local listening proxy sockets.
type WindowsProxyDiscovery struct {
	inspector ports.ProcessInspector
}

// NewWindowsProxyDiscovery constructs a WindowsProxyDiscovery instance.
func NewWindowsProxyDiscovery(inspector ports.ProcessInspector) *WindowsProxyDiscovery {
	return &WindowsProxyDiscovery{inspector: inspector}
}

// ListActiveProxies discovers active local SOCKS5/HTTP proxies and Windows system proxy entries.
func (d *WindowsProxyDiscovery) ListActiveProxies() ([]domain.ActiveProxyInfo, error) {
	seen := make(map[string]struct{})
	var out []domain.ActiveProxyInfo

	addUnique := func(item domain.ActiveProxyInfo) {
		key := strings.ToLower(item.Scheme + "|" + item.Address)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}

	// 1. Read Windows System Proxy (WinINET / Settings -> Network & Internet -> Proxy).
	for _, sysItem := range readWindowsSystemProxy() {
		addUnique(sysItem)
	}

	// 2. Scan active loopback TCP LISTEN sockets from running proxy/VPN processes or standard proxy ports.
	if d.inspector != nil {
		procs, _ := d.inspector.ListProcesses()
		conns, err := d.inspector.ListTCPConnections()
		if err == nil {
			procByPID := make(map[uint32]string, len(procs))
			for _, p := range procs {
				procByPID[p.PID] = p.ExeName
			}

			for _, c := range conns {
				if c.State != tcpStateListen || c.RemotePort != 0 {
					continue
				}
				if c.LocalIP != "127.0.0.1" && c.LocalIP != "0.0.0.0" {
					continue
				}
				procName := procByPID[c.PID]
				procLower := strings.ToLower(procName)
				if procLower == "vexel.exe" || procLower == "netprism.exe" || procLower == "tunnelrouter.exe" {
					continue
				}

				_, isKnownProc := knownProxyProcesses[procLower]
				portScheme, isCommonPort := commonProxyPorts[c.LocalPort]
				if !isKnownProc && !isCommonPort {
					continue
				}

				scheme := portScheme
				if scheme == "" {
					scheme = "socks5"
				}
				host := c.LocalIP
				if host == "0.0.0.0" {
					host = "127.0.0.1"
				}
				addr := fmt.Sprintf("%s:%d", host, c.LocalPort)
				label := fmt.Sprintf("%s (%s://%s)", procName, scheme, addr)
				if procName == "" {
					label = fmt.Sprintf("%s://%s", scheme, addr)
				}

				addUnique(domain.ActiveProxyInfo{
					Label:   label,
					Scheme:  scheme,
					Address: addr,
					URL:     fmt.Sprintf("%s://%s", scheme, addr),
					Process: procName,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Address < out[j].Address
	})
	return out, nil
}

func readWindowsSystemProxy() []domain.ActiveProxyInfo {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer func() { _ = key.Close() }()

	enabled, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return nil
	}

	raw, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		return nil
	}
	return parseWindowsProxyServerString(raw)
}

// parseWindowsProxyServerString parses formats like "127.0.0.1:10809" or "http=127.0.0.1:8080;socks=127.0.0.1:1080".
func parseWindowsProxyServerString(raw string) []domain.ActiveProxyInfo {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	var out []domain.ActiveProxyInfo
	parts := strings.Split(raw, ";")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		scheme := "http"
		addr := p
		if eq := strings.IndexByte(p, '='); eq > 0 {
			proto := strings.ToLower(strings.TrimSpace(p[:eq]))
			addr = strings.TrimSpace(p[eq+1:])
			switch proto {
			case "socks", "socks5":
				scheme = "socks5"
			case "https":
				scheme = "https"
			default:
				scheme = "http"
			}
		} else if strings.Contains(addr, "://") {
			if idx := strings.Index(addr, "://"); idx > 0 {
				scheme = strings.ToLower(addr[:idx])
				addr = addr[idx+3:]
			}
		}

		if _, _, err := net.SplitHostPort(addr); err != nil {
			continue
		}

		out = append(out, domain.ActiveProxyInfo{
			Label:   fmt.Sprintf("Windows System Proxy (%s://%s)", scheme, addr),
			Scheme:  scheme,
			Address: addr,
			URL:     fmt.Sprintf("%s://%s", scheme, addr),
			Process: "Windows System Proxy",
		})
	}
	return out
}
