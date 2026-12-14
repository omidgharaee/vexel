//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

const (
	ifTypeEthernet        = 6
	ifTypePPP             = 23
	ifTypeLoopback        = 24
	ifTypePropVirtual     = 53
	ifTypeIEEE80211       = 71
	ifTypeTunnel          = 131
	gaaFlagIncludePrefix  = 0x0010
	gaaFlagIncludeGateway = 0x0080
)

var tunnelKeywords = []string{
	"tunnel", "wintun", "wireguard", "openvpn", "tap-windows", "tap-", "tun",
	"xray", "v2ray", "sing-box", "singbox", "happ", "clash", "mihomo",
	"nekoray", "hiddify", "tailscale", "zerotier", "proton", "fortinet",
	"fortissl", "anyconnect", "cisco", "nordlynx", "mullvad", "warp",
	"cloudflare", "vpn", "softether", "outline", "shadowsocks", "roboping",
}

var nonPhysicalKeywords = []string{
	"bluetooth", "virtualbox", "vmware", "hyper-v", "vethernet", "wsl", "loopback",
	"npcap", "teredo", "isatap", "6to4", "virtual", "pseudo", "docker", "km-test",
}

// WindowsAdapterDiscovery enumerates Windows network adapters read-only via GetAdaptersAddresses.
type WindowsAdapterDiscovery struct{}

// NewWindowsAdapterDiscovery creates a new read-only WindowsAdapterDiscovery instance.
func NewWindowsAdapterDiscovery() *WindowsAdapterDiscovery {
	return &WindowsAdapterDiscovery{}
}

// ListAdapters returns all non-loopback network adapters along with their IPv4 addresses and gateways.
func (d *WindowsAdapterDiscovery) ListAdapters() ([]domain.NetworkAdapter, error) {
	flags := uint32(gaaFlagIncludePrefix | gaaFlagIncludeGateway)
	bufLen := uint32(32 * 1024)
	buf := make([]byte, bufLen)

	for {
		err := windows.GetAdaptersAddresses(
			windows.AF_INET,
			flags,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&bufLen,
		)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			buf = make([]byte, bufLen)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("GetAdaptersAddresses failed: %w", err)
		}
		break
	}

	var adapters []domain.NetworkAdapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.IfType == ifTypeLoopback {
			continue
		}

		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		kind := classifyAdapter(name, desc, aa.IfType)

		var ips []string
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip, ok := extractIPv4FromSocketAddress(ua.Address); ok && !ip.IsUnspecified() {
				ips = append(ips, ip.String())
			}
		}

		var gateways []string
		for ga := aa.FirstGatewayAddress; ga != nil; ga = ga.Next {
			if ip, ok := extractIPv4FromSocketAddress(ga.Address); ok && !ip.IsUnspecified() {
				gateways = append(gateways, ip.String())
			}
		}

		var dnsServers []string
		for da := aa.FirstDnsServerAddress; da != nil; da = da.Next {
			if ip, ok := extractIPv4FromSocketAddress(da.Address); ok && !ip.IsUnspecified() {
				dnsServers = append(dnsServers, ip.String())
			}
		}

		adapters = append(adapters, domain.NetworkAdapter{
			Index:       aa.IfIndex,
			LUID:        aa.Luid,
			Name:        name,
			Description: desc,
			Kind:        kind,
			IsUp:        aa.OperStatus == windows.IfOperStatusUp,
			IPv4Addrs:   ips,
			Gateways:    gateways,
			DNSServers:  dnsServers,
			Metric:      aa.Ipv4Metric,
		})
	}

	sort.Slice(adapters, func(i, j int) bool {
		if adapters[i].IsUp != adapters[j].IsUp {
			return adapters[i].IsUp
		}
		if kindPriority(adapters[i].Kind) != kindPriority(adapters[j].Kind) {
			return kindPriority(adapters[i].Kind) < kindPriority(adapters[j].Kind)
		}
		return strings.ToLower(adapters[i].Name) < strings.ToLower(adapters[j].Name)
	})

	return adapters, nil
}

func extractIPv4FromSocketAddress(sa windows.SocketAddress) (netip.Addr, bool) {
	if sa.Sockaddr == nil || sa.SockaddrLength < 8 {
		return netip.Addr{}, false
	}
	raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa.Sockaddr))
	if raw.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(raw.Addr), true
}

func classifyAdapter(name, description string, ifType uint32) domain.AdapterKind {
	if ifType == ifTypeLoopback {
		return domain.AdapterKindLoopback
	}

	combined := strings.ToLower(name + " " + description)
	for _, kw := range tunnelKeywords {
		if strings.Contains(combined, kw) {
			return domain.AdapterKindTunnel
		}
	}

	// Check local hypervisor/virtual-switch keywords (WSL2, Hyper-V, VMware, VirtualBox)
	// BEFORE generic ifTypePropVirtual so they are never misclassified as external VPN tunnels.
	for _, kw := range nonPhysicalKeywords {
		if strings.Contains(combined, kw) {
			return domain.AdapterKindOther
		}
	}

	if ifType == ifTypeTunnel || ifType == ifTypePropVirtual || ifType == ifTypePPP {
		return domain.AdapterKindTunnel
	}

	if ifType == ifTypeEthernet || ifType == ifTypeIEEE80211 {
		return domain.AdapterKindPhysical
	}

	return domain.AdapterKindOther
}

func kindPriority(kind domain.AdapterKind) int {
	switch kind {
	case domain.AdapterKindTunnel:
		return 0
	case domain.AdapterKindPhysical:
		return 1
	case domain.AdapterKindOther:
		return 2
	default:
		return 3
	}
}
