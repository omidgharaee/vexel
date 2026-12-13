//go:build windows

package winnet

import (
	"net/netip"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"tunnelrouter/internal/domain"
)

const (
	dsBackgroundOnly = 0x00000100
	dsIPRequired     = 0x00000200
	dsReturnDNSName  = 0x40000000
	dsInetAddressTyp = 1
)

var (
	modNetAPI32     = windows.NewLazySystemDLL("netapi32.dll")
	procDsGetDcName = modNetAPI32.NewProc("DsGetDcNameW")
)

// domainControllerInfoW mirrors Windows DOMAIN_CONTROLLER_INFOW (amd64).
type domainControllerInfoW struct {
	DomainControllerName        *uint16
	DomainControllerAddress     *uint16
	DomainControllerAddressType uint32
	_                           uint32
	DomainGUID                  windows.GUID
	DomainName                  *uint16
	DNSForestName               *uint16
	Flags                       uint32
	_                           uint32
	DcSiteName                  *uint16
	ClientSiteName              *uint16
}

// WindowsADDiscovery discovers Active Directory domain membership and cached Domain Controller
// details strictly read-only via netapi32.dll and the Windows Registry.
type WindowsADDiscovery struct{}

// NewWindowsADDiscovery creates a WindowsADDiscovery instance.
func NewWindowsADDiscovery() *WindowsADDiscovery {
	return &WindowsADDiscovery{}
}

// Discover inspects the host's Active Directory join state, DNS domain name, and cached DC IP.
func (d *WindowsADDiscovery) Discover() domain.ActiveDirectoryInfo {
	var info domain.ActiveDirectoryInfo

	// 1. Check authoritative Windows domain join status via NetGetJoinInformation.
	var namePtr *uint16
	var joinType uint32
	if err := windows.NetGetJoinInformation(nil, &namePtr, &joinType); err == nil {
		if namePtr != nil {
			joinedName := strings.TrimSpace(windows.UTF16PtrToString(namePtr))
			_ = windows.NetApiBufferFree((*byte)(unsafe.Pointer(namePtr)))
			if joinType == windows.NetSetupDomainName && joinedName != "" {
				info.Joined = true
				if strings.Contains(joinedName, ".") {
					info.DomainName = strings.ToLower(joinedName)
				} else {
					info.NetBIOSName = strings.ToUpper(joinedName)
				}
			}
		}
	}

	// 2. Read DNS domain suffix from registry (survives offline/tunnel states).
	if regDomain := readRegistryDomain(); regDomain != "" {
		info.DomainName = strings.ToLower(regDomain)
		info.Joined = true
	}

	// 3. Fallback to standard Windows environment variables.
	if envDNS := strings.TrimSpace(os.Getenv("USERDNSDOMAIN")); envDNS != "" {
		if info.DomainName == "" {
			info.DomainName = strings.ToLower(envDNS)
		}
		info.Joined = true
	}
	if envNetBIOS := strings.TrimSpace(os.Getenv("USERDOMAIN")); envNetBIOS != "" && info.Joined && info.NetBIOSName == "" {
		info.NetBIOSName = strings.ToUpper(envNetBIOS)
	}
	if logonSrv := strings.TrimPrefix(strings.TrimSpace(os.Getenv("LOGONSERVER")), `\\`); logonSrv != "" && info.Joined {
		info.DCName = logonSrv
	}

	// 4. Query cached Domain Controller info via DsGetDcNameW (no force rediscovery so it's instant even when tunnel is UP).
	if info.Joined {
		if dc := queryCachedDC(info.DomainName); dc != nil {
			if dc.DomainName != "" && info.DomainName == "" {
				info.DomainName = strings.ToLower(dc.DomainName)
			}
			if dc.DCName != "" {
				info.DCName = dc.DCName
			}
			if dc.DCAddress != "" {
				info.DCAddress = dc.DCAddress
			}
		}
	}

	return info
}

type cachedDCResult struct {
	DomainName string
	DCName     string
	DCAddress  string
}

func queryCachedDC(domainName string) *cachedDCResult {
	var domainPtr *uint16
	if domainName != "" {
		domainPtr, _ = windows.UTF16PtrFromString(domainName)
	}

	var dcInfo *domainControllerInfoW
	ret, _, _ := procDsGetDcName.Call(
		0,
		uintptr(unsafe.Pointer(domainPtr)),
		0,
		0,
		uintptr(dsBackgroundOnly|dsReturnDNSName|dsIPRequired),
		uintptr(unsafe.Pointer(&dcInfo)),
	)
	if ret != 0 || dcInfo == nil {
		return nil
	}
	defer func() { _ = windows.NetApiBufferFree((*byte)(unsafe.Pointer(dcInfo))) }()

	res := &cachedDCResult{}
	if dcInfo.DomainName != nil {
		res.DomainName = strings.TrimSuffix(strings.TrimSpace(windows.UTF16PtrToString(dcInfo.DomainName)), ".")
	}
	if dcInfo.DomainControllerName != nil {
		res.DCName = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(windows.UTF16PtrToString(dcInfo.DomainControllerName)), `\\`), ".")
	}
	if dcInfo.DomainControllerAddress != nil {
		rawAddr := strings.TrimPrefix(strings.TrimSpace(windows.UTF16PtrToString(dcInfo.DomainControllerAddress)), `\\`)
		if ip, err := netip.ParseAddr(rawAddr); err == nil && ip.Is4() {
			res.DCAddress = ip.String()
		}
	}
	return res
}

func readRegistryDomain() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer func() { _ = key.Close() }()

	for _, valName := range []string{"Domain", "NV Domain", "DhcpDomain"} {
		if v, _, err := key.GetStringValue(valName); err == nil {
			v = strings.TrimSpace(v)
			if v != "" && strings.Contains(v, ".") {
				return v
			}
		}
	}
	return ""
}
