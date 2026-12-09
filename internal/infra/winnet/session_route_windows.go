//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

const (
	mibIPProtoNetMgmt        = 3
	errCodeAccessDenied      = 5
	errCodeNotFound          = 1168
	errCodeObjectAlreadyExst = 5010
)

var (
	modIPHlpAPI                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeIpForwardEntry = modIPHlpAPI.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2    = modIPHlpAPI.NewProc("CreateIpForwardEntry2")
	procSetIpForwardEntry2       = modIPHlpAPI.NewProc("SetIpForwardEntry2")
	procDeleteIpForwardEntry2    = modIPHlpAPI.NewProc("DeleteIpForwardEntry2")
)

type sockaddrInet struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	_      [5]uint32
}

type ipAddressPrefix struct {
	Prefix       sockaddrInet
	PrefixLength uint8
	_            [3]byte
}

type mibIPForwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              sockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

// WindowsSessionRouteTable implements ports.SessionRouteTable via non-persistent iphlpapi.dll calls.
// Routes added here live only in OS RAM and are explicitly removed when Transparent Mode stops or the app exits.
type WindowsSessionRouteTable struct{}

// NewWindowsSessionRouteTable creates a WindowsSessionRouteTable.
func NewWindowsSessionRouteTable() *WindowsSessionRouteTable {
	return &WindowsSessionRouteTable{}
}

func ipv4ToSockaddr(addr netip.Addr) sockaddrInet {
	var sa sockaddrInet
	sa.Family = windows.AF_INET
	if addr.IsValid() && addr.Is4() {
		sa.Addr = addr.As4()
	}
	return sa
}

func mapWinRouteError(op string, code uintptr) error {
	switch code {
	case 0:
		return nil
	case errCodeAccessDenied:
		return domain.ErrNotAdmin
	default:
		return fmt.Errorf("%s failed (win32 error %d): %w", op, code, syscall.Errno(code))
	}
}

// AddIPv4Route installs a non-persistent IPv4 route entry in Windows memory.
func (w *WindowsSessionRouteTable) AddIPv4Route(route domain.SessionRoute) error {
	if !route.Destination.IsValid() || !route.Destination.Addr().Is4() {
		return fmt.Errorf("%w: invalid IPv4 destination prefix", domain.ErrInvalidTarget)
	}

	var row mibIPForwardRow2
	procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))

	masked := route.Destination.Masked()
	row.InterfaceIndex = route.InterfaceIndex
	row.InterfaceLUID = route.InterfaceLUID
	row.DestinationPrefix = ipAddressPrefix{
		Prefix:       ipv4ToSockaddr(masked.Addr()),
		PrefixLength: uint8(masked.Bits()),
	}
	row.NextHop = ipv4ToSockaddr(route.NextHop)
	row.Metric = route.Metric
	row.Protocol = mibIPProtoNetMgmt

	ret, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if ret == errCodeObjectAlreadyExst {
		ret, _, _ = procSetIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	}
	return mapWinRouteError("CreateIpForwardEntry2", ret)
}

// DeleteIPv4Route removes a previously installed session route cleanly.
func (w *WindowsSessionRouteTable) DeleteIPv4Route(route domain.SessionRoute) error {
	if !route.Destination.IsValid() || !route.Destination.Addr().Is4() {
		return nil
	}

	var row mibIPForwardRow2
	procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))

	masked := route.Destination.Masked()
	row.InterfaceIndex = route.InterfaceIndex
	row.InterfaceLUID = route.InterfaceLUID
	row.DestinationPrefix = ipAddressPrefix{
		Prefix:       ipv4ToSockaddr(masked.Addr()),
		PrefixLength: uint8(masked.Bits()),
	}
	row.NextHop = ipv4ToSockaddr(route.NextHop)

	ret, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if ret == errCodeNotFound {
		return nil
	}
	return mapWinRouteError("DeleteIpForwardEntry2", ret)
}
