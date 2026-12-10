//go:build windows

package winnet

import (
	"net/netip"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	mibTCPStateSynSent = 2
	mibTCPStateSynRcvd = 3
	mibTCPStateEstab   = 5
	mibTCPStateDelete  = 12
)

var procSetTcpEntry = modIPHlpAPI.NewProc("SetTcpEntry")

// mibTCPRow mirrors Win32 MIB_TCPROW (20 bytes) passed to SetTcpEntry.
type mibTCPRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
}

// ResetDirectPublicTCPConnections aborts stale public-internet IPv4 TCP connections bound to
// localIP (the physical NIC) when TUN comes up so long-lived clients (e.g. Electron/gRPC/browsers)
// immediately reconnect over the newly active Vexel-VPN adapter instead of staying pinned to Ethernet.
// Loopback, LAN/private (when bypassLocal), VPN server IPs, Direct rule prefixes, and Vexel's own
// processes are always excluded.
func ResetDirectPublicTCPConnections(
	localIP netip.Addr,
	skipRemoteIPs []netip.Addr,
	skipPrefixes []netip.Prefix,
	bypassLocal bool,
) int {
	if !localIP.IsValid() || !localIP.Is4() {
		return 0
	}

	var size uint32 = 64 * 1024
	buf := make([]byte, size)
	for i := 0; i < 4; i++ {
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(windows.AF_INET),
			uintptr(tcpTableOwnerPIDAll),
			0,
		)
		if ret == errInsufficientBuffer {
			buf = make([]byte, size+4096)
			size = uint32(len(buf))
			continue
		}
		if ret != 0 {
			return 0
		}
		break
	}

	tbl := (*mibTCPTableOwnerPID)(unsafe.Pointer(&buf[0]))
	count := int(tbl.NumEntries)
	if count == 0 {
		return 0
	}

	selfPID := uint32(os.Getpid())
	skipIPSet := make(map[netip.Addr]struct{}, len(skipRemoteIPs))
	for _, ip := range skipRemoteIPs {
		if ip.IsValid() && ip.Is4() {
			skipIPSet[ip] = struct{}{}
		}
	}

	// Discover all Vexel PIDs (GUI + VexelService) so our own upstream proxy/bridge sockets are never reset.
	vexelPIDs := map[uint32]struct{}{selfPID: {}}
	if procs, err := NewWindowsProcessInspector().ListProcesses(); err == nil {
		for _, p := range procs {
			lower := strings.ToLower(strings.TrimSpace(p.ExeName))
			if lower == "vexel.exe" || lower == "tunnelrouter.exe" {
				vexelPIDs[p.PID] = struct{}{}
			}
		}
	}

	rows := unsafe.Slice(&tbl.Table[0], count)
	resetCount := 0
	for _, r := range rows {
		if r.State != mibTCPStateEstab && r.State != mibTCPStateSynSent && r.State != mibTCPStateSynRcvd {
			continue
		}
		if _, isOwn := vexelPIDs[r.OwningPID]; isOwn {
			continue
		}
		lAddr := dwordToIPv4(r.LocalAddr)
		if lAddr != localIP {
			continue
		}
		rAddr := dwordToIPv4(r.RemoteAddr)
		if !rAddr.IsValid() || rAddr.IsUnspecified() || rAddr.IsLoopback() || rAddr.IsLinkLocalUnicast() || rAddr.IsMulticast() {
			continue
		}
		if bypassLocal && rAddr.IsPrivate() {
			continue
		}
		if _, skip := skipIPSet[rAddr]; skip {
			continue
		}
		matchedPrefix := false
		for _, p := range skipPrefixes {
			if p.IsValid() && p.Contains(rAddr) {
				matchedPrefix = true
				break
			}
		}
		if matchedPrefix {
			continue
		}

		delRow := mibTCPRow{
			State:      mibTCPStateDelete,
			LocalAddr:  r.LocalAddr,
			LocalPort:  r.LocalPort,
			RemoteAddr: r.RemoteAddr,
			RemotePort: r.RemotePort,
		}
		ret, _, _ := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&delRow)))
		if ret == 0 {
			resetCount++
		}
	}
	return resetCount
}
