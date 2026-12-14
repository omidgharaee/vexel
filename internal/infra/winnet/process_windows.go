//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

const (
	tcpTableOwnerPIDConnections = 4
	tcpTableOwnerPIDAll         = 5
	udpTableOwnerPID            = 1
	errInsufficientBuffer       = 122
)

var (
	procGetExtendedTcpTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIPHlpAPI.NewProc("GetExtendedUdpTable")

	tcpTableBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
	udpTableBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
)

// mibTCPRowOwnerPID mirrors Windows MIB_TCPROW_OWNER_PID (24 bytes, 4-byte aligned).
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// mibTCPTableOwnerPID mirrors Windows MIB_TCPTABLE_OWNER_PID.
type mibTCPTableOwnerPID struct {
	NumEntries uint32
	Table      [1]mibTCPRowOwnerPID
}

// mibUDPRowOwnerPID mirrors Windows MIB_UDPROW_OWNER_PID (12 bytes).
type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

// mibUDPTableOwnerPID mirrors Windows MIB_UDPTABLE_OWNER_PID.
type mibUDPTableOwnerPID struct {
	NumEntries uint32
	Table      [1]mibUDPRowOwnerPID
}

// queryIPv4TCPTable safely fetches the Windows IPv4 TCP owner-PID table using pooled buffers,
// verifying syscall completion and explicit buffer bounds before slicing with unsafe.Slice.
func queryIPv4TCPTable(tableClass uint32) ([]mibTCPRowOwnerPID, error) {
	bp := tcpTableBufPool.Get().(*[]byte)
	buf := *bp
	defer func() {
		if cap(buf) <= 2<<20 {
			*bp = buf
			tcpTableBufPool.Put(bp)
		}
	}()

	size := uint32(len(buf))
	succeeded := false
	for i := 0; i < 6; i++ {
		if len(buf) < int(unsafe.Sizeof(mibTCPTableOwnerPID{})) {
			buf = make([]byte, 64*1024)
			size = uint32(len(buf))
		}
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(windows.AF_INET),
			uintptr(tableClass),
			0,
		)
		if ret == errInsufficientBuffer {
			need := int(size) + 8192
			if need <= len(buf) {
				need = len(buf) * 2
			}
			buf = make([]byte, need)
			size = uint32(len(buf))
			continue
		}
		if ret != 0 {
			return nil, fmt.Errorf("GetExtendedTcpTable failed (win32 error %d)", ret)
		}
		succeeded = true
		break
	}
	if !succeeded {
		return nil, fmt.Errorf("GetExtendedTcpTable exceeded retries with insufficient buffer")
	}

	headerSize := int(unsafe.Offsetof(mibTCPTableOwnerPID{}.Table))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if len(buf) < headerSize {
		return nil, nil
	}
	tbl := (*mibTCPTableOwnerPID)(unsafe.Pointer(&buf[0]))
	count := int(tbl.NumEntries)
	maxCount := (len(buf) - headerSize) / rowSize
	if count <= 0 || maxCount <= 0 {
		return nil, nil
	}
	if count > maxCount {
		count = maxCount
	}

	rows := unsafe.Slice(&tbl.Table[0], count)
	out := make([]mibTCPRowOwnerPID, count)
	copy(out, rows)
	runtime.KeepAlive(buf)
	return out, nil
}

// queryIPv4UDPTable safely fetches the Windows IPv4 UDP owner-PID table using pooled buffers,
// verifying syscall completion and explicit buffer bounds before slicing with unsafe.Slice.
func queryIPv4UDPTable() ([]mibUDPRowOwnerPID, error) {
	bp := udpTableBufPool.Get().(*[]byte)
	buf := *bp
	defer func() {
		if cap(buf) <= 2<<20 {
			*bp = buf
			udpTableBufPool.Put(bp)
		}
	}()

	size := uint32(len(buf))
	succeeded := false
	for i := 0; i < 6; i++ {
		if len(buf) < int(unsafe.Sizeof(mibUDPTableOwnerPID{})) {
			buf = make([]byte, 32*1024)
			size = uint32(len(buf))
		}
		ret, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(windows.AF_INET),
			uintptr(udpTableOwnerPID),
			0,
		)
		if ret == errInsufficientBuffer {
			need := int(size) + 4096
			if need <= len(buf) {
				need = len(buf) * 2
			}
			buf = make([]byte, need)
			size = uint32(len(buf))
			continue
		}
		if ret != 0 {
			return nil, fmt.Errorf("GetExtendedUdpTable failed (win32 error %d)", ret)
		}
		succeeded = true
		break
	}
	if !succeeded {
		return nil, fmt.Errorf("GetExtendedUdpTable exceeded retries with insufficient buffer")
	}

	headerSize := int(unsafe.Offsetof(mibUDPTableOwnerPID{}.Table))
	rowSize := int(unsafe.Sizeof(mibUDPRowOwnerPID{}))
	if len(buf) < headerSize {
		return nil, nil
	}
	tbl := (*mibUDPTableOwnerPID)(unsafe.Pointer(&buf[0]))
	count := int(tbl.NumEntries)
	maxCount := (len(buf) - headerSize) / rowSize
	if count <= 0 || maxCount <= 0 {
		return nil, nil
	}
	if count > maxCount {
		count = maxCount
	}

	rows := unsafe.Slice(&tbl.Table[0], count)
	out := make([]mibUDPRowOwnerPID, count)
	copy(out, rows)
	runtime.KeepAlive(buf)
	return out, nil
}

// WindowsProcessInspector implements ports.ProcessInspector via official Windows Toolhelp32
// and IP Helper (GetExtendedTcpTable) APIs in pure Go.
type WindowsProcessInspector struct{}

// NewWindowsProcessInspector creates a WindowsProcessInspector instance.
func NewWindowsProcessInspector() *WindowsProcessInspector {
	return &WindowsProcessInspector{}
}

// ListProcesses returns all currently running processes with PID, ParentPID, ExeName, and full ExePath.
func (p *WindowsProcessInspector) ListProcesses() ([]domain.ProcessInfo, error) {
	return listProcesses(true)
}

// ListProcessesFast enumerates running processes via Toolhelp32 without calling OpenProcess per PID.
func (p *WindowsProcessInspector) ListProcessesFast() ([]domain.ProcessInfo, error) {
	return listProcesses(false)
}

func listProcesses(includePaths bool) ([]domain.ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot failed: %w", err)
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, fmt.Errorf("Process32First failed: %w", err)
	}

	out := make([]domain.ProcessInfo, 0, 256)
	for {
		exeName := windows.UTF16ToString(entry.ExeFile[:])
		exePath := ""
		if includePaths {
			exePath = queryProcessImagePath(entry.ProcessID)
		}

		out = append(out, domain.ProcessInfo{
			PID:       entry.ProcessID,
			ParentPID: entry.ParentProcessID,
			ExeName:   exeName,
			ExePath:   exePath,
		})

		if err := windows.Process32Next(snap, &entry); err != nil {
			if err == syscall.ERROR_NO_MORE_FILES {
				break
			}
			break
		}
	}
	return out, nil
}

// ListTCPConnections returns all IPv4 TCP connections owned by processes via GetExtendedTcpTable.
func (p *WindowsProcessInspector) ListTCPConnections() ([]domain.TCPConnectionInfo, error) {
	rows, err := queryIPv4TCPTable(tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}

	out := make([]domain.TCPConnectionInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, domain.TCPConnectionInfo{
			PID:        r.OwningPID,
			LocalIP:    dwordToIPv4(r.LocalAddr).String(),
			LocalPort:  ntohs(r.LocalPort),
			RemoteIP:   dwordToIPv4(r.RemoteAddr).String(),
			RemotePort: ntohs(r.RemotePort),
			State:      r.State,
		})
	}
	return out, nil
}

func queryProcessImagePath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var buf [windows.MAX_PATH * 2]uint16
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil || n == 0 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf[:n]))
}

func dwordToIPv4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{
		byte(v),
		byte(v >> 8),
		byte(v >> 16),
		byte(v >> 24),
	})
}

func ntohs(v uint32) uint16 {
	return uint16((v&0xff)<<8 | (v>>8)&0xff)
}
