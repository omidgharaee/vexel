//go:build windows

package winnet

import (
	"os"
	"testing"
	"unsafe"
)

func TestTCPTableStructLayout(t *testing.T) {
	if got := unsafe.Sizeof(mibTCPRowOwnerPID{}); got != 24 {
		t.Fatalf("sizeof(mibTCPRowOwnerPID) = %d, want 24", got)
	}
	var tbl mibTCPTableOwnerPID
	if off := unsafe.Offsetof(tbl.Table); off != 4 {
		t.Fatalf("offsetof(mibTCPTableOwnerPID.Table) = %d, want 4", off)
	}
}

func TestReadOnlyProcessAndTCPInspector(t *testing.T) {
	insp := NewWindowsProcessInspector()

	procs, err := insp.ListProcesses()
	if err != nil {
		t.Fatalf("ListProcesses failed: %v", err)
	}
	if len(procs) == 0 {
		t.Fatal("expected running processes on Windows")
	}

	myPID := uint32(os.Getpid())
	foundSelf := false
	for _, p := range procs {
		if p.PID == myPID {
			foundSelf = true
			t.Logf("Found self process: pid=%d ppid=%d name=%q path=%q", p.PID, p.ParentPID, p.ExeName, p.ExePath)
			break
		}
	}
	if !foundSelf {
		t.Fatalf("expected to find own PID %d in process snapshot", myPID)
	}

	conns, err := insp.ListTCPConnections()
	if err != nil {
		t.Fatalf("ListTCPConnections failed: %v", err)
	}
	t.Logf("Discovered %d live IPv4 TCP sockets across %d processes", len(conns), len(procs))
}
