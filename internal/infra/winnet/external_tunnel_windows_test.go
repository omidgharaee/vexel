//go:build windows

package winnet

import (
	"testing"

	"tunnelrouter/internal/domain"
)

type fakeExternalProcInspector struct {
	procs []domain.ProcessInfo
	conns []domain.TCPConnectionInfo
}

func (f *fakeExternalProcInspector) ListProcesses() ([]domain.ProcessInfo, error) {
	return f.procs, nil
}
func (f *fakeExternalProcInspector) ListTCPConnections() ([]domain.TCPConnectionInfo, error) {
	return f.conns, nil
}

func TestDetectExternalIdentifiesHappAndSkipsVexel(t *testing.T) {
	insp := &fakeExternalProcInspector{
		procs: []domain.ProcessInfo{
			{PID: 100, ExeName: "Vexel.exe"},
			{PID: 200, ExeName: "happ.exe"},
			{PID: 201, ExeName: "happd.exe"},
		},
	}
	ctrl := NewWindowsExternalTunnelController(nil, insp)

	// 1. Vexel's own TUN adapter must NOT be reported as an external VPN.
	vexelOnly := []domain.NetworkAdapter{
		{Index: 10, Name: "Vexel-VPN", Description: "Wintun Userspace Tunnel", Kind: domain.AdapterKindTunnel, IsUp: true},
		{Index: 11, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true},
	}
	if ext := ctrl.DetectExternal(vexelOnly, true, "Vexel-VPN", false, "127.0.0.1:10908"); ext != nil && ext.AdapterName != "" {
		t.Fatalf("expected Vexel-VPN not to be classified as external adapter, got %+v", ext)
	}

	// 2. External Happ TUN adapter must be identified as Happ with matched processes.
	withHapp := []domain.NetworkAdapter{
		{Index: 15, Name: "happ-xray", Description: "Wintun Userspace Tunnel", Kind: domain.AdapterKindTunnel, IsUp: true},
		{Index: 11, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true},
	}
	ext := ctrl.DetectExternal(withHapp, false, "", false, "127.0.0.1:10908")
	if ext == nil || !ext.Active {
		t.Fatalf("expected external Happ tunnel to be detected, got nil")
	}
	if ext.AppName != "Happ" || ext.AdapterName != "happ-xray" {
		t.Fatalf("expected AppName=Happ AdapterName=happ-xray, got %+v", ext)
	}
	if len(ext.ProcessNames) == 0 {
		t.Fatalf("expected matched Happ process names, got empty")
	}

	// 3. Safety allowlist must never allow Vexel or general OS binaries.
	if isAllowedExternalVPNExe("Vexel.exe") || isAllowedExternalVPNExe("VexelService.exe") || isAllowedExternalVPNExe("explorer.exe") {
		t.Fatalf("safety allowlist unexpectedly permitted non-external-VPN executable")
	}
	if !isAllowedExternalVPNExe("happd.exe") || !isAllowedExternalVPNExe("happ.exe") {
		t.Fatalf("expected happd.exe and happ.exe to be recognized external VPN executables")
	}
}
