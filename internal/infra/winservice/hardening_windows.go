//go:build windows

package winservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/winnet"
)

// serviceSDDL grants SYSTEM and Administrators full control, and lets Authenticated Users
// query / start / stop / interrogate VexelService (NO SERVICE_CHANGE_CONFIG / WRITE_DAC).
// Because VexelService.exe and its directory are strictly locked to SYSTEM/Administrators
// (serviceDirSDDL), non-admin users can safely start/stop the pre-installed service without
// being able to replace or tamper with the LocalSystem executable or wintun.dll.
const serviceSDDL = "D:" +
	"(A;;CCLCSWRPWPDTLOCRRC;;;SY)" +
	"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
	"(A;;CCLCSWRPWPDTLOCRRC;;;AU)"

// serviceDirSDDL protects C:\ProgramData\Vexel against Local Privilege Escalation (LPE):
// Protected DACL (P), auto-inherited (AI):
//   - SYSTEM (SY): Full Control (FA)
//   - Builtin Administrators (BA): Full Control (FA)
//   - Builtin Users (BU): Read & Execute ONLY (0x1200a9) — NO Write, Modify, Delete, or Rename!
const serviceDirSDDL = "D:PAI" +
	"(A;OICI;FA;;;SY)" +
	"(A;OICI;FA;;;BA)" +
	"(A;OICI;0x1200a9;;;BU)"

var serviceDataDirOverride string

func serviceDataDir() string {
	if serviceDataDirOverride != "" {
		return serviceDataDirOverride
	}
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "Vexel")
}

func serviceLogDir() string {
	return filepath.Join(serviceDataDir(), "logs")
}

// ServiceLogPath returns the full path to the VexelService diagnostic log file.
func ServiceLogPath() string {
	return filepath.Join(serviceLogDir(), "vexel-service.log")
}

func persistedRoutesPath() string {
	return filepath.Join(serviceDataDir(), "service-routes.json")
}

// hardenServiceDirectoryACL strips BUILTIN\Users Modify/Write rights from C:\ProgramData\Vexel
// (and files inside it such as VexelService.exe and wintun.dll) so standard users cannot tamper
// with the LocalSystem service binary.
func hardenServiceDirectoryACL(dir string) error {
	if !winnet.IsCurrentProcessAdmin() {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(serviceDirSDDL)
	if err != nil {
		return fmt.Errorf("invalid serviceDirSDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("extract serviceDirSDDL DACL: %w", err)
	}
	secFlags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, secFlags, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("SetNamedSecurityInfo(%s): %w", dir, err)
	}
	// Also harden critical executables/DLLs directly in case explicit ACEs existed from earlier installs.
	for _, name := range []string{"VexelService.exe", "wintun.dll"} {
		p := filepath.Join(dir, name)
		if _, statErr := os.Stat(p); statErr == nil {
			_ = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, secFlags, nil, nil, dacl, nil)
		}
	}
	return nil
}

// configureServiceResilience enforces Automatic start at boot, unlimited auto-restart on any failure
// (crash OR non-zero exit), and the non-admin start/stop DACL. Requires a full-access service handle.
func configureServiceResilience(s *mgr.Service) error {
	var errs []string

	if cfg, err := s.Config(); err == nil {
		changed := false
		if cfg.StartType != mgr.StartAutomatic {
			cfg.StartType = mgr.StartAutomatic
			changed = true
		}
		if cfg.DelayedAutoStart {
			cfg.DelayedAutoStart = false
			changed = true
		}
		if cfg.ErrorControl != mgr.ErrorNormal {
			cfg.ErrorControl = mgr.ErrorNormal
			changed = true
		}
		if changed {
			if uErr := s.UpdateConfig(cfg); uErr != nil {
				errs = append(errs, "config: "+uErr.Error())
			}
		}
	}

	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 60); err != nil {
		errs = append(errs, "recovery: "+err.Error())
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		errs = append(errs, "recovery-noncrash: "+err.Error())
	}

	if sd, err := windows.SecurityDescriptorFromString(serviceSDDL); err == nil {
		if dacl, _, dErr := sd.DACL(); dErr == nil {
			if sErr := windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); sErr != nil {
				errs = append(errs, "dacl: "+sErr.Error())
			}
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// selfConfigureService is run by the service itself (as LocalSystem) on every start, so even
// installations made by older Vexel versions immediately lock down C:\ProgramData\Vexel ACLs
// and enforce auto-restart + non-admin start/stop control.
func selfConfigureService() error {
	_ = hardenServiceDirectoryACL(serviceDataDir())

	scm, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return configureServiceResilience(s)
}

// openServiceLimited opens VexelService with only the requested rights (works for standard users
// once the non-admin start/stop DACL is applied).
func openServiceLimited(access uint32) (*mgr.Mgr, *mgr.Service, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, err
	}
	m := &mgr.Mgr{Handle: h}
	namePtr, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	sh, err := windows.OpenService(h, namePtr, access)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	return m, &mgr.Service{Name: ServiceName, Handle: sh}, nil
}

func startServiceLimited() error {
	m, s, err := openServiceLimited(windows.SERVICE_START | windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	defer func() { _ = s.Close() }()
	if q, qErr := s.Query(); qErr == nil && q.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitForServiceState(s, svc.Running, 10*time.Second)
}

func stopServiceLimited() error {
	m, s, err := openServiceLimited(windows.SERVICE_STOP | windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	defer func() { _ = s.Close() }()
	if q, qErr := s.Query(); qErr == nil && q.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	return waitForServiceState(s, svc.Stopped, 10*time.Second)
}

func isAccessDenied(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

func fileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

const oldServicePrefix = "VexelService.old-"

// Only remove timestamped backups that predate this service instance.
func cleanupOldServiceBinaries(dir string, startedAt time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasPrefix(name, oldServicePrefix) || !strings.HasSuffix(name, ".exe") {
			continue
		}
		stamp := strings.TrimSuffix(strings.TrimPrefix(name, oldServicePrefix), ".exe")
		ns, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil || len(stamp) != 19 || stamp[0] < '1' || ns >= startedAt.UnixNano() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// replaceServiceBinary writes srcExe over VexelService.exe (Administrator-only).
func replaceServiceBinary(srcExe string) (bool, error) {
	dst := serviceExePath()
	if strings.EqualFold(srcExe, dst) {
		return false, nil
	}
	srcHash, err := fileSHA256(srcExe)
	if err != nil {
		return false, err
	}
	if dstHash, dErr := fileSHA256(dst); dErr == nil && bytes.Equal(srcHash, dstHash) {
		return false, nil
	}
	data, err := os.ReadFile(srcExe)
	if err != nil {
		return false, err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		aside := filepath.Join(serviceDataDir(), fmt.Sprintf("%s%d.exe", oldServicePrefix, time.Now().UnixNano()))
		if rErr := os.Rename(dst, aside); rErr != nil {
			_ = os.Remove(tmp)
			return false, fmt.Errorf("service binary is locked: %w", rErr)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Rename(aside, dst)
			_ = os.Remove(tmp)
			return false, err
		}
	}
	_ = hardenServiceDirectoryACL(serviceDataDir())
	return true, nil
}

// SyncServiceBinary updates VexelService.exe ONLY when running with Administrator rights.
// Non-admin processes are intentionally prevented from modifying the LocalSystem binary to eliminate LPE.
func (m *Manager) SyncServiceBinary() (updated bool, err error) {
	if !winnet.IsCurrentProcessAdmin() {
		return false, nil
	}
	st := m.Status(context.Background())
	if !st.Installed {
		return false, nil
	}
	srcExe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if strings.HasPrefix(strings.ToLower(srcExe), strings.ToLower(os.TempDir())) {
		return false, nil
	}
	changed, err := replaceServiceBinary(srcExe)
	if err != nil || !changed {
		return false, err
	}
	if st.Running {
		if sErr := StopSelfDirect(); sErr == nil {
			_ = StartSelfDirect()
		}
	} else {
		_ = StartSelfDirect()
	}
	return true, nil
}

// EnsureRunning starts VexelService if it is installed but stopped (no UAC prompt).
func (m *Manager) EnsureRunning() {
	st := m.Status(context.Background())
	if st.Installed && !st.Running && st.State == "stopped" {
		_ = startServiceLimited()
	}
}

// InstanceID returns an identifier that changes every time the service process (re)starts.
func (m *Manager) InstanceID() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var resp pingResp
	if err := m.doIPC(ctx, "GET", "/ping", nil, &resp); err != nil {
		return ""
	}
	return resp.InstanceID
}

func savePersistedRoutes(routes map[string]domain.SessionRoute) {
	list := make([]domain.SessionRoute, 0, len(routes))
	for _, r := range routes {
		list = append(list, r)
	}
	if len(list) == 0 {
		_ = os.Remove(persistedRoutesPath())
		return
	}
	if raw, err := json.Marshal(list); err == nil {
		_ = os.WriteFile(persistedRoutesPath(), raw, 0o600)
	}
}

func loadPersistedRoutes() []domain.SessionRoute {
	raw, err := os.ReadFile(persistedRoutesPath())
	if err != nil {
		return nil
	}
	var list []domain.SessionRoute
	_ = json.Unmarshal(raw, &list)
	return list
}
