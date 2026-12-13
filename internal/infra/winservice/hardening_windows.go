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
)

// serviceSDDL grants SYSTEM and Administrators full control, and lets every Authenticated User
// query / start / stop / interrogate VexelService. This means the one-time Administrator install is
// enough: afterwards a standard (non-admin) Vexel GUI can start, stop and restart the helper service.
const serviceSDDL = "D:" +
	"(A;;CCLCSWRPWPDTLOCRRC;;;SY)" +
	"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
	"(A;;CCLCSWRPWPDTLOCRRC;;;AU)"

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

// configureServiceResilience enforces Automatic start at boot, unlimited auto-restart on any failure
// (crash OR non-zero exit), and the non-admin control DACL. Requires a full-access service handle.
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

	// Restart after 2s, 5s, then every 10s forever; the failure counter resets after 60s of uptime,
	// so the service is always restarted no matter how many times it fails.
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
// installations made by older Vexel versions are upgraded to auto-restart + non-admin control.
func selfConfigureService() error {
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
// once the non-admin DACL is applied).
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

// Only remove timestamped backups that predate this service instance. A later
// update may already be replacing the running binary while a retry is pending.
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

// replaceServiceBinary writes srcExe over VexelService.exe. If the target is locked by a running
// service process, it is renamed aside first (Windows allows renaming a running image), so the new
// binary is picked up on the next service start.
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
	return true, nil
}

// SyncServiceBinary keeps VexelService.exe identical to the running Vexel.exe WITHOUT requiring
// Administrator rights (after the one-time install). If the binary changed, the service is restarted
// when the current user is allowed to; otherwise the new binary takes effect on its next (auto) start.
func (m *Manager) SyncServiceBinary() (updated bool, err error) {
	st := m.Status(context.Background())
	if !st.Installed {
		return false, nil
	}
	srcExe, err := os.Executable()
	if err != nil {
		return false, err
	}
	// Never push a temporary/staged updater copy into the service.
	if strings.HasPrefix(strings.ToLower(srcExe), strings.ToLower(os.TempDir())) {
		return false, nil
	}
	changed, err := replaceServiceBinary(srcExe)
	if err != nil || !changed {
		return false, err
	}
	if st.Running {
		if sErr := stopServiceLimited(); sErr == nil {
			_ = startServiceLimited()
		}
	} else {
		_ = startServiceLimited()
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
	info, err := readIPCInfo()
	if err != nil {
		return ""
	}
	return info.Token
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
