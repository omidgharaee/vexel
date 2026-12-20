//go:build windows

package winservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/crashlog"
	"tunnelrouter/internal/infra/winnet"
	"tunnelrouter/internal/infra/xraycore"
)

const (
	ServiceName        = "VexelService"
	ServiceDisplayName = "Vexel Network Helper Service"
	ServiceDescription = "Runs Vexel Wintun VPN adapter and system routing so the GUI can operate without Administrator prompts."
	ServiceVersion     = "3.0"

	seeMaskNoCloseProcess = 0x00000040
	ipcHeaderName         = "X-Vexel-IPC"
	ipcHeaderValue        = "1"
)

var (
	shell32DLL          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = shell32DLL.NewProc("ShellExecuteExW")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     windows.Handle
}

type pingResp struct {
	OK         bool   `json:"ok"`
	PID        int    `json:"pid"`
	Version    string `json:"version"`
	InstanceID string `json:"instanceId"`
}

// Manager implements ports.HelperServiceManager for Windows using authenticated Named Pipe IPC.
type Manager struct {
	pipeName string
	client   *http.Client
}

func newNamedPipeIPCTransport(pipeName string) *http.Transport {
	return &http.Transport{
		Proxy: nil, // Strict local Named Pipe IPC; never consult HTTP_PROXY/ALL_PROXY.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialNamedPipe(ctx, pipeName)
		},
		MaxIdleConns:    8,
		IdleConnTimeout: 30 * time.Second,
	}
}

// NewManager creates a HelperServiceManager client/controller.
func NewManager() *Manager {
	return newManagerForPipe(defaultPipeName)
}

func newManagerForPipe(pipeName string) *Manager {
	if pipeName == "" {
		pipeName = defaultPipeName
	}
	return &Manager{
		pipeName: pipeName,
		client: &http.Client{
			Timeout:   12 * time.Second,
			Transport: newNamedPipeIPCTransport(pipeName),
		},
	}
}

func serviceExePath() string {
	return filepath.Join(serviceDataDir(), "VexelService.exe")
}

func legacyIPCFilePath() string {
	return filepath.Join(serviceDataDir(), "service-ipc.json")
}

// Status queries Windows SCM (read-only access works for standard users too)
// and verifies local Named Pipe IPC availability when running.
func (m *Manager) Status(ctx context.Context) domain.ServiceStatus {
	st := domain.ServiceStatus{
		Installed: false,
		Running:   false,
		State:     "not_installed",
	}

	scm, err := mgrConnectReadOnly()
	if err != nil {
		return st
	}
	defer func() { _ = scm.Disconnect() }()

	s, err := openServiceReadOnly(scm, ServiceName)
	if err != nil {
		return st
	}
	defer func() { _ = s.Close() }()

	st.Installed = true
	q, err := s.Query()
	if err != nil {
		st.State = "stopped"
		return st
	}

	switch q.State {
	case svc.Running:
		st.Running = true
		st.State = "running"
		pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		var pr pingResp
		if m.doIPC(pCtx, http.MethodGet, "/ping", nil, &pr) == nil && pr.OK {
			st.Version = pr.Version
		}
		cancel()
	case svc.StartPending:
		st.State = "starting"
	case svc.StopPending:
		st.State = "stopping"
	default:
		st.State = "stopped"
	}
	return st
}

func mgrConnectReadOnly() (*mgr.Mgr, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	return &mgr.Mgr{Handle: h}, nil
}

func openServiceReadOnly(m *mgr.Mgr, name string) (*mgr.Service, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.Handle, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

// Install installs and starts VexelService, requesting UAC elevation once if not Admin.
func (m *Manager) Install(ctx context.Context) error {
	return installService(winnet.IsCurrentProcessAdmin(), InstallSelfDirect, runElevatedHelper)
}

func installService(admin bool, direct func() error, elevate func(string) error) error {
	if admin {
		return direct()
	}
	// Only the one-shot helper is elevated. Never pass GUI arguments or a
	// configuration path to the administrator's process.
	return elevate("--install-service")
}

// Uninstall stops and removes VexelService, requesting UAC elevation once if not Admin.
func (m *Manager) Uninstall(ctx context.Context) error {
	if winnet.IsCurrentProcessAdmin() {
		return UninstallSelfDirect()
	}
	return runElevatedHelper("--uninstall-service")
}

// Start starts the installed VexelService (no UAC prompt once the non-admin start/stop DACL is applied).
func (m *Manager) Start(ctx context.Context) error {
	if winnet.IsCurrentProcessAdmin() {
		return StartSelfDirect()
	}
	if err := startServiceLimited(); err == nil || !isAccessDenied(err) {
		return err
	}
	return runElevatedHelper("--start-service")
}

// Stop stops the installed VexelService (no UAC prompt once the non-admin start/stop DACL is applied).
func (m *Manager) Stop(ctx context.Context) error {
	if winnet.IsCurrentProcessAdmin() {
		return StopSelfDirect()
	}
	if err := stopServiceLimited(); err == nil || !isAccessDenied(err) {
		return err
	}
	return runElevatedHelper("--stop-service")
}

// Restart restarts the running service. Updating VexelService.exe itself requires Admin rights
// (via UAC --restart-service) to prevent unprivileged LocalSystem binary tampering.
func (m *Manager) Restart(ctx context.Context) error {
	if winnet.IsCurrentProcessAdmin() {
		return RestartSelfDirect()
	}
	// If running binary differs from VexelService.exe, elevate once so Admin replaces the binary safely.
	if srcExe, err := os.Executable(); err == nil {
		srcH, err1 := fileSHA256(srcExe)
		dstH, err2 := fileSHA256(serviceExePath())
		if err1 == nil && (err2 != nil || !bytes.Equal(srcH, dstH)) {
			return runElevatedHelper("--restart-service")
		}
	}
	if err := stopServiceLimited(); err != nil {
		if isAccessDenied(err) {
			return runElevatedHelper("--restart-service")
		}
		return err
	}
	time.Sleep(250 * time.Millisecond)
	return startServiceLimited()
}

// IsHelperAvailable returns true if the helper service is running and responds to Named Pipe IPC ping.
func (m *Manager) IsHelperAvailable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var pr pingResp
	return m.doIPC(ctx, http.MethodGet, "/ping", nil, &pr) == nil && pr.OK
}

type tunStartReq struct {
	Mode          domain.CoreMode            `json:"mode"`
	Config        domain.ProxyConfig         `json:"config"`
	DirectAdapter *domain.NetworkAdapter     `json:"directAdapter,omitempty"`
	Rules         []domain.Rule              `json:"rules"`
	AppRules      []domain.AppRule           `json:"appRules,omitempty"`
	BypassLocal   bool                       `json:"bypassLocal"`
	BlockIPv6     bool                       `json:"blockIpv6"`
	AD            domain.ActiveDirectoryInfo `json:"ad"`
}

type tunStartResp struct {
	TunInterface string `json:"tunInterface"`
	Error        string `json:"error,omitempty"`
}

type tunHotSwapReq struct {
	Config      domain.ProxyConfig `json:"config"`
	DirectIface string             `json:"directIface"`
}

// StartStandaloneTUN delegates Wintun TUN startup to the running LocalSystem VexelService.
func (m *Manager) StartStandaloneTUN(
	ctx context.Context,
	mode domain.CoreMode,
	cfg domain.ProxyConfig,
	directAdapter *domain.NetworkAdapter,
	rules []domain.Rule,
	appRules []domain.AppRule,
	bypassLocal bool,
	blockIPv6 bool,
	ad domain.ActiveDirectoryInfo,
) (string, error) {
	var out tunStartResp
	if err := m.doIPC(ctx, http.MethodPost, "/tun/start", tunStartReq{
		Mode:          mode,
		Config:        cfg,
		DirectAdapter: directAdapter,
		Rules:         rules,
		AppRules:      appRules,
		BypassLocal:   bypassLocal,
		BlockIPv6:     blockIPv6,
		AD:            ad,
	}, &out); err != nil {
		return "", err
	}
	return out.TunInterface, nil
}

// GetTUNStats reads live TUN byte/connection counters from the running VexelService.
func (m *Manager) GetTUNStats(ctx context.Context) (domain.TUNStats, error) {
	var out domain.TUNStats
	if err := m.doIPC(ctx, http.MethodGet, "/tun/stats", nil, &out); err != nil {
		return domain.TUNStats{}, err
	}
	return out, nil
}

// HotSwapStandaloneConfig delegates hot-swapping the active TUN outbound to VexelService.
func (m *Manager) HotSwapStandaloneConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string) error {
	return m.doIPC(ctx, http.MethodPost, "/tun/hotswap", tunHotSwapReq{
		Config:      cfg,
		DirectIface: directIface,
	}, nil)
}

// StopStandaloneTUN delegates stopping the Wintun TUN adapter to VexelService.
func (m *Manager) StopStandaloneTUN(ctx context.Context) error {
	return m.doIPC(ctx, http.MethodPost, "/tun/stop", struct{}{}, nil)
}

type killSwitchReq struct {
	Enabled       bool                       `json:"enabled"`
	DirectAdapter *domain.NetworkAdapter     `json:"directAdapter,omitempty"`
	ServerHost    string                     `json:"serverHost,omitempty"`
	Rules         []domain.Rule              `json:"rules,omitempty"`
	BypassLocal   bool                       `json:"bypassLocal"`
	AD            domain.ActiveDirectoryInfo `json:"ad"`
}

// SetKillSwitch delegates toggling the Kill-Switch to VexelService.
func (m *Manager) SetKillSwitch(
	ctx context.Context,
	enabled bool,
	directAdapter *domain.NetworkAdapter,
	serverHost string,
	rules []domain.Rule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) error {
	return m.doIPC(ctx, http.MethodPost, "/tun/killswitch", killSwitchReq{
		Enabled:       enabled,
		DirectAdapter: directAdapter,
		ServerHost:    serverHost,
		Rules:         rules,
		BypassLocal:   bypassLocal,
		AD:            ad,
	}, nil)
}

type transparentSyncReq struct {
	Routes        []domain.SessionRoute `json:"routes"`
	ADDomain      string                `json:"adDomain,omitempty"`
	ADDNS         []string              `json:"adDns,omitempty"`
	DirectDomains []string              `json:"directDomains,omitempty"`
	DirectDNS     []string              `json:"directDns,omitempty"`
}

type transparentSyncResp struct {
	InstalledRoutes  []domain.SessionRoute `json:"installedRoutes"`
	ActiveNamespaces []string              `json:"activeNamespaces,omitempty"`
	Warnings         []string              `json:"warnings,omitempty"`
}

// SyncTransparent delegates Windows IPv4 session route injection and NRPT DNS rules to VexelService.
func (m *Manager) SyncTransparent(
	ctx context.Context,
	routes []domain.SessionRoute,
	adDomain string,
	adDNS []string,
	directDomains []string,
	directDNS []string,
) ([]domain.SessionRoute, []string, []string, error) {
	var out transparentSyncResp
	if err := m.doIPC(ctx, http.MethodPost, "/transparent/sync", transparentSyncReq{
		Routes:        routes,
		ADDomain:      adDomain,
		ADDNS:         adDNS,
		DirectDomains: directDomains,
		DirectDNS:     directDNS,
	}, &out); err != nil {
		return nil, nil, nil, err
	}
	return out.InstalledRoutes, out.ActiveNamespaces, out.Warnings, nil
}

// RevertTransparent removes all Windows session routes and temporary NRPT rules applied by VexelService.
func (m *Manager) RevertTransparent(ctx context.Context) error {
	return m.doIPC(ctx, http.MethodPost, "/transparent/revert", struct{}{}, nil)
}

// DisconnectExternalTunnel delegates disconnecting an elevated external VPN adapter/service/core to VexelService.
func (m *Manager) DisconnectExternalTunnel(ctx context.Context, info domain.ExternalTunnelInfo) error {
	return m.doIPC(ctx, http.MethodPost, "/external/disconnect", info, nil)
}

func (m *Manager) doIPC(ctx context.Context, method, path string, body any, out any) error {
	var payload []byte
	var reqBody io.Reader
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://vexel.pipe"+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set(ipcHeaderName, ipcHeaderValue)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := m.client
	if len(payload) > 128<<10 {
		client = &http.Client{
			Timeout:   2 * time.Minute,
			Transport: m.client.Transport,
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("helper service request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	limit := int64(2 << 20)
	if path == "/transparent/sync" {
		limit = 64 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errBody) == nil && errBody.Error != "" {
			return errors.New(errBody.Error)
		}
		return fmt.Errorf("helper service returned HTTP %d", resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func runElevatedHelper(arg string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verbPtr, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exe)
	paramPtr, _ := windows.UTF16PtrFromString(arg)
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exe))

	sei := shellExecuteInfo{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: paramPtr,
		lpDirectory:  dirPtr,
		nShow:        0, // SW_HIDE
	}
	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	runtime.KeepAlive(verbPtr)
	runtime.KeepAlive(filePtr)
	runtime.KeepAlive(paramPtr)
	runtime.KeepAlive(dirPtr)
	runtime.KeepAlive(&sei)
	if r == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return fmt.Errorf("UAC elevation cancelled or failed: %w", callErr)
		}
		return errors.New("UAC elevation cancelled or failed")
	}
	if sei.hProcess == 0 {
		return fmt.Errorf("cannot verify elevated service operation (%s)", arg)
	}
	defer windows.CloseHandle(sei.hProcess)
	waitRes, err := windows.WaitForSingleObject(sei.hProcess, 30000)
	if err != nil {
		return fmt.Errorf("wait for service operation (%s): %w", arg, err)
	}
	if waitRes == uint32(windows.WAIT_TIMEOUT) {
		return fmt.Errorf("elevated service operation (%s) timed out after 30s", arg)
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(sei.hProcess, &exitCode); err != nil {
		return fmt.Errorf("read service operation result (%s): %w", arg, err)
	}
	if exitCode != 0 {
		return fmt.Errorf("service operation (%s) failed with exit code %d", arg, exitCode)
	}
	return nil
}

// InstallSelfDirect copies the current binary to ProgramData\Vexel\VexelService.exe,
// locks C:\ProgramData\Vexel ACLs strictly to SYSTEM/Administrators (eliminating LPE),
// registers VexelService in Windows SCM with Automatic start, and starts it.
func InstallSelfDirect() error {
	if err := os.MkdirAll(serviceDataDir(), 0o755); err != nil {
		return err
	}
	if err := hardenServiceDirectoryACL(serviceDataDir()); err != nil {
		log.Printf("warning: failed to harden service directory ACL: %v", err)
	}
	_ = os.Remove(legacyIPCFilePath())

	srcExe, err := os.Executable()
	if err != nil {
		return err
	}
	dstExe := serviceExePath()

	_ = StopSelfDirect()

	if !strings.EqualFold(srcExe, dstExe) {
		if _, err := replaceServiceBinary(srcExe); err != nil {
			return fmt.Errorf("failed to copy service binary: %w", err)
		}
	}
	_ = os.MkdirAll(serviceLogDir(), 0o755)
	_ = hardenServiceDirectoryACL(serviceDataDir())

	scm, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to Service Control Manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()

	s, err := scm.OpenService(ServiceName)
	if err == nil {
		if cfg, cErr := s.Config(); cErr == nil {
			cfg.BinaryPathName = fmt.Sprintf(`"%s" --service`, dstExe)
			cfg.DisplayName = ServiceDisplayName
			cfg.Description = ServiceDescription
			cfg.StartType = mgr.StartAutomatic
			cfg.ServiceStartName = "LocalSystem"
			if uErr := s.UpdateConfig(cfg); uErr != nil {
				_ = s.Close()
				return fmt.Errorf("failed to update service: %w", uErr)
			}
		}
	} else {
		s, err = scm.CreateService(ServiceName, dstExe, mgr.Config{
			DisplayName: ServiceDisplayName,
			Description: ServiceDescription,
			StartType:   mgr.StartAutomatic,
		}, "--service")
		if err != nil {
			return fmt.Errorf("failed to create service: %w", err)
		}
	}
	defer func() { _ = s.Close() }()

	if err := configureServiceResilience(s); err != nil {
		return fmt.Errorf("service installed but failed to configure auto-recovery: %w", err)
	}

	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("service installed but failed to start: %w", err)
	}
	return waitForServiceState(s, svc.Running, 10*time.Second)
}

// UninstallSelfDirect stops and deletes VexelService and cleans up service files and stale network rules.
func UninstallSelfDirect() error {
	scm, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = scm.Disconnect() }()

	s, err := scm.OpenService(ServiceName)
	if err == nil {
		_, _ = s.Control(svc.Stop)
		_ = waitForServiceState(s, svc.Stopped, 8*time.Second)
		delErr := s.Delete()
		_ = s.Close()
		if delErr != nil {
			return delErr
		}
	}

	// Ensure no orphaned Kill-Switch, NRPT, or session routes remain even if service wasn't running cleanly.
	tmpH := &serviceHandler{
		engine:     xraycore.NewEngine(),
		routeTable: winnet.NewWindowsSessionRouteTable(),
	}
	tmpH.cleanupStaleState()
	_ = tmpH.engine.Close()

	_ = os.Remove(legacyIPCFilePath())
	_ = os.Remove(serviceExePath())
	_ = os.Remove(filepath.Join(serviceDataDir(), "wintun.dll"))
	return nil
}

// StartSelfDirect starts the already-installed VexelService.
func StartSelfDirect() error {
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

	q, err := s.Query()
	if err == nil && q.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil {
		return err
	}
	return waitForServiceState(s, svc.Running, 8*time.Second)
}

// StopSelfDirect stops VexelService if running.
func StopSelfDirect() error {
	scm, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = scm.Disconnect() }()

	s, err := scm.OpenService(ServiceName)
	if err != nil {
		return nil
	}
	defer func() { _ = s.Close() }()

	q, err := s.Query()
	if err == nil && q.State == svc.Stopped {
		return nil
	}
	_, _ = s.Control(svc.Stop)
	return waitForServiceState(s, svc.Stopped, 8*time.Second)
}

// RestartSelfDirect stops VexelService, refreshes VexelService.exe from the current binary if needed, and starts it.
func RestartSelfDirect() error {
	if err := StopSelfDirect(); err != nil {
		return err
	}
	time.Sleep(250 * time.Millisecond)
	if srcExe, err := os.Executable(); err == nil {
		_, _ = replaceServiceBinary(srcExe)
	}
	return StartSelfDirect()
}

func waitForServiceState(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		q, err := s.Query()
		if err == nil && q.State == want {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s waiting for %s to reach state %d", timeout, ServiceName, want)
}

// RunService executes the Windows Service control loop and local authenticated Named Pipe IPC server.
func RunService() error {
	crashlog.Init(serviceLogDir(), "vexel-service.log", "VexelService", ServiceVersion+" / app "+domain.AppVersion)
	return svc.Run(ServiceName, &serviceHandler{})
}

type serviceHandler struct {
	engine          *xraycore.Engine
	routeMu         sync.Mutex
	routeTable      *winnet.WindowsSessionRouteTable
	sessionDNS      *winnet.WindowsSessionNRPT
	installedRoutes map[string]domain.SessionRoute
}

func (h *serviceHandler) revertTransparentLocked() {
	if h.sessionDNS != nil {
		_ = h.sessionDNS.Revert()
	}
	if h.routeTable != nil {
		for key, sr := range h.installedRoutes {
			_ = h.routeTable.DeleteIPv4Route(sr)
			delete(h.installedRoutes, key)
		}
	}
	savePersistedRoutes(h.installedRoutes)
}

// cleanupStaleState removes leftovers of a previous service instance that crashed or was killed:
// Kill-Switch firewall rule, ALL Vexel NRPT DNS rules (including Vexel-TUN-DNS), and Windows session routes.
func (h *serviceHandler) cleanupStaleState() {
	defer crashlog.Recover("service-cleanup")
	if h.engine != nil {
		_ = h.engine.SetKillSwitch(context.Background(), false, nil, "", nil, false, domain.ActiveDirectoryInfo{})
	}
	_ = winnet.RemoveAllVexelNRPTRules()
	if h.routeTable != nil {
		for _, sr := range loadPersistedRoutes() {
			_ = h.routeTable.DeleteIPv4Route(sr)
		}
	}
	_ = os.Remove(persistedRoutesPath())
	_ = os.Remove(legacyIPCFilePath())
}

// Execute wraps the real service loop so that even a panic on the control goroutine is logged and
// reported to SCM as a failure, which triggers the configured automatic restart.
func (h *serviceHandler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, code uint32) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("FATAL PANIC in service Execute: %v\n%s", rec, debug.Stack())
			ssec, code = false, 1
		}
	}()
	return h.execute(args, r, changes)
}

func (h *serviceHandler) buildIPCMux(instanceID string) http.Handler {
	mux := http.NewServeMux()
	guard := func(maxBytes int64, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			if req.Header.Get(ipcHeaderName) != ipcHeaderValue {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if maxBytes > 0 && req.Body != nil {
				req.Body = http.MaxBytesReader(w, req.Body, maxBytes)
			}
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("PANIC in IPC %s: %v\n%s", req.URL.Path, rec, debug.Stack())
					writeJSONErr(w, http.StatusInternalServerError, fmt.Sprintf("helper service panic: %v", rec))
				}
			}()
			next(w, req)
		}
	}

	mux.HandleFunc("GET /ping", guard(0, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pingResp{
			OK:         true,
			PID:        os.Getpid(),
			Version:    ServiceVersion,
			InstanceID: instanceID,
		})
	}))

	mux.HandleFunc("POST /tun/start", guard(8<<20, func(w http.ResponseWriter, req *http.Request) {
		var body tunStartReq
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		iface, err := h.engine.StartStandalone(req.Context(), body.Mode, body.Config, body.DirectAdapter, body.Rules, body.AppRules, body.BypassLocal, body.BlockIPv6, body.AD)
		if err != nil {
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tunStartResp{TunInterface: iface})
	}))

	mux.HandleFunc("POST /tun/hotswap", guard(2<<20, func(w http.ResponseWriter, req *http.Request) {
		var body tunHotSwapReq
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := h.engine.HotSwapStandaloneConfig(req.Context(), body.Config, body.DirectIface); err != nil {
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	mux.HandleFunc("POST /tun/stop", guard(1<<20, func(w http.ResponseWriter, req *http.Request) {
		if err := h.engine.StopStandalone(req.Context()); err != nil {
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	mux.HandleFunc("GET /tun/stats", guard(0, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h.engine.TUNStats())
	}))

	mux.HandleFunc("POST /tun/killswitch", guard(8<<20, func(w http.ResponseWriter, req *http.Request) {
		var body killSwitchReq
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := h.engine.SetKillSwitch(req.Context(), body.Enabled, body.DirectAdapter, body.ServerHost, body.Rules, body.BypassLocal, body.AD); err != nil {
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	mux.HandleFunc("POST /transparent/sync", guard(64<<20, func(w http.ResponseWriter, req *http.Request) {
		var body transparentSyncReq
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		h.routeMu.Lock()
		defer h.routeMu.Unlock()

		var warnings []string
		if h.sessionDNS != nil {
			if body.ADDomain != "" && len(body.ADDNS) > 0 {
				if err := h.sessionDNS.ApplyADDomain(body.ADDomain, body.ADDNS); err != nil {
					warnings = append(warnings, fmt.Sprintf("NRPT AD (%s): %v", body.ADDomain, err))
				}
			} else {
				_ = h.sessionDNS.ApplyADDomain("", nil)
			}
			if len(body.DirectDomains) > 0 && len(body.DirectDNS) > 0 {
				if err := h.sessionDNS.ApplyDirectDomains(body.DirectDomains, body.DirectDNS); err != nil {
					warnings = append(warnings, fmt.Sprintf("NRPT DNS: %v", err))
				}
			} else {
				_ = h.sessionDNS.ApplyDirectDomains(nil, nil)
			}
		}

		desired := make(map[string]domain.SessionRoute, len(body.Routes))
		for _, sr := range body.Routes {
			desired[sr.Key()] = sr
		}
		for key, old := range h.installedRoutes {
			if next, keep := desired[key]; !keep || next.InterfaceIndex != old.InterfaceIndex {
				if err := h.routeTable.DeleteIPv4Route(old); err != nil {
					warnings = append(warnings, fmt.Sprintf("delete route %s: %v", old.Destination, err))
				} else {
					delete(h.installedRoutes, key)
				}
			}
		}
		for key, sr := range desired {
			if h.installedRoutes[key] == sr {
				continue
			}
			if err := h.routeTable.AddIPv4Route(sr); err != nil {
				warnings = append(warnings, fmt.Sprintf("add route %s: %v", sr.Destination, err))
				continue
			}
			h.installedRoutes[key] = sr
		}
		savePersistedRoutes(h.installedRoutes)

		installed := make([]domain.SessionRoute, 0, len(h.installedRoutes))
		for _, sr := range h.installedRoutes {
			installed = append(installed, sr)
		}
		var activeNS []string
		if h.sessionDNS != nil {
			activeNS = h.sessionDNS.ActiveNamespaces()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(transparentSyncResp{
			InstalledRoutes:  installed,
			ActiveNamespaces: activeNS,
			Warnings:         warnings,
		})
	}))

	mux.HandleFunc("POST /transparent/revert", guard(1<<20, func(w http.ResponseWriter, _ *http.Request) {
		h.routeMu.Lock()
		h.revertTransparentLocked()
		h.routeMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))

	mux.HandleFunc("POST /external/disconnect", guard(1<<20, func(w http.ResponseWriter, req *http.Request) {
		var body domain.ExternalTunnelInfo
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		ctrl := winnet.NewWindowsExternalTunnelController(
			winnet.NewWindowsAdapterDiscovery(),
			winnet.NewWindowsProcessInspector(),
		)
		if err := ctrl.DisconnectExternal(req.Context(), body); err != nil {
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	return mux
}

func (h *serviceHandler) execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	startedAt := time.Now()
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	if err := selfConfigureService(); err != nil {
		log.Printf("service self-configuration warning: %v", err)
	}

	h.engine = xraycore.NewEngine()
	h.routeTable = winnet.NewWindowsSessionRouteTable()
	h.sessionDNS = winnet.NewWindowsSessionNRPT()
	h.installedRoutes = make(map[string]domain.SessionRoute)
	h.cleanupStaleState()

	var ln *pipeListener
	var err error
	for attempt := 0; attempt < 20; attempt++ {
		if ln, err = listenNamedPipe(defaultPipeName, verifyAuthorizedVexelClient); err == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err != nil {
		log.Printf("service Named Pipe IPC listen failed: %v", err)
		changes <- svc.Status{State: svc.Stopped}
		return false, 1
	}

	idBytes := make([]byte, 16)
	_, _ = rand.Read(idBytes)
	instanceID := hex.EncodeToString(idBytes)

	srv := &http.Server{
		Handler:           h.buildIPCMux(instanceID),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	cleanup := time.After(time.Second)
	retries := 2
loop:
	for {
		select {
		case <-cleanup:
			cleanup = nil
			if err := cleanupOldServiceBinaries(serviceDataDir(), startedAt); err != nil {
				if retries > 0 {
					retries--
					cleanup = time.After(5 * time.Second)
				} else {
					log.Printf("old service binary cleanup deferred until next startup: %v", err)
				}
			}
		case c, ok := <-r:
			if !ok {
				break loop
			}
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				break loop
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	_ = srv.Shutdown(ctx)
	cancel()
	if h.engine != nil {
		_ = h.engine.Close()
	}
	h.routeMu.Lock()
	h.revertTransparentLocked()
	h.routeMu.Unlock()
	changes <- svc.Status{State: svc.Stopped}
	return false, 0
}

func writeJSONErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
