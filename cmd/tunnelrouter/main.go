package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/delivery/api"
	"tunnelrouter/internal/delivery/gui"
	"tunnelrouter/internal/delivery/gui/web"
	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/bridge"
	"tunnelrouter/internal/infra/crashlog"
	"tunnelrouter/internal/infra/desktop"
	"tunnelrouter/internal/infra/dns"
	"tunnelrouter/internal/infra/proxy"
	"tunnelrouter/internal/infra/storage"
	"tunnelrouter/internal/infra/telemetry"
	"tunnelrouter/internal/infra/updater"
	"tunnelrouter/internal/infra/winnet"
	"tunnelrouter/internal/infra/winservice"
	"tunnelrouter/internal/infra/xraycore"
	"tunnelrouter/internal/usecase"
)

func main() {
	for i, arg := range os.Args[1:] {
		switch arg {
		case "--service":
			if err := winservice.RunService(); err != nil {
				log.Fatalf("VexelService error: %v", err)
			}
			return
		case "--install-service":
			if err := winservice.InstallSelfDirect(); err != nil {
				log.Fatalf("Install service failed: %v", err)
			}
			return
		case "--uninstall-service":
			if err := winservice.UninstallSelfDirect(); err != nil {
				log.Fatalf("Uninstall service failed: %v", err)
			}
			return
		case "--start-service":
			if err := winservice.StartSelfDirect(); err != nil {
				log.Fatalf("Start service failed: %v", err)
			}
			return
		case "--stop-service":
			if err := winservice.StopSelfDirect(); err != nil {
				log.Fatalf("Stop service failed: %v", err)
			}
			return
		case "--restart-service":
			if err := winservice.RestartSelfDirect(); err != nil {
				log.Fatalf("Restart service failed: %v", err)
			}
			return
		case "--apply-update":
			fs := flag.NewFlagSet("apply-update", flag.ContinueOnError)
			staged := fs.String("staged", "", "staged executable path")
			target := fs.String("target", "", "target executable path")
			sha := fs.String("sha256", "", "expected sha256")
			pid := fs.Int("pid", 0, "pid to wait for")
			if err := fs.Parse(os.Args[i+2:]); err != nil {
				log.Fatalf("Invalid --apply-update arguments: %v", err)
			}
			if err := updater.ApplyStagedUpdate(*staged, *target, *sha, *pid, true); err != nil {
				log.Fatalf("Apply update failed: %v", err)
			}
			return
		case "--prepare-uninstall":
			prepareUninstall()
			return
		}
	}

	logDir := ""
	if base, err := os.UserCacheDir(); err == nil {
		logDir = filepath.Join(base, "Vexel", "logs")
	}
	appLogPath := crashlog.Init(logDir, "vexel-app.log", "Vexel", domain.AppVersion)

	// Ask Windows to auto-relaunch Vexel if it ever crashes or hangs.
	crashlog.RegisterAppRestart("--after-crash")

	if crashed := runGuarded(appLogPath); crashed {
		// A panic on the main goroutine already unwound all cleanup defers (routes, TUN, proxy);
		// relaunch a fresh instance so the user never loses the app.
		time.Sleep(1500 * time.Millisecond)
		_ = crashlog.RelaunchSelf("--after-crash")
		os.Exit(1)
	}
}

// runGuarded executes run() and converts a main-goroutine panic into a logged crash flag.
func runGuarded(appLogPath string) (crashed bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("FATAL PANIC in main: %v\n%s", r, debug.Stack())
			crashed = true
		}
	}()
	if err := run(appLogPath); err != nil {
		log.Printf("Vexel fatal error: %v", err)
		if message, convErr := windows.UTF16PtrFromString(err.Error()); convErr == nil {
			_, _ = windows.MessageBox(0, message, windows.StringToUTF16Ptr("Vexel"), windows.MB_ICONERROR)
		}
	}
	return false
}

func run(appLogPath string) error {
	startMinimizedFlag := false
	for _, arg := range os.Args[1:] {
		if arg == "--minimized" {
			startMinimizedFlag = true
			break
		}
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	ctx, cancelApp := context.WithCancel(ctx)
	defer cancelApp()

	var windowPtr atomic.Pointer[gui.DesktopWindow]

	// Service subcommands return in main before the GUI opens any profile.
	var user *desktop.User
	if winnet.IsCurrentProcessAdmin() {
		var err error
		user, err = desktop.OpenShell()
		if err != nil {
			return fmt.Errorf("cannot identify the signed-in desktop user: %w. Start Vexel normally and use Install Service", err)
		}
		defer user.Close()
	}

	// A newer executable or an elevated relaunch waits for the previous GUI's
	// cleanup. Open the mutex/events as the same user on both sides of UAC.
	var instanceGuard *winnet.InstanceGuard
	var alreadyRunning bool
	acquire := func() error {
		instanceGuard, alreadyRunning = winnet.AcquireSingleInstance(ctx, cancelApp, func() {
			if w := windowPtr.Load(); w != nil {
				w.Show()
			}
		})
		return nil
	}
	if user != nil {
		if err := user.Do(acquire); err != nil {
			return err
		}
	} else {
		_ = acquire()
	}
	if alreadyRunning {
		return nil
	}
	defer instanceGuard.Close()

	// Show instant native Win32 loading splash screen while services & WebView2 initialize (unless --minimized).
	var splash *gui.SplashScreen
	if !startMinimizedFlag {
		splash = gui.ShowSplash("Vexel", "Starting Vexel...", 1)
		defer splash.Close()
		go func() {
			// Safety guard: auto-dismiss splash even if WebView2 falls back to external browser.
			select {
			case <-time.After(6 * time.Second):
				splash.Close()
				if w := windowPtr.Load(); w != nil {
					w.Show()
				}
			case <-ctx.Done():
				splash.Close()
			}
		}()
	}

	// Composition Root: wire all concrete infrastructure adapters into port interfaces.
	adapterDiscovery := winnet.NewWindowsAdapterDiscovery()
	adDiscovery := winnet.NewWindowsADDiscovery()
	processInspector := winnet.NewWindowsProcessInspector()
	appLauncher := winnet.NewWindowsAppLauncher(user)
	filePicker := winnet.NewWindowsFilePicker()
	filePicker.SetOwnerHWNDProvider(func() uintptr {
		if w := windowPtr.Load(); w != nil {
			return w.HWND()
		}
		return 0
	})
	proxyDiscovery := winnet.NewWindowsProxyDiscovery(processInspector)
	iconExtractor := winnet.NewWindowsIconExtractor()
	outboundDialer := winnet.NewWindowsInterfaceDialer(10 * time.Second)
	sessionRoutes := winnet.NewWindowsSessionRouteTable()
	sessionDNS := winnet.NewWindowsSessionNRPT()
	localDNS := dns.NewLocalUDPServer()
	privilegeMgr := winnet.NewWindowsPrivilegeManager()
	recorder := telemetry.NewRingRecorder(200)
	proxyServer := proxy.NewMixedServer(recorder)
	bridgeManager := bridge.NewTCPManager(recorder)
	var configRepo *storage.PortableJSONRepository
	var countries *storage.CountryStore
	if user == nil {
		configRepo = storage.NewPortableJSONRepository("")
		countries = storage.NewCountryStore()
	} else {
		local, roaming, err := user.AppData()
		if err != nil {
			return err
		}
		configRepo, countries, err = storage.NewDesktopStores(local, roaming, user.Do)
		if err != nil {
			return fmt.Errorf("cannot open the signed-in user's configuration: %w", err)
		}
	}
	hostResolver := dns.NewSystemResolver(5 * time.Second)
	configParser := xraycore.NewParser()
	subFetcher := xraycore.NewHTTPSubscriptionFetcher()
	configEngine := xraycore.NewEngine()
	sysProxy := winnet.NewWindowsSystemProxyManager()
	// Recover any orphaned HKCU System Proxy left behind by a prior crash or forced kill.
	_ = sysProxy.RestoreOrphaned()
	if winnet.IsCurrentProcessAdmin() {
		// Sweep orphaned Vexel NRPT rules if running elevated without VexelService.
		_ = winnet.RemoveAllVexelNRPTRules()
	}
	helperSvc := winservice.NewManager()
	externalTunnel := winnet.NewWindowsExternalTunnelController(adapterDiscovery, processInspector)
	autoStart := winnet.NewWindowsAutoStartManager()
	appUpdater := updater.NewGitHubUpdater("")

	gateway, err := usecase.NewGatewayService(usecase.GatewayDeps{
		Adapters:       adapterDiscovery,
		ADDiscovery:    adDiscovery,
		Processes:      processInspector,
		Launcher:       appLauncher,
		FilePicker:     filePicker,
		ProxyDiscovery: proxyDiscovery,
		IconExtractor:  iconExtractor,
		Dialer:         outboundDialer,
		Proxy:          proxyServer,
		Bridges:        bridgeManager,
		SessionRoutes:  sessionRoutes,
		SessionDNS:     sessionDNS,
		LocalDNS:       localDNS,
		Privilege:      privilegeMgr,
		Repo:           configRepo,
		Countries:      countries,
		Resolver:       hostResolver,
		IfResolver:     outboundDialer,
		Recorder:       recorder,
		ConfigParser:   configParser,
		SubFetcher:     subFetcher,
		ConfigEngine:   configEngine,
		SystemProxy:    sysProxy,
		HelperService:  helperSvc,
		ExternalTunnel: externalTunnel,
		AutoStart:      autoStart,
		Updater:        appUpdater,
		AppLogPath:     appLogPath,
		ServiceLogPath: winservice.ServiceLogPath(),
	})
	if err != nil {
		return fmt.Errorf("failed to initialize gateway service: %w", err)
	}
	hideOnStartup := startMinimizedFlag || gateway.StartMinimizedEnabled()
	if hideOnStartup && splash != nil {
		splash.Close()
	}

	// Always stop proxy, all TCP bridges, and revert every temporary session route on exit.
	defer func() {
		shutdownMsg := "Stopping services and cleaning up network..."
		if gateway.Language() == "fa" {
			shutdownMsg = "در حال قطع سرویس‌ها و پاکسازی تنظیمات شبکه..."
		}
		shutdownSplash := gui.ShowSplash("Vexel", shutdownMsg, 1)
		defer shutdownSplash.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gateway.StopAll(shutdownCtx)
	}()

	// Start middle-layer proxy, active TCP bridges, and transparent session mode (if enabled & admin).
	gateway.StartAll(ctx)
	crashlog.Go("app-monitor", func() { crashlog.Loop("app-monitor", func() { gateway.StartAppMonitor(ctx) }) })
	crashlog.Go("config-monitor", func() { crashlog.Loop("config-monitor", func() { gateway.StartConfigMonitor(ctx) }) })
	crashlog.Go("helper-watchdog", func() { crashlog.Loop("helper-watchdog", func() { gateway.StartHelperWatchdog(ctx) }) })
	crashlog.Go("net-watcher", func() {
		winnet.WatchNetworkChanges(ctx, func() {
			gateway.OnNetworkOrPowerChange(ctx, false)
		})
	})

	uiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("failed to bind local UI server: %w", err)
	}
	defer func() { _ = uiListener.Close() }()

	uiURL := "http://" + uiListener.Addr().String() + "/"
	window := gui.NewDesktopWindow(gui.WindowConfig{
		Title:  "Vexel",
		URL:    uiURL,
		Width:  1220,
		Height: 840,
		IconID: 1,
		Debug:  false,
		Callbacks: gui.TrayCallbacks{
			OnToggleConnect: func() {
				snap, err := gateway.Status()
				if err != nil {
					return
				}
				if snap.CoreStatus.Active {
					_ = gateway.Configs().StopStandalone(ctx, true)
				} else {
					_ = gateway.Configs().StartStandalone(ctx)
				}
			},
			OnSelectMode: func(mode string) {
				m := domain.CoreMode(mode)
				_ = gateway.Configs().UpdateSettings(ctx, usecase.CoreSettingsUpdate{CoreMode: &m})
			},
			OnReselectBest: func() {
				_ = gateway.Configs().SelectStandaloneConfig(ctx, domain.CoreSelectAuto, "")
			},
			OnSystemResume: func() {
				time.Sleep(2500 * time.Millisecond)
				gateway.OnNetworkOrPowerChange(ctx, true)
			},
		},
	})
	windowPtr.Store(window)

	go func() {
		defer crashlog.Recover("tray-sync")
		var prev gui.TrayState
		first := true
		syncTray := func() {
			if gateway.Configs() == nil {
				return
			}
			coreSt, _, _ := gateway.Configs().Status()
			cur := gui.TrayState{
				Connected: coreSt.Active,
				Mode:      string(coreSt.Mode),
				NodeName:  coreSt.ActiveConfigName,
				Language:  gateway.Language(),
			}
			if first || prev != cur {
				first = false
				prev = cur
				window.SetTrayState(cur)
			}
		}
		syncTray()
		ticker := time.NewTicker(1000 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncTray()
			}
		}
	}()

	sessionToken := generateSessionToken()
	httpHandler := api.NewHandlerWithHost(gateway, web.Assets, sessionToken, uiListener.Addr().String(), func() {
		time.Sleep(150 * time.Millisecond)
		cancelApp()
		window.Close()
	}, func() {
		if !hideOnStartup {
			if w := windowPtr.Load(); w != nil {
				w.Show()
			}
		}
		if splash != nil {
			splash.Close()
		}
	}, func() {
		time.Sleep(80 * time.Millisecond)
		cancelApp()
		window.Close()
	})

	uiServer := &http.Server{
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		_ = uiServer.Serve(uiListener)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = uiServer.Shutdown(shutdownCtx)
	}()

	window.Run(ctx)
	return nil
}

func prepareUninstall() {
	// 1. Ask any running Vexel GUI to exit cleanly and flush its cleanup defers.
	_ = winnet.SignalRunningInstanceExit(5 * time.Second)
	// 2. Remove auto-start entry and restore any Vexel-owned HKCU System Proxy.
	_ = winnet.NewWindowsAutoStartManager().SetEnabled(false, false)
	_ = winnet.NewWindowsSystemProxyManager().RestoreOrphaned()
	// 3. Remove any stale NRPT rules, Kill-Switch firewall rules, and VexelService.
	_ = winnet.RemoveAllVexelNRPTRules()
	_ = winnet.NewWindowsKillSwitch().Disable()
	_ = winservice.UninstallSelfDirect()
}

func generateSessionToken() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("tok-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
