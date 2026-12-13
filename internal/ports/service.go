package ports

import (
	"context"

	"tunnelrouter/internal/domain"
)

// HelperServiceManager manages the optional Windows background service (LocalSystem)
// and delegates privileged TUN operations over local authenticated IPC.
type HelperServiceManager interface {
	Status(ctx context.Context) domain.ServiceStatus
	Install(ctx context.Context) error
	Uninstall(ctx context.Context) error
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Restart(ctx context.Context) error
	EnsureRunning()
	SyncServiceBinary() (bool, error)
	InstanceID() string
	IsHelperAvailable() bool
	StartStandaloneTUN(
		ctx context.Context,
		mode domain.CoreMode,
		cfg domain.ProxyConfig,
		directAdapter *domain.NetworkAdapter,
		rules []domain.Rule,
		appRules []domain.AppRule,
		bypassLocal bool,
		blockIPv6 bool,
		ad domain.ActiveDirectoryInfo,
	) (string, error)
	HotSwapStandaloneConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string) error
	StopStandaloneTUN(ctx context.Context) error
	GetTUNStats(ctx context.Context) (domain.TUNStats, error)
	SetKillSwitch(
		ctx context.Context,
		enabled bool,
		directAdapter *domain.NetworkAdapter,
		serverHost string,
		rules []domain.Rule,
		bypassLocal bool,
		ad domain.ActiveDirectoryInfo,
	) error
	SyncTransparent(
		ctx context.Context,
		routes []domain.SessionRoute,
		adDomain string,
		adDNS []string,
		directDomains []string,
		directDNS []string,
	) (installed []domain.SessionRoute, activeNamespaces []string, warnings []string, err error)
	RevertTransparent(ctx context.Context) error
	DisconnectExternalTunnel(ctx context.Context, info domain.ExternalTunnelInfo) error
}

// AutoStartManager manages per-user Windows login auto-start (HKCU Run, no Admin required).
type AutoStartManager interface {
	SetEnabled(enabled bool, minimized bool) error
	IsEnabled() bool
}
