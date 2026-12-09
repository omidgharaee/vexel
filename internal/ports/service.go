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
	IsHelperAvailable() bool
	StartStandaloneTUN(
		ctx context.Context,
		mode domain.CoreMode,
		cfg domain.ProxyConfig,
		directAdapter *domain.NetworkAdapter,
		rules []domain.Rule,
		bypassLocal bool,
		ad domain.ActiveDirectoryInfo,
	) (string, error)
	HotSwapStandaloneConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string) error
	StopStandaloneTUN(ctx context.Context) error
}
