package ports

import (
	"context"
	"net"

	"tunnelrouter/internal/domain"
)

// ConfigParser parses single proxy URIs, multi-line lists, base64 subscription payloads, and Xray JSON configs.
type ConfigParser interface {
	ParseInput(raw string, subscriptionID string) ([]domain.ProxyConfig, error)
}

// SubscriptionFetcher retrieves remote subscription payloads and HTTP subscription headers.
type SubscriptionFetcher interface {
	Fetch(ctx context.Context, rawURL string) ([]byte, domain.SubscriptionFetchMeta, error)
}

// ConfigRuntimeEngine runs built-in proxy nodes (Xray core), tests health/geo restrictions,
// dials connections directly via nodes, and manages optional Windows Wintun TUN mode.
type ConfigRuntimeEngine interface {
	DialThroughConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string, network, host, port string) (net.Conn, error)
	ProbeConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string, targetURL string, blockedCountries []string) domain.ConfigHealthResult
	StartStandalone(
		ctx context.Context,
		mode domain.CoreMode,
		cfg domain.ProxyConfig,
		directAdapter *domain.NetworkAdapter,
		rules []domain.Rule,
		appRules []domain.AppRule,
		bypassLocal bool,
		blockIPv6 bool,
		ad domain.ActiveDirectoryInfo,
	) (tunIface string, err error)
	HotSwapStandaloneConfig(ctx context.Context, cfg domain.ProxyConfig, directIface string) error
	StopStandalone(ctx context.Context) error
	TUNStats() domain.TUNStats
	SetKillSwitch(
		ctx context.Context,
		enabled bool,
		directAdapter *domain.NetworkAdapter,
		serverHost string,
		rules []domain.Rule,
		bypassLocal bool,
		ad domain.ActiveDirectoryInfo,
	) error
	Close() error
}

// SystemProxyManager toggles Windows user Internet Settings proxy for standalone Proxy/Hybrid mode
// and cleanly restores prior user settings on disconnect or exit.
type SystemProxyManager interface {
	Enable(proxyAddr string) error
	Restore() error
	IsActive() bool
}
