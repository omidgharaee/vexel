package domain

// AppConfig holds persistent portable configuration for the middle-layer gateway.
type AppConfig struct {
	ListenAddr           string            `json:"listenAddr"`
	DefaultAction        RuleAction        `json:"defaultAction"`
	TunnelAdapterName    string            `json:"tunnelAdapterName"`
	DirectAdapterName    string            `json:"directAdapterName"`
	DirectDNS            string            `json:"directDns,omitempty"`         // Optional DNS server IP for Direct rules
	UpstreamTunnelURL    string            `json:"upstreamTunnelUrl,omitempty"` // Optional socks5:// or http:// upstream
	AutoStartProxy       bool              `json:"autoStartProxy"`
	BypassLocalNetworks  bool              `json:"bypassLocalNetworks"` // Automatically route all LAN/Private IPs direct
	TransparentEnabled   bool              `json:"transparentEnabled"`  // Optional in-memory session routes (auto-reverted on close)
	Rules                []Rule            `json:"rules"`
	AppRules             []AppRule         `json:"appRules"`
	Bridges              []TCPBridge       `json:"bridges"`
	Configs              []ProxyConfig     `json:"configs"`
	Subscriptions        []Subscription    `json:"subscriptions"`
	SubAutoUpdateEnabled bool              `json:"subAutoUpdateEnabled"`
	SubAutoUpdateMinutes int               `json:"subAutoUpdateMinutes"`
	CoreEnabled          bool              `json:"coreEnabled"`
	CoreMode             CoreMode          `json:"coreMode"`
	CoreSelectionMode    CoreSelectionMode `json:"coreSelectionMode"`
	CoreSelectedConfigID string            `json:"coreSelectedConfigId,omitempty"`
	CoreSetSystemProxy     bool              `json:"coreSetSystemProxy"`
	CoreAllowLAN           bool              `json:"coreAllowLan"`
	CoreKillSwitch         bool              `json:"coreKillSwitch"`
	CoreBlockIPv6          bool              `json:"coreBlockIpv6"`
	StartWithWindows       bool              `json:"startWithWindows"`
	StartMinimized         bool              `json:"startMinimized"`
	AutoConnectOnLaunch    bool              `json:"autoConnectOnLaunch"`
	HealthCheckURL         string            `json:"healthCheckUrl,omitempty"`
	BlockedCountries       []string          `json:"blockedCountries,omitempty"`
	Language               string            `json:"language,omitempty"`
	Theme                  string            `json:"theme,omitempty"`
	AutoUpdateCheckEnabled bool              `json:"autoUpdateCheckEnabled"`
	UpdateSnoozeUntilUnix  int64             `json:"updateSnoozeUntilUnix,omitempty"`
}

// NormalizeLanguage normalizes UI language codes to supported locales ("en" default, or "fa").
func NormalizeLanguage(lang string) string {
	if lang == "fa" {
		return "fa"
	}
	return "en"
}

// NormalizeTheme normalizes UI theme values ("dark" default, or "light").
func NormalizeTheme(theme string) string {
	if theme == "light" {
		return "light"
	}
	return "dark"
}

// DefaultConfig returns clean out-of-the-box defaults.
func DefaultConfig() AppConfig {
	return AppConfig{
		ListenAddr:           "127.0.0.1:10908",
		DefaultAction:        ActionTunnel,
		AutoStartProxy:       false,
		BypassLocalNetworks:  true,
		TransparentEnabled:   false,
		Rules:                []Rule{},
		AppRules:             []AppRule{},
		Bridges:              []TCPBridge{},
		Configs:              []ProxyConfig{},
		Subscriptions:        []Subscription{},
		SubAutoUpdateEnabled: true,
		SubAutoUpdateMinutes: DefaultSubAutoUpdateMinutes,
		CoreEnabled:          false,
		CoreMode:             CoreModeProxy,
		CoreSelectionMode:    CoreSelectAuto,
		CoreSetSystemProxy:   false,
		CoreBlockIPv6:        true,
		HealthCheckURL:       DefaultHealthCheckURL,
		BlockedCountries:       DefaultBlockedCountries(),
		Language:               "en",
		Theme:                  "dark",
		AutoUpdateCheckEnabled: true,
	}
}

// ServiceStatus reports the installation and runtime state of the background Windows Helper Service.
type ServiceStatus struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	State     string `json:"state"` // "not_installed", "running", "stopped", "starting", "stopping"
	Version   string `json:"version,omitempty"`
}

// ExternalTunnelInfo describes a third-party VPN/tunnel adapter or external Windows system proxy
// active outside Vexel.
type ExternalTunnelInfo struct {
	Active       bool     `json:"active"`
	Kind         string   `json:"kind,omitempty"`         // "tun" | "proxy" | "both"
	AppName      string   `json:"appName,omitempty"`      // Friendly external app name (e.g. "Happ", "WireGuard")
	AdapterName  string   `json:"adapterName,omitempty"`  // External TUN/VPN interface name
	AdapterDesc  string   `json:"adapterDesc,omitempty"`  // Interface description
	ProxyAddress string   `json:"proxyAddress,omitempty"` // External Windows system proxy address if active
	ProcessNames []string `json:"processNames,omitempty"` // Matched external VPN process exe names
}

// StatusSnapshot provides a complete live view of the middle-layer gateway for the GUI.
type StatusSnapshot struct {
	Running              bool                `json:"running"`
	ListenAddr           string              `json:"listenAddr"`
	DefaultAction        RuleAction          `json:"defaultAction"`
	DirectDNS            string              `json:"directDns,omitempty"`
	UpstreamTunnelURL    string              `json:"upstreamTunnelUrl,omitempty"`
	AutoStartProxy       bool                `json:"autoStartProxy"`
	BypassLocalNetworks  bool                `json:"bypassLocalNetworks"`
	ActiveDirectory      ActiveDirectoryInfo `json:"activeDirectory"`
	IsAdmin              bool                `json:"isAdmin"`
	TransparentEnabled   bool                `json:"transparentEnabled"`
	TransparentActive    bool                `json:"transparentActive"`
	SessionRoutes        []SessionRoute      `json:"sessionRoutes"`
	SessionRouteCount    int                 `json:"sessionRouteCount"`
	TransparentWarning   string              `json:"transparentWarning,omitempty"`
	ConfigPath           string              `json:"configPath"`
	TunnelConnected      bool                `json:"tunnelConnected"`
	TunnelAdapter        *NetworkAdapter     `json:"tunnelAdapter,omitempty"`
	ExternalTunnel       *ExternalTunnelInfo `json:"externalTunnel,omitempty"`
	DirectAdapter        *NetworkAdapter     `json:"directAdapter,omitempty"`
	Adapters             []NetworkAdapter    `json:"adapters"`
	Rules                []Rule              `json:"rules"`
	AppRules             []AppRuntimeStatus  `json:"appRules"`
	Bridges              []BridgeStatus      `json:"bridges"`
	Configs              []ProxyConfig       `json:"configs"`
	Subscriptions        []Subscription      `json:"subscriptions"`
	SubAutoUpdateEnabled bool                `json:"subAutoUpdateEnabled"`
	SubAutoUpdateMinutes int                 `json:"subAutoUpdateMinutes"`
	CoreSelectionMode    CoreSelectionMode   `json:"coreSelectionMode"`
	CoreSelectedConfigID string              `json:"coreSelectedConfigId,omitempty"`
	CoreSetSystemProxy     bool                `json:"coreSetSystemProxy"`
	CoreAllowLAN           bool                `json:"coreAllowLan"`
	CoreKillSwitch         bool                `json:"coreKillSwitch"`
	CoreBlockIPv6          bool                `json:"coreBlockIpv6"`
	StartWithWindows       bool                `json:"startWithWindows"`
	StartMinimized         bool                `json:"startMinimized"`
	AutoConnectOnLaunch    bool                `json:"autoConnectOnLaunch"`
	HealthCheckURL         string              `json:"healthCheckUrl,omitempty"`
	BlockedCountries       []string            `json:"blockedCountries,omitempty"`
	Language               string              `json:"language,omitempty"`
	Theme                  string              `json:"theme,omitempty"`
	AppVersion             string              `json:"appVersion,omitempty"`
	AutoUpdateCheckEnabled bool                `json:"autoUpdateCheckEnabled"`
	UpdateSnoozeUntilUnix  int64               `json:"updateSnoozeUntilUnix,omitempty"`
	ServiceStatus          ServiceStatus       `json:"serviceStatus"`
	CoreStatus           CoreStatus          `json:"coreStatus"`
	Stats                TrafficStats        `json:"stats"`
	RecentLogs           []ConnectionLog     `json:"recentLogs"`
	LastError            string              `json:"lastError,omitempty"`
}
