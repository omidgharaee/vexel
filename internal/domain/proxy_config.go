package domain

import (
	"fmt"
	"strings"
	"time"
)

// CoreMode defines how TunnelRouter runs the built-in config core.
type CoreMode string

const (
	CoreModeProxy  CoreMode = "proxy"  // Local mixed proxy only (optional Windows system proxy)
	CoreModeTunnel CoreMode = "tunnel" // System-wide Wintun TUN adapter only
	CoreModeHybrid CoreMode = "hybrid" // Both Wintun TUN adapter and local mixed proxy
)

// CoreSelectionMode defines whether the built-in core picks nodes automatically or manually.
type CoreSelectionMode string

const (
	CoreSelectAuto   CoreSelectionMode = "auto"
	CoreSelectManual CoreSelectionMode = "manual"
)

// AppConfigMode defines whether a per-app config rule auto-fails-over (unrestricted or fastest) or pins one config.
type AppConfigMode string

const (
	AppConfigAuto     AppConfigMode = "auto"     // Fastest reachable WITHOUT geo/location restriction
	AppConfigFastest  AppConfigMode = "fastest"  // Fastest reachable regardless of exit location
	AppConfigSpecific AppConfigMode = "specific" // Pinned user-selected config
)

const (
	DefaultHealthCheckURL        = "https://www.google.com/generate_204"
	DefaultSubAutoUpdateMinutes  = 360 // 6 hours
)

// DefaultBlockedCountries returns ISO-3166 alpha-2 country codes considered geo-restricted by default.
func DefaultBlockedCountries() []string {
	return []string{"IR", "RU", "CN", "BY", "KP", "CU", "SY"}
}

// ConfigHealthResult captures the latest probe outcome, HTTP status, latency, and geo check for a ProxyConfig.
type ConfigHealthResult struct {
	ConfigID    string    `json:"configId"`
	Reachable   bool      `json:"reachable"`
	LatencyMs   int64     `json:"latencyMs"`
	StatusCode  int       `json:"statusCode,omitempty"`
	StatusText  string    `json:"statusText,omitempty"`
	GeoBlocked  bool      `json:"geoBlocked"`
	GeoReason   string    `json:"geoReason,omitempty"`
	CountryCode string    `json:"countryCode,omitempty"`
	ExitIP      string    `json:"exitIp,omitempty"`
	TargetURL   string    `json:"targetUrl,omitempty"`
	Error       string    `json:"error,omitempty"`
	TestedAt    time.Time `json:"testedAt"`
}

// ProxyConfig represents a single parsed v2ray/xray/proxy node (standalone or from a subscription).
type ProxyConfig struct {
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	Protocol       string              `json:"protocol"` // vless, vmess, trojan, shadowsocks, hysteria2, wireguard, socks, http, xray-json
	Server         string              `json:"server"`
	Port           int                 `json:"port"`
	RawURI         string              `json:"rawUri"`
	SubscriptionID string              `json:"subscriptionId,omitempty"`
	Enabled        bool                `json:"enabled"`
	Favorite       bool                `json:"favorite,omitempty"`
	LastHealth     *ConfigHealthResult `json:"lastHealth,omitempty"`
	CreatedAt      time.Time           `json:"createdAt"`
}

// Subscription represents a remote subscription feed containing one or more proxy nodes.
type Subscription struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	URL           string    `json:"url"`
	Enabled       bool      `json:"enabled"`
	NodeCount     int       `json:"nodeCount"`
	UploadBytes   int64     `json:"uploadBytes,omitempty"`
	DownloadBytes int64     `json:"downloadBytes,omitempty"`
	TotalBytes    int64     `json:"totalBytes,omitempty"`
	ExpireUnix    int64     `json:"expireUnix,omitempty"`
	LastUpdatedAt time.Time `json:"lastUpdatedAt"`
	LastError     string    `json:"lastError,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
}

// SubscriptionFetchMeta carries optional HTTP header metadata returned by a subscription server.
type SubscriptionFetchMeta struct {
	Title         string
	UploadBytes   int64
	DownloadBytes int64
	TotalBytes    int64
	ExpireUnix    int64
}

// TUNStats captures live atomic counters from the embedded Wintun/gVisor TUN stack.
type TUNStats struct {
	ActiveConns int64 `json:"activeConns"`
	BytesSent   int64 `json:"bytesSent"`
	BytesRecv   int64 `json:"bytesRecv"`
}

// DiagnosticLogs contains recent tails of the app and background service log files.
type DiagnosticLogs struct {
	AppLogPath     string `json:"appLogPath"`
	AppLog         string `json:"appLog"`
	ServiceLogPath string `json:"serviceLogPath"`
	ServiceLog     string `json:"serviceLog"`
}

// CoreStatus describes the live runtime state of the standalone Config VPN & Failover engine.
type CoreStatus struct {
	Active             bool     `json:"active"`
	Mode               CoreMode `json:"mode"`
	ProxyActive        bool     `json:"proxyActive"`
	TunnelActive       bool     `json:"tunnelActive"`
	SystemProxySet     bool     `json:"systemProxySet"`
	AllowLAN           bool     `json:"allowLan"`
	KillSwitchActive   bool     `json:"killSwitchActive"`
	IPv6Blocked        bool     `json:"ipv6Blocked"`
	LANProxyAddrs      []string `json:"lanProxyAddrs,omitempty"`
	TunInterface       string   `json:"tunInterface,omitempty"`
	ActiveConfigID     string   `json:"activeConfigId,omitempty"`
	ActiveConfigName   string   `json:"activeConfigName,omitempty"`
	ActiveCountry      string   `json:"activeCountry,omitempty"`
	ActiveLatencyMs    int64    `json:"activeLatencyMs,omitempty"`
	ConnectedAtUnix    int64    `json:"connectedAtUnix,omitempty"`
	BytesSent          int64    `json:"bytesSent"`
	BytesRecv          int64    `json:"bytesRecv"`
	SpeedUpBps         int64    `json:"speedUpBps"`
	SpeedDownBps       int64    `json:"speedDownBps"`
	ActiveTunConns     int64    `json:"activeTunConns"`
	FailoverCount      int      `json:"failoverCount"`
	LastFailoverReason string   `json:"lastFailoverReason,omitempty"`
	LastError          string   `json:"lastError,omitempty"`
}

// ValidateCoreMode checks whether a standalone CoreMode value is valid.
func ValidateCoreMode(mode CoreMode) error {
	switch CoreMode(strings.ToLower(strings.TrimSpace(string(mode)))) {
	case CoreModeProxy, CoreModeTunnel, CoreModeHybrid:
		return nil
	default:
		return fmt.Errorf("invalid core mode %q: expected proxy, tunnel, or hybrid", mode)
	}
}

// NormalizeAppConfigMode normalizes per-app config mode to auto, fastest, or specific.
func NormalizeAppConfigMode(raw string) AppConfigMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(AppConfigSpecific):
		return AppConfigSpecific
	case string(AppConfigFastest):
		return AppConfigFastest
	default:
		return AppConfigAuto
	}
}
