package domain

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// AppRule defines a process-level routing policy matching an application and optionally its entire child process tree.
type AppRule struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	ExeName         string     `json:"exeName"`            // Normalized lowercase executable name, e.g. "chrome.exe"
	ExePath         string     `json:"exePath,omitempty"`  // Optional full path for exact matching & launching
	Action          RuleAction    `json:"action"`                  // "direct", "tunnel", "proxy", "config", or "block"
	ProxyURL        string        `json:"proxyUrl,omitempty"`      // Optional socks5:// or http:// proxy for ActionProxy
	ConfigMode      AppConfigMode `json:"configMode,omitempty"`    // "auto" or "specific" when Action == ActionConfig
	ConfigID        string        `json:"configId,omitempty"`      // Target ProxyConfig ID when ConfigMode == "specific"
	ConfigTestURL   string        `json:"configTestUrl,omitempty"` // Optional health/geo check URL for this app's failover
	IncludeChildren bool          `json:"includeChildren"`         // Match all descendant child processes recursively
	Enabled         bool       `json:"enabled"`
	Note            string     `json:"note,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
}

// ProcessInfo represents a single running OS process snapshot entry.
type ProcessInfo struct {
	PID       uint32 `json:"pid"`
	ParentPID uint32 `json:"parentPid"`
	ExeName   string `json:"exeName"`
	ExePath   string `json:"exePath,omitempty"`
}

// TCPConnectionInfo represents a live OS IPv4 TCP socket owned by a specific PID.
type TCPConnectionInfo struct {
	PID        uint32 `json:"pid"`
	LocalIP    string `json:"localIp"`
	LocalPort  uint16 `json:"localPort"`
	RemoteIP   string `json:"remoteIp"`
	RemotePort uint16 `json:"remotePort"`
	State      uint32 `json:"state"`
}

// RunningApp groups running OS processes belonging to the same application for easy GUI selection.
type RunningApp struct {
	ExeName      string `json:"exeName"`
	ExePath      string `json:"exePath,omitempty"`
	ProcessCount int    `json:"processCount"`
	ActiveConns  int    `json:"activeConns"`
}

// SystemConnection represents an active OS-wide external TCP connection with process & domain info.
type SystemConnection struct {
	PID        uint32 `json:"pid"`
	ExeName    string `json:"exeName"`
	ExePath    string `json:"exePath,omitempty"`
	RemoteIP   string `json:"remoteIp"`
	RemotePort uint16 `json:"remotePort"`
	Domain     string `json:"domain,omitempty"`
	State      string `json:"state"`
}

// ActiveProxyInfo describes an active local or Windows system proxy discovered on the host.
type ActiveProxyInfo struct {
	Label   string `json:"label"`
	Scheme  string `json:"scheme"`  // "socks5", "http", "https"
	Address string `json:"address"` // "127.0.0.1:10808"
	URL     string `json:"url"`     // "socks5://127.0.0.1:10808"
	Process string `json:"process,omitempty"`
}

// AppRuntimeStatus pairs an AppRule with live discovered process tree, domains, and remote IPs.
type AppRuntimeStatus struct {
	AppRule
	Running           bool     `json:"running"`
	MatchedPIDsCount  int      `json:"matchedPidsCount"`
	ChildProcesses    []string `json:"childProcesses,omitempty"`
	DiscoveredDomains []string `json:"discoveredDomains,omitempty"`
	DiscoveredIPs     []string `json:"discoveredIps,omitempty"`
	ActiveConns       int      `json:"activeConns"`
	ActiveConfigID    string   `json:"activeConfigId,omitempty"`
	ActiveConfigName  string   `json:"activeConfigName,omitempty"`
	ActiveConfigGeo   string   `json:"activeConfigGeo,omitempty"`
}

// ValidateAppAction checks whether an application-level routing action is supported.
func ValidateAppAction(action RuleAction) error {
	switch action {
	case ActionTunnel, ActionDirect, ActionProxy, ActionConfig, ActionBlock:
		return nil
	default:
		return ErrInvalidAction
	}
}

// ValidateProxyURL validates and normalizes an optional socks5:// or http:// proxy URL.
func ValidateProxyURL(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if !strings.Contains(cleaned, "://") {
		if _, _, err := net.SplitHostPort(cleaned); err == nil {
			cleaned = "socks5://" + cleaned
		} else {
			return "", fmt.Errorf("%w: proxy URL must be socks5://host:port or http://host:port", ErrInvalidTarget)
		}
	}
	parsed, err := url.Parse(cleaned)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("%w: invalid proxy URL", ErrInvalidTarget)
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "socks5", "socks5h", "http", "https":
		return parsed.String(), nil
	default:
		return "", fmt.Errorf("%w: unsupported proxy scheme %q", ErrInvalidTarget, parsed.Scheme)
	}
}

// NormalizeAppRule validates and normalizes an AppRule's executable name, action, and optional proxy URL.
func NormalizeAppRule(raw AppRule) (AppRule, error) {
	if err := ValidateAppAction(raw.Action); err != nil {
		return raw, err
	}

	proxyURL, err := ValidateProxyURL(raw.ProxyURL)
	if err != nil {
		return raw, err
	}
	raw.ProxyURL = proxyURL

	raw.ExePath = strings.TrimSpace(strings.Trim(raw.ExePath, `"`))
	raw.ExeName = strings.TrimSpace(strings.Trim(raw.ExeName, `"`))
	raw.Name = strings.TrimSpace(raw.Name)
	raw.Note = strings.TrimSpace(raw.Note)

	if raw.ExeName == "" && raw.ExePath != "" {
		raw.ExeName = filepath.Base(raw.ExePath)
	}
	if strings.ContainsAny(raw.ExeName, `\/`) {
		if raw.ExePath == "" {
			raw.ExePath = raw.ExeName
		}
		raw.ExeName = filepath.Base(raw.ExeName)
	}

	raw.ExeName = strings.ToLower(strings.TrimSpace(raw.ExeName))
	if raw.ExeName == "" {
		return raw, ErrInvalidTarget
	}
	if !strings.HasSuffix(raw.ExeName, ".exe") {
		raw.ExeName += ".exe"
	}
	if raw.Name == "" {
		raw.Name = strings.TrimSuffix(raw.ExeName, ".exe")
	}
	raw.ConfigID = strings.TrimSpace(raw.ConfigID)
	raw.ConfigTestURL = strings.TrimSpace(raw.ConfigTestURL)
	if raw.Action == ActionConfig {
		raw.ConfigMode = NormalizeAppConfigMode(string(raw.ConfigMode))
	}
	return raw, nil
}
