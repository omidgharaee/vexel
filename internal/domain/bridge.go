package domain

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// TCPBridge maps a local TCP port to a remote host:port routed strictly through Tunnel or Direct
// via per-socket interface binding (no OS routing table changes, no Admin needed).
type TCPBridge struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	ServiceType string     `json:"serviceType,omitempty"` // "", "auto", "tcp", "ssms", "ssh", "rdp"
	ListenAddr  string     `json:"listenAddr"`            // e.g. "127.0.0.1:1433"
	TargetHost  string     `json:"targetHost"`            // e.g. "192.168.1.50"
	TargetPort  string     `json:"targetPort"`            // e.g. "1433"
	Action      RuleAction `json:"action"`                // "direct" or "tunnel"
	Enabled     bool       `json:"enabled"`
}

// NormalizeBridgeServiceType normalizes a port-forward service type string.
func NormalizeBridgeServiceType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp", "ssms", "ssh", "rdp":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "auto"
	}
}

// BridgeStatus pairs a configured TCPBridge with its live runtime state and traffic stats.
type BridgeStatus struct {
	TCPBridge
	Running          bool   `json:"running"`
	Error            string `json:"error,omitempty"`
	ActiveConns      int64  `json:"activeConns"`
	TotalConns       int64  `json:"totalConns"`
	BytesSent        int64  `json:"bytesSent"`
	BytesRecv        int64  `json:"bytesRecv"`
	LastOutbound     string `json:"lastOutbound,omitempty"`
	LastLocalIP      string `json:"lastLocalIp,omitempty"`
	LastError        string `json:"lastError,omitempty"`
	LastActivityUnix int64  `json:"lastActivityUnix,omitempty"`
}

// BridgeTestResult describes a live connectivity & route verification probe for a TCP bridge.
type BridgeTestResult struct {
	BridgeID        string     `json:"bridgeId"`
	ListenAddr      string     `json:"listenAddr"`
	ListenRunning   bool       `json:"listenRunning"`
	TargetHost      string     `json:"targetHost"`
	TargetPort      string     `json:"targetPort"`
	Action          RuleAction `json:"action"`
	Reachable       bool       `json:"reachable"`
	LatencyMs       int64      `json:"latencyMs"`
	OutboundName    string     `json:"outboundName,omitempty"`
	OutboundLocalIP string     `json:"outboundLocalIp,omitempty"`
	ActualLocalAddr string     `json:"actualLocalAddr,omitempty"`
	ResolvedIP      string     `json:"resolvedIp,omitempty"`
	Error           string     `json:"error,omitempty"`
}

// ValidateTCPBridge checks bridge address, target, port, and action validity.
func ValidateTCPBridge(b TCPBridge) (TCPBridge, error) {
	b.Name = strings.TrimSpace(b.Name)
	b.ServiceType = NormalizeBridgeServiceType(b.ServiceType)
	b.ListenAddr = strings.TrimSpace(b.ListenAddr)
	b.TargetHost = strings.TrimSpace(b.TargetHost)
	b.TargetPort = strings.TrimSpace(b.TargetPort)

	if b.ListenAddr == "" {
		return b, fmt.Errorf("%w: listen address is required", ErrInvalidListenAddr)
	}
	if _, _, err := net.SplitHostPort(b.ListenAddr); err != nil {
		// Accept comma notation like "127.0.0.1,9090" (common in SSMS) and normalize to host:port.
		if idx := strings.LastIndex(b.ListenAddr, ","); idx > 0 {
			candidate := strings.TrimSpace(b.ListenAddr[:idx]) + ":" + strings.TrimSpace(b.ListenAddr[idx+1:])
			if _, _, cErr := net.SplitHostPort(candidate); cErr == nil {
				b.ListenAddr = candidate
			} else {
				return b, ErrInvalidListenAddr
			}
		} else if p, pErr := strconv.Atoi(b.ListenAddr); pErr == nil && p >= 1 && p <= 65535 {
			// Allow user to enter just a port like "50701" -> normalize to "127.0.0.1:50701".
			b.ListenAddr = fmt.Sprintf("127.0.0.1:%d", p)
		} else {
			return b, ErrInvalidListenAddr
		}
	}

	normHost, _, err := NormalizeAndClassifyTarget(b.TargetHost)
	if err != nil {
		return b, err
	}
	b.TargetHost = normHost

	p, err := strconv.Atoi(b.TargetPort)
	if err != nil || p < 1 || p > 65535 {
		return b, fmt.Errorf("%w: invalid target port %q", ErrInvalidTarget, b.TargetPort)
	}
	b.TargetPort = strconv.Itoa(p)

	if err := ValidateDefaultAction(b.Action); err != nil {
		return b, err
	}
	if b.Name == "" {
		b.Name = b.TargetHost + ":" + b.TargetPort
	}
	return b, nil
}

// SessionRoute represents a temporary in-memory OS IPv4 route active only while the app runs.
type SessionRoute struct {
	InterfaceIndex uint32       `json:"interfaceIndex"`
	InterfaceLUID  uint64       `json:"interfaceLuid"`
	InterfaceName  string       `json:"interfaceName"`
	Destination    netip.Prefix `json:"destination"`
	NextHop        netip.Addr   `json:"nextHop"`
	Metric         uint32       `json:"metric"`
}

// Key returns a deterministic identity key for tracking and cleaning up session routes.
func (r SessionRoute) Key() string {
	return r.Destination.Masked().String() + "|" + r.NextHop.String()
}
