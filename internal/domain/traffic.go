package domain

import "time"

// RouteDecision captures how the middle-layer policy engine routed a single connection.
type RouteDecision struct {
	Action          RuleAction `json:"action"`
	MatchedRuleID   string     `json:"matchedRuleId,omitempty"`
	MatchedTarget   string     `json:"matchedTarget,omitempty"`
	MatchedRuleNote string     `json:"matchedRuleNote,omitempty"`
	Reason          string     `json:"reason"`
	ResolvedIP      string     `json:"resolvedIp,omitempty"`
	OutboundName    string     `json:"outboundName,omitempty"`
	OutboundLocalIP string        `json:"outboundLocalIp,omitempty"`
	ProxyURL        string        `json:"proxyUrl,omitempty"`
	ConfigID        string        `json:"configId,omitempty"`
	ConfigMode      AppConfigMode `json:"configMode,omitempty"`
	ConfigTestURL   string        `json:"configTestUrl,omitempty"`
	ProcessName     string        `json:"processName,omitempty"`
	MatchedAppName  string        `json:"matchedAppName,omitempty"`
}

// ConnectionLog records a single TCP connection handled by the middle layer.
type ConnectionLog struct {
	ID              string     `json:"id"`
	Timestamp       time.Time  `json:"timestamp"`
	Protocol        string     `json:"protocol"` // "HTTP", "SOCKS5", or "TCP"
	ClientAddr      string     `json:"clientAddr"`
	ProcessName     string     `json:"processName,omitempty"`
	TargetHost      string     `json:"targetHost"`
	TargetPort      string     `json:"targetPort"`
	ResolvedIP      string     `json:"resolvedIp,omitempty"`
	Action          RuleAction `json:"action"`
	Reason          string     `json:"reason"`
	OutboundName    string     `json:"outboundName"`
	OutboundLocalIP string     `json:"outboundLocalIp,omitempty"`
	BytesSent       int64      `json:"bytesSent"`
	BytesReceived   int64      `json:"bytesReceived"`
	DurationMs      int64      `json:"durationMs"`
	Status          string     `json:"status"` // "active", "closed", "blocked", "error"
	Error           string     `json:"error,omitempty"`
}

// TrafficStats aggregates live counters for the active middle-layer session.
type TrafficStats struct {
	ActiveConnections int64 `json:"activeConnections"`
	TotalConnections  int64 `json:"totalConnections"`
	TunnelConnections int64 `json:"tunnelConnections"`
	DirectConnections int64 `json:"directConnections"`
	BlockedCount      int64 `json:"blockedCount"`
	TotalBytesSent    int64 `json:"totalBytesSent"`
	TotalBytesRecv    int64 `json:"totalBytesRecv"`
}

// ProbeResult represents a live real-socket connection test through the middle layer.
type ProbeResult struct {
	Query           string        `json:"query"`
	Port            string        `json:"port"`
	Decision        RouteDecision `json:"decision"`
	Reachable       bool          `json:"reachable"`
	LatencyMs       int64         `json:"latencyMs"`
	ActualLocalAddr string        `json:"actualLocalAddr,omitempty"`
	Error           string        `json:"error,omitempty"`
}

// AppTestResult represents a quick HTTP/TCP connectivity test for an AppRule's configured route/proxy.
type AppTestResult struct {
	AppID      string        `json:"appId"`
	ExeName    string        `json:"exeName"`
	TargetURL  string        `json:"targetUrl"`
	Decision   RouteDecision `json:"decision"`
	Reachable  bool          `json:"reachable"`
	StatusCode int           `json:"statusCode,omitempty"`
	StatusText string        `json:"statusText,omitempty"`
	LatencyMs  int64         `json:"latencyMs"`
	Error      string        `json:"error,omitempty"`
}
