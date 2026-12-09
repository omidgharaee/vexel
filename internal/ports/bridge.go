package ports

import (
	"context"
	"net"

	"tunnelrouter/internal/domain"
)

// BridgeDialer dials a remote host:port using an explicit routing action (direct or tunnel).
type BridgeDialer interface {
	DialByAction(ctx context.Context, action domain.RuleAction, host string, port string) (net.Conn, domain.RouteDecision, error)
}

// BridgeRuntimeState reports the live listener state and forwarding telemetry of a single TCP bridge.
type BridgeRuntimeState struct {
	Running          bool
	Error            string
	ActiveConns      int64
	TotalConns       int64
	BytesSent        int64
	BytesRecv        int64
	LastOutbound     string
	LastLocalIP      string
	LastError        string
	LastActivityUnix int64
}

// BridgeManager manages the lifecycle of local raw-TCP port-forwarding bridges.
type BridgeManager interface {
	Sync(bridges []domain.TCPBridge, dialer BridgeDialer) map[string]BridgeRuntimeState
	States() map[string]BridgeRuntimeState
	StopAll(ctx context.Context) error
}

// SessionRouteTable manages non-persistent in-memory OS routes for Transparent Session Mode.
type SessionRouteTable interface {
	AddIPv4Route(route domain.SessionRoute) error
	DeleteIPv4Route(route domain.SessionRoute) error
}

// PrivilegeManager checks and requests elevated OS privileges (only needed for Transparent Session Mode).
type PrivilegeManager interface {
	IsAdmin() bool
	ElevateSelf() error
}
