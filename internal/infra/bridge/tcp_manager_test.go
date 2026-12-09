package bridge

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/telemetry"
)

type stubBridgeDialer struct{}

func (stubBridgeDialer) DialByAction(ctx context.Context, action domain.RuleAction, host, port string) (net.Conn, domain.RouteDecision, error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	return conn, domain.RouteDecision{Action: action, OutboundName: "Ethernet"}, err
}

func TestTCPManagerForwardsRawTCP(t *testing.T) {
	// Start mock SQL/echo backend server.
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen failed: %v", err)
	}
	defer func() { _ = backend.Close() }()

	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	backendAddr := backend.Addr().(*net.TCPAddr)

	// Pick a free local port for bridge listener.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen failed: %v", err)
	}
	bridgeListen := probeLn.Addr().String()
	_ = probeLn.Close()

	rec := telemetry.NewRingRecorder(20)
	mgr := NewTCPManager(rec)
	defer func() { _ = mgr.StopAll(context.Background()) }()

	states := mgr.Sync([]domain.TCPBridge{
		{
			ID:         "sql-1",
			Name:       "SQL Server",
			ListenAddr: bridgeListen,
			TargetHost: "127.0.0.1",
			TargetPort: strconv.Itoa(backendAddr.Port),
			Action:     domain.ActionDirect,
			Enabled:    true,
		},
	}, stubBridgeDialer{})

	if !states["sql-1"].Running {
		t.Fatalf("expected bridge sql-1 to be running, got %+v", states["sql-1"])
	}

	c, err := net.DialTimeout("tcp", bridgeListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial bridge failed: %v", err)
	}
	defer c.Close()

	payload := "TDS-SQL-PACKET"
	_, _ = io.WriteString(c, payload)
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != payload {
		t.Fatalf("echo mismatch: got %q err=%v", string(buf), err)
	}
	_ = c.Close()

	stats, _ := rec.Snapshot(10)
	if stats.DirectConnections != 1 {
		t.Fatalf("expected 1 direct TCP bridge connection in telemetry, got %+v", stats)
	}
}
