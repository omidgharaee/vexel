package telemetry

import (
	"fmt"
	"testing"

	"tunnelrouter/internal/domain"
)

func TestRingRecorderCircularOrderAndMetrics(t *testing.T) {
	rec := NewRingRecorder(5)

	for i := 1; i <= 12; i++ {
		action := domain.ActionDirect
		switch i % 3 {
		case 0:
			action = domain.ActionConfig
		case 1:
			action = domain.ActionBlock
		}
		id := fmt.Sprintf("c-%d", i)
		rec.RecordStart(domain.ConnectionLog{
			ID:     id,
			Action: action,
			Status: "active",
		})
		rec.RecordFinish(id, 100, 250, 15, "closed", "")
	}

	stats, logs := rec.Snapshot(10)
	if stats.TotalConnections != 12 {
		t.Fatalf("TotalConnections = %d, want 12", stats.TotalConnections)
	}
	if stats.ActiveConnections != 0 {
		t.Fatalf("ActiveConnections = %d, want 0", stats.ActiveConnections)
	}
	if stats.TunnelConnections != 4 || stats.DirectConnections != 4 || stats.BlockedCount != 4 {
		t.Fatalf("unexpected action breakdown: tunnel=%d direct=%d blocked=%d (want 4/4/4)",
			stats.TunnelConnections, stats.DirectConnections, stats.BlockedCount)
	}
	if stats.TotalBytesSent != 1200 || stats.TotalBytesRecv != 3000 {
		t.Fatalf("unexpected byte totals: sent=%d recv=%d", stats.TotalBytesSent, stats.TotalBytesRecv)
	}
	if len(logs) != 5 {
		t.Fatalf("expected 5 retained ring logs, got %d", len(logs))
	}
	// Newest-first order: c-12, c-11, c-10, c-9, c-8
	for idx, wantID := range []string{"c-12", "c-11", "c-10", "c-9", "c-8"} {
		if logs[idx].ID != wantID {
			t.Fatalf("logs[%d].ID = %q, want %q", idx, logs[idx].ID, wantID)
		}
		if logs[idx].Status != "closed" || logs[idx].BytesReceived != 250 {
			t.Fatalf("logs[%d] finish fields not recorded: %+v", idx, logs[idx])
		}
	}

	// Verify active connections survive Clear().
	rec.RecordStart(domain.ConnectionLog{ID: "still-open", Action: domain.ActionTunnel, Status: "active"})
	rec.Clear()
	stats2, logs2 := rec.Snapshot(10)
	if len(logs2) != 0 || stats2.TotalConnections != 0 || stats2.ActiveConnections != 1 {
		t.Fatalf("unexpected state after Clear: stats=%+v logs=%d", stats2, len(logs2))
	}
}
