package telemetry

import (
	"sync"

	"tunnelrouter/internal/domain"
)

// RingRecorder implements ports.TrafficRecorder with a bounded in-memory ring buffer.
type RingRecorder struct {
	mu       sync.RWMutex
	capacity int
	entries  []domain.ConnectionLog
	index    map[string]int
	stats    domain.TrafficStats
}

// NewRingRecorder creates a RingRecorder keeping the latest capacity connection logs.
func NewRingRecorder(capacity int) *RingRecorder {
	if capacity <= 0 {
		capacity = 150
	}
	return &RingRecorder{
		capacity: capacity,
		entries:  make([]domain.ConnectionLog, 0, capacity),
		index:    make(map[string]int, capacity),
	}
}

// RecordStart registers a newly accepted connection.
func (r *RingRecorder) RecordStart(entry domain.ConnectionLog) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.stats.TotalConnections++
	switch entry.Action {
	case domain.ActionTunnel, domain.ActionProxy:
		r.stats.TunnelConnections++
	case domain.ActionDirect:
		r.stats.DirectConnections++
	case domain.ActionBlock:
		r.stats.BlockedCount++
	}
	if entry.Status == "active" {
		r.stats.ActiveConnections++
	}

	if len(r.entries) >= r.capacity {
		evicted := r.entries[0]
		delete(r.index, evicted.ID)
		copy(r.entries, r.entries[1:])
		r.entries[len(r.entries)-1] = entry
		for i := range r.entries {
			r.index[r.entries[i].ID] = i
		}
	} else {
		r.index[entry.ID] = len(r.entries)
		r.entries = append(r.entries, entry)
	}
}

// RecordFinish updates a tracked connection upon completion or error.
func (r *RingRecorder) RecordFinish(id string, sent int64, recv int64, durationMs int64, status string, errMsg string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.stats.TotalBytesSent += sent
	r.stats.TotalBytesRecv += recv

	if idx, ok := r.index[id]; ok {
		if r.entries[idx].Status == "active" && r.stats.ActiveConnections > 0 {
			r.stats.ActiveConnections--
		}
		r.entries[idx].BytesSent = sent
		r.entries[idx].BytesReceived = recv
		r.entries[idx].DurationMs = durationMs
		r.entries[idx].Status = status
		r.entries[idx].Error = errMsg
	} else if r.stats.ActiveConnections > 0 {
		r.stats.ActiveConnections--
	}
}

// Snapshot returns current aggregate counters and the latest connection logs (newest first).
func (r *RingRecorder) Snapshot(limit int) (domain.TrafficStats, []domain.ConnectionLog) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	n := len(r.entries)
	if limit > 0 && limit < n {
		n = limit
	}
	logs := make([]domain.ConnectionLog, 0, n)
	for i := len(r.entries) - 1; i >= len(r.entries)-n; i-- {
		logs = append(logs, r.entries[i])
	}
	return r.stats, logs
}

// Clear resets recent connection logs and transfer counters while preserving active connection count.
func (r *RingRecorder) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()

	active := r.stats.ActiveConnections
	r.entries = r.entries[:0]
	r.index = make(map[string]int, r.capacity)
	r.stats = domain.TrafficStats{ActiveConnections: active}
}
