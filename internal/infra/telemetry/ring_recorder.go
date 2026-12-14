package telemetry

import (
	"sync"

	"tunnelrouter/internal/domain"
)

// RingRecorder implements ports.TrafficRecorder with an O(1) circular ring buffer.
type RingRecorder struct {
	mu       sync.RWMutex
	capacity int
	entries  []domain.ConnectionLog
	head     int // next write position in circular buffer
	count    int // number of populated entries (<= capacity)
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
		entries:  make([]domain.ConnectionLog, capacity),
		index:    make(map[string]int, capacity),
	}
}

// RecordStart registers a newly accepted connection in O(1) time without slice shifting.
func (r *RingRecorder) RecordStart(entry domain.ConnectionLog) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.stats.TotalConnections++
	switch entry.Action {
	case domain.ActionTunnel, domain.ActionProxy, domain.ActionConfig:
		r.stats.TunnelConnections++
	case domain.ActionDirect:
		r.stats.DirectConnections++
	case domain.ActionBlock:
		r.stats.BlockedCount++
	}
	if entry.Status == "active" {
		r.stats.ActiveConnections++
	}

	if r.count == r.capacity {
		evicted := r.entries[r.head]
		if evicted.ID != "" {
			delete(r.index, evicted.ID)
		}
	} else {
		r.count++
	}

	r.entries[r.head] = entry
	if entry.ID != "" {
		r.index[entry.ID] = r.head
	}
	r.head = (r.head + 1) % r.capacity
}

// RecordFinish updates a tracked connection upon completion or error in O(1) time.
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

	n := r.count
	if limit > 0 && limit < n {
		n = limit
	}
	logs := make([]domain.ConnectionLog, 0, n)
	for i := 0; i < n; i++ {
		pos := (r.head - 1 - i + r.capacity) % r.capacity
		logs = append(logs, r.entries[pos])
	}
	return r.stats, logs
}

// Clear resets recent connection logs and transfer counters while preserving active connection count.
func (r *RingRecorder) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()

	active := r.stats.ActiveConnections
	clear(r.entries)
	r.head = 0
	r.count = 0
	r.index = make(map[string]int, r.capacity)
	r.stats = domain.TrafficStats{ActiveConnections: active}
}
