package ports

import "tunnelrouter/internal/domain"

// TrafficRecorder tracks live connections and aggregate transfer counters in memory.
type TrafficRecorder interface {
	RecordStart(entry domain.ConnectionLog)
	RecordFinish(id string, sent int64, recv int64, durationMs int64, status string, errMsg string)
	Snapshot(limit int) (domain.TrafficStats, []domain.ConnectionLog)
	Clear()
}
