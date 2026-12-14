package usecase

import "tunnelrouter/internal/infra/crashlog"

// recoverPanic must be deferred inside background goroutines so an unexpected panic is logged
// and synced to the process crash log instead of terminating the whole application.
func recoverPanic(where string) {
	crashlog.Recover(where)
}
