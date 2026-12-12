package usecase

import (
	"log"
	"runtime/debug"
)

// recoverPanic must be deferred inside background goroutines so an unexpected panic is logged
// (to the process crash log) instead of terminating the whole application.
func recoverPanic(where string) {
	if r := recover(); r != nil {
		log.Printf("PANIC recovered in %s: %v\n%s", where, r, debug.Stack())
	}
}
