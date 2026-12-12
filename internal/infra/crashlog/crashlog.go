// Package crashlog provides crash/panic logging and panic-safe goroutine helpers so that
// unexpected failures are recorded to disk (for diagnosis) instead of silently killing the process.
package crashlog

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"
)

const maxLogBytes = 2 << 20 // rotate at 2 MB

var (
	mu      sync.Mutex
	logFile *os.File
)

// Init opens (and rotates) dir/name, routes the standard logger to it, and registers it as the
// Go runtime crash output so fatal panics/runtime errors from ANY goroutine are written with stacks.
// It returns the absolute log file path (empty on failure). Safe to call once per process.
func Init(dir, name, component, version string) string {
	if dir == "" {
		return ""
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	path := filepath.Join(dir, name)
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogBytes {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return ""
	}
	mu.Lock()
	logFile = f
	mu.Unlock()

	log.SetOutput(f)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	log.Printf("==== %s %s started (pid %d) ====", component, version, os.Getpid())
	return path
}

// Recover must be deferred; it swallows a panic, logging its value and stack trace.
func Recover(where string) {
	if r := recover(); r != nil {
		logPanic(where, r)
	}
}

// Go runs fn in a new goroutine that can never crash the process; panics are logged.
func Go(where string, fn func()) {
	go func() {
		defer Recover(where)
		fn()
	}()
}

// Loop runs fn repeatedly in the current goroutine, restarting it after a short backoff if it panics,
// until fn returns normally (e.g. on context cancellation). Ideal for long-lived monitor loops.
func Loop(where string, fn func()) {
	for {
		panicked := func() (p bool) {
			defer func() {
				if r := recover(); r != nil {
					logPanic(where, r)
					p = true
				}
			}()
			fn()
			return false
		}()
		if !panicked {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

func logPanic(where string, r any) {
	msg := fmt.Sprintf("PANIC recovered in %s: %v\n%s", where, r, debug.Stack())
	log.Print(msg)
	mu.Lock()
	if logFile != nil {
		_ = logFile.Sync()
	}
	mu.Unlock()
}
