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

const (
	maxLogBytes        = 2 << 20 // rotate at 2 MB
	loopMinBackoff     = 2 * time.Second
	loopMaxBackoff     = 60 * time.Second
	loopHealthyResetAt = 60 * time.Second
)

type rotatingWriter struct {
	mu          sync.Mutex
	path        string
	maxBytes    int64
	size        int64
	crashOutput bool
	file        *os.File
}

func newRotatingWriter(path string, maxBytes int64, crashOutput bool) (*rotatingWriter, error) {
	if maxBytes <= 0 {
		maxBytes = maxLogBytes
	}
	if st, err := os.Stat(path); err == nil && st.Size() > maxBytes {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	var curSize int64
	if st, err := f.Stat(); err == nil {
		curSize = st.Size()
	}
	return &rotatingWriter{
		path:        path,
		maxBytes:    maxBytes,
		size:        curSize,
		crashOutput: crashOutput,
		file:        f,
	}, nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.size+int64(len(p)) > w.maxBytes && w.size > 0 {
		_ = w.rotateLocked()
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Sync()
		_ = w.file.Close()
		w.file = nil
	}
	_ = os.Remove(w.path + ".1")
	_ = os.Rename(w.path, w.path+".1")
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	if w.crashOutput {
		_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	}
	return nil
}

func (w *rotatingWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	return w.file.Sync()
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.crashOutput {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
	}
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

var (
	mu      sync.Mutex
	writer  *rotatingWriter
)

// Init opens (and rotates) dir/name, routes the standard logger to a runtime-rotating writer,
// and registers it as the Go runtime crash output so fatal panics/runtime errors from ANY goroutine
// are written with stack traces without allowing unbounded log growth during long uptimes.
func Init(dir, name, component, version string) string {
	if dir == "" {
		return ""
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	path := filepath.Join(dir, name)
	rw, err := newRotatingWriter(path, maxLogBytes, true)
	if err != nil {
		return ""
	}
	mu.Lock()
	old := writer
	writer = rw
	mu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	log.SetOutput(rw)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	rw.mu.Lock()
	if rw.file != nil {
		_ = debug.SetCrashOutput(rw.file, debug.CrashOptions{})
	}
	rw.mu.Unlock()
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

// Loop runs fn repeatedly in the current goroutine, restarting it with exponential backoff
// (2s -> 60s) if it panics, until fn returns normally (e.g. on context cancellation).
func Loop(where string, fn func()) {
	backoff := loopMinBackoff
	for {
		started := time.Now()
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
		if time.Since(started) >= loopHealthyResetAt {
			backoff = loopMinBackoff
		}
		time.Sleep(backoff)
		backoff *= 2
		if backoff > loopMaxBackoff {
			backoff = loopMaxBackoff
		}
	}
}

func logPanic(where string, r any) {
	msg := fmt.Sprintf("PANIC recovered in %s: %v\n%s", where, r, debug.Stack())
	log.Print(msg)
	mu.Lock()
	w := writer
	mu.Unlock()
	if w != nil {
		_ = w.Sync()
	}
}
