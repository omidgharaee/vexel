package crashlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingWriterRotatesAtRuntime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime.log")

	rw, err := newRotatingWriter(path, 128, false)
	if err != nil {
		t.Fatalf("newRotatingWriter failed: %v", err)
	}
	defer func() { _ = rw.Close() }()

	chunk := strings.Repeat("A", 80) + "\n"
	if _, err := rw.Write([]byte(chunk)); err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	if _, err := rw.Write([]byte(chunk)); err != nil {
		t.Fatalf("second write (triggers rotation) failed: %v", err)
	}
	if err := rw.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated backup file %s.1 to exist: %v", path, err)
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read active log failed: %v", err)
	}
	if len(cur) != len(chunk) {
		t.Fatalf("expected active log size %d after rotation, got %d", len(chunk), len(cur))
	}
}

func TestRecoverSwallowsPanicCleanly(t *testing.T) {
	recovered := false
	func() {
		defer func() { recovered = true }()
		defer Recover("unit-test")
		panic("boom")
	}()
	if !recovered {
		t.Fatalf("expected function to complete after Recover")
	}
}
