//go:build windows

package gui

import (
	"testing"
	"time"
	"unsafe"
)

func TestSplashWindowStructAndLifecycle(t *testing.T) {
	if got := unsafe.Sizeof(wndClassExW{}); got != 80 {
		t.Fatalf("sizeof(wndClassExW) = %d, want 80", got)
	}

	splash := ShowSplash("Vexel", "در حال بارگذاری...", 0)
	time.Sleep(150 * time.Millisecond)
	splash.Close()
	// Calling Close twice must be idempotent and never block.
	splash.Close()
}
