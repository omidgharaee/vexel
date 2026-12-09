//go:build windows

package gui

import (
	"testing"
	"unsafe"
)

func TestNotifyIconDataStructSize(t *testing.T) {
	if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
		t.Fatalf("sizeof(notifyIconDataW) = %d, want 976", got)
	}
}

func TestCreateTrayStatusIconReturnsValidHICON(t *testing.T) {
	for _, connected := range []bool{false, true} {
		hIcon := createTrayStatusIcon(connected)
		if hIcon == 0 {
			t.Fatalf("createTrayStatusIcon(%v) returned nil HICON", connected)
		}
		ret, _, _ := procDestroyIcon.Call(hIcon)
		if ret == 0 {
			t.Fatalf("DestroyIcon(%v) failed", connected)
		}
	}
}
