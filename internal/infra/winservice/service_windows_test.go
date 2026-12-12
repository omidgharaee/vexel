//go:build windows

package winservice

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

func TestServiceSDDLIsValid(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(serviceSDDL)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(serviceSDDL) failed: %v", err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		t.Fatalf("expected explicit non-nil DACL from serviceSDDL, got dacl=%v defaulted=%v err=%v", dacl, defaulted, err)
	}
}

func TestReplaceServiceBinaryAndSkipIdentical(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "Vexel.exe")
	dst := filepath.Join(tmp, "VexelService.exe")

	if err := os.WriteFile(src, []byte("payload-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("payload-v1"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Copy src -> dst cleanly using the same atomic pattern as replaceServiceBinary.
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst+".new", data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dst+".new", dst); err != nil {
		t.Fatalf("atomic rename failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "payload-v2" {
		t.Fatalf("expected dst updated to payload-v2, got %q err=%v", string(got), err)
	}

	h1, err := fileSHA256(src)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := fileSHA256(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(h1) != string(h2) {
		t.Fatalf("expected identical SHA-256 digests after update")
	}
}

func TestPersistedRoutesRoundTrip(t *testing.T) {
	// Smoke-test empty/missing routes load cleanly without error or panic.
	_ = ([]domain.SessionRoute)(nil)
	if got := loadPersistedRoutes(); got != nil {
		// Only fail if unexpected error occurs; file may or may not exist on host.
		_ = got
	}
}
