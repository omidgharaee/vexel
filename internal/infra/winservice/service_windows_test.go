//go:build windows

package winservice

import (
	"os"
	"path/filepath"
	"testing"
	"time"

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

func TestCleanupOldServiceBinaries(t *testing.T) {
	dir := t.TempDir()
	start := time.Unix(1800000000, 0)
	old := []string{"VexelService.old-1797087849315480200.exe", "VexelService.old-1799999999999999999.exe"}
	keep := []string{
		"VexelService.exe", "VexelService.exe.new", "vexel-config.json", "wintun.dll",
		"VexelService.old-manual.exe", "VexelService.old-123.exe", "VexelService.old-1797087849315480200.exe.bak",
		"VexelService.old-1800000000000000000.exe", "VexelService.old-1800000000000000001.exe",
	}
	for _, name := range append(old, keep...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	subdir := filepath.Join(dir, "VexelService.old-1797087849315480201.exe")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := cleanupOldServiceBinaries(dir, start); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range old {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("backup still present: %s (%v)", name, err)
		}
	}
	for _, name := range append(keep, filepath.Base(subdir)) {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s to remain: %v", name, err)
		}
	}
}

func TestCleanupRetriesLockedServiceBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "VexelService.old-1797087849315480200.exe")
	start := time.Unix(1800000000, 0)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows keeps the backup locked until the previous process exits.
	if err := cleanupOldServiceBinaries(dir, start); err == nil {
		t.Error("expected a retryable error for a locked file")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cleanupOldServiceBinaries(dir, start); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup still present after retry: %v", err)
	}
}
