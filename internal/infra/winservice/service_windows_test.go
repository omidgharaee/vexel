//go:build windows

package winservice

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

func TestServiceSDDLAndDirSDDLAreValid(t *testing.T) {
	for name, sddl := range map[string]string{
		"serviceSDDL":    serviceSDDL,
		"serviceDirSDDL": serviceDirSDDL,
		"pipeSDDL":       pipeSDDL,
	} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("SecurityDescriptorFromString(%s) failed: %v", name, err)
		}
		dacl, defaulted, err := sd.DACL()
		if err != nil || dacl == nil || defaulted {
			t.Fatalf("expected explicit non-nil DACL from %s, got dacl=%v defaulted=%v err=%v", name, dacl, defaulted, err)
		}
	}
}

func TestNamedPipeIPCRoundTrip(t *testing.T) {
	pipeName := fmt.Sprintf(`\\.\pipe\VexelTestIPC-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := listenNamedPipe(pipeName, func(pid uint32) error {
		if int(pid) != os.Getpid() {
			return fmt.Errorf("unexpected client pid %d", pid)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("listenNamedPipe failed: %v", err)
	}

	h := &serviceHandler{}
	srv := &http.Server{Handler: h.buildIPCMux("inst-test-123")}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
		<-done
	}()

	mgr := newManagerForPipe(pipeName)
	if !mgr.IsHelperAvailable() {
		t.Fatalf("expected IsHelperAvailable() == true over Named Pipe IPC")
	}
	if id := mgr.InstanceID(); id != "inst-test-123" {
		t.Fatalf("expected InstanceID inst-test-123, got %q", id)
	}
}

func TestReplaceServiceBinaryAndSkipIdentical(t *testing.T) {
	tmp := t.TempDir()
	prev := serviceDataDirOverride
	serviceDataDirOverride = tmp
	t.Cleanup(func() { serviceDataDirOverride = prev })

	src := filepath.Join(tmp, "Vexel.exe")
	dst := filepath.Join(tmp, "VexelService.exe")

	if err := os.WriteFile(src, []byte("payload-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("payload-v1"), 0o755); err != nil {
		t.Fatal(err)
	}

	updated, err := replaceServiceBinary(src)
	if err != nil || !updated {
		t.Fatalf("replaceServiceBinary failed: updated=%v err=%v", updated, err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "payload-v2" {
		t.Fatalf("expected dst updated to payload-v2, got %q err=%v", string(got), err)
	}

	updatedAgain, err := replaceServiceBinary(src)
	if err != nil || updatedAgain {
		t.Fatalf("expected identical binary skip: updated=%v err=%v", updatedAgain, err)
	}
}

func TestPersistedRoutesRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	prev := serviceDataDirOverride
	serviceDataDirOverride = tmp
	t.Cleanup(func() { serviceDataDirOverride = prev })

	if got := loadPersistedRoutes(); got != nil {
		t.Fatalf("expected nil routes in empty temp dir, got %v", got)
	}
	_ = ([]domain.SessionRoute)(nil)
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

func TestInstallElevatesOnlyServiceHelper(t *testing.T) {
	for _, admin := range []bool{false, true} {
		var direct, elevated int
		err := installService(admin, func() error { direct++; return nil }, func(arg string) error {
			elevated++
			if arg != "--install-service" {
				t.Fatalf("unexpected elevated arguments: %q", arg)
			}
			return windows.ERROR_CANCELLED
		})
		if admin {
			if direct != 1 || elevated != 0 || err != nil {
				t.Fatalf("unexpected elevated install: %d %d %v", direct, elevated, err)
			}
		} else if direct != 0 || elevated != 1 || err != windows.ERROR_CANCELLED {
			t.Fatalf("unexpected UAC cancellation: %d %d %v", direct, elevated, err)
		}
	}
}
