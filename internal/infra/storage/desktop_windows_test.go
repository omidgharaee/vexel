//go:build windows

package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"tunnelrouter/internal/domain"
)

func TestDesktopStoresIsolateProfiles(t *testing.T) {
	admin, adminRoaming, shared := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("LocalAppData", admin)
	t.Setenv("AppData", adminRoaming)
	t.Setenv("ProgramData", shared)
	writeConfig := func(root, language string) {
		cfg := domain.DefaultConfig()
		cfg.Language = language
		if err := NewPortableJSONRepository(filepath.Join(root, "Vexel", defaultConfigFileName)).Save(cfg); err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []string{admin, adminRoaming, shared} {
		writeConfig(root, "admin-only")
	}
	local, roaming := t.TempDir(), t.TempDir()
	writeConfig(roaming, "fa")
	calls := 0
	scope := func(fn func() error) error { calls++; return fn() }
	repo, countries, err := NewDesktopStores(local, roaming, scope)
	if err != nil {
		t.Fatal(err)
	}
	if repo.Path() != filepath.Join(local, "Vexel", defaultConfigFileName) || countries.dir != filepath.Join(local, "Vexel", "Countries") {
		t.Fatal("unexpected configuration or country cache path")
	}
	cfg, err := repo.Load()
	if err != nil || cfg.Language != "fa" {
		t.Fatalf("missing own roaming configuration: %v", err)
	}
	cfg.Language = "en"
	if err := repo.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := countries.LoadCountry("IR"); !os.IsNotExist(err) {
		t.Fatalf("unexpected cache result: %v", err)
	}
	if calls != 4 {
		t.Fatalf("expected scoped initialization, load, save, country read, got %d calls", calls)
	}
	existing, _, err := NewDesktopStores(local, roaming, scope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := existing.Load(); err != nil || got.Language != "en" {
		t.Fatal("replaced existing local config")
	}
	other, _, err := NewDesktopStores(t.TempDir(), t.TempDir(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other.Path()); !os.IsNotExist(err) {
		t.Fatal("migrated another user's settings")
	}
	if got, err := NewPortableJSONRepository("").Load(); err != nil || got.Language != "admin-only" {
		t.Fatal("modified administrator profile")
	}
}

func TestDesktopStoresNoAdminFallback(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(bad, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	scope := func(fn func() error) error { return fn() }
	roaming := t.TempDir()
	repo, _, err := NewDesktopStores(bad, roaming, scope)
	if err != nil || repo.Path() != filepath.Join(roaming, "Vexel", defaultConfigFileName) {
		t.Fatalf("roaming fallback: %v", err)
	}
	if _, _, err := NewDesktopStores(bad, bad, scope); err == nil {
		t.Fatal("used a non-user directory")
	}
	deny := func(func() error) error { return os.ErrPermission }
	if _, _, err := NewDesktopStores(t.TempDir(), roaming, deny); !errors.Is(err, os.ErrPermission) {
		t.Fatal("ignored impersonation failure")
	}
}

func TestUnreadableDPAPIConfigIsPreserved(t *testing.T) {
	path := filepath.Join(t.TempDir(), defaultConfigFileName)
	cfg := domain.DefaultConfig()
	cfg.UpstreamTunnelURL = "dpapi:v1:YWJj"
	repo := NewPortableJSONRepository(path)
	if err := repo.Save(cfg); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Load(); err == nil {
		t.Fatal("accepted unusable DPAPI ciphertext")
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != string(original) {
		t.Fatal("modified unreadable config")
	}
}
