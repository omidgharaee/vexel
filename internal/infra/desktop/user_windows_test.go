//go:build windows

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/storage"
)

func TestShellSession(t *testing.T) {
	if windows.GetShellWindow() == 0 {
		t.Skip("no interactive Windows shell")
	}
	user, err := OpenShell()
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	local, roaming, err := user.AppData()
	if err != nil || !filepath.IsAbs(local) || !filepath.IsAbs(roaming) {
		t.Fatalf("desktop AppData resolution: %v", err)
	}
	shell, err := user.primary.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sentinel := errors.New("operation failed")
	err = user.Do(func() error {
		current, err := windows.GetCurrentThreadToken().GetTokenUser()
		if err != nil {
			return err
		}
		if !current.User.Sid.Equals(shell.User.Sid) {
			t.Error("wrong desktop identity")
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	var token windows.Token
	err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token)
	if err == nil {
		token.Close()
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		t.Fatalf("thread identity leaked: %v", err)
	}
	if _, err := user.Start("relative.exe", nil, nil, false); err == nil {
		t.Fatal("accepted relative application path")
	}
	user.Close()
	if err := user.Do(func() error { t.Fatal("ran after close"); return nil }); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("unexpected error after close: %v", err)
	}
}

func TestDesktopDPAPIReopen(t *testing.T) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	user, err := duplicateUser(token)
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	local, roaming := t.TempDir(), t.TempDir()
	t.Setenv("LocalAppData", t.TempDir())
	t.Setenv("AppData", t.TempDir())
	repo, _, err := storage.NewDesktopStores(local, roaming, user.Do)
	if err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultConfig()
	cfg.UpstreamTunnelURL = "socks5://example:test-secret@127.0.0.1:8080"
	if err := repo.Save(cfg); err != nil {
		t.Fatal(err)
	}
	onDisk, err := os.ReadFile(repo.Path())
	if err != nil || strings.Contains(string(onDisk), "test-secret") || !strings.Contains(string(onDisk), "dpapi:v1:") {
		t.Fatalf("expected protected data: %v", err)
	}
	t.Setenv("LocalAppData", local)
	t.Setenv("AppData", roaming)
	plain := storage.NewPortableJSONRepository("")
	if plain.Path() != repo.Path() {
		t.Fatal("reopen changed config path")
	}
	got, err := plain.Load()
	if err != nil || got.UpstreamTunnelURL != cfg.UpstreamTunnelURL {
		t.Fatalf("desktop to ordinary: %v", err)
	}
	cfg.UpstreamTunnelURL += "/updated"
	if err := plain.Save(cfg); err != nil {
		t.Fatal(err)
	}
	got, err = repo.Load()
	if err != nil || got.UpstreamTunnelURL != cfg.UpstreamTunnelURL {
		t.Fatalf("ordinary to desktop: %v", err)
	}
	user.Close()
	if err := repo.Save(domain.DefaultConfig()); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("save fell back to process: %v", err)
	}
}

func TestDesktopChild(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() || windows.GetShellWindow() == 0 {
		t.Skip("requires an elevated test process and an interactive desktop")
	}
	user, err := OpenShell()
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	if user.primary.IsElevated() {
		t.Skip("desktop is elevated")
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	handle, err := user.Start(filepath.Join(system, "whoami.exe"), nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	var child windows.Token
	if err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &child); err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	account, err := child.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	shell, err := user.primary.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if child.IsElevated() || !account.User.Sid.Equals(shell.User.Sid) {
		t.Fatal("child did not use standard desktop identity")
	}
}
