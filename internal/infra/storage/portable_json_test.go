package storage

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tunnelrouter/internal/domain"
)

func TestPortableJSONRepositoryDPAPIRoundTrip(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "vexel-config.json")
	repo := NewPortableJSONRepository(cfgPath)

	in := domain.DefaultConfig()
	in.UpstreamTunnelURL = "socks5://alice:supersecret@10.0.0.5:1080"
	in.Configs = []domain.ProxyConfig{
		{
			ID:       "cfg1",
			Name:     "Test Node",
			Protocol: "vless",
			Server:   "vpn.example.com",
			Port:     443,
			RawURI:   "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=tls#Test",
			Enabled:  true,
		},
	}
	in.Subscriptions = []domain.Subscription{
		{
			ID:      "sub1",
			Name:    "Private Sub",
			URL:     "https://sub.example.com/secret-token-xyz",
			Enabled: true,
		},
	}
	in.AppRules = []domain.AppRule{
		{
			ID:       "app1",
			ExeName:  "chrome.exe",
			Action:   domain.ActionProxy,
			ProxyURL: "http://bob:pw123@127.0.0.1:8080",
			Enabled:  true,
		},
	}

	if err := repo.Save(in); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Caller's in-memory slices must NOT be mutated by encryption.
	if strings.HasPrefix(in.Configs[0].RawURI, "dpapi:v1:") {
		t.Fatalf("Save mutated caller Configs[0].RawURI in place")
	}

	rawDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if runtime.GOOS == "windows" {
		if strings.Contains(string(rawDisk), "supersecret") || strings.Contains(string(rawDisk), "secret-token-xyz") || strings.Contains(string(rawDisk), "11111111-2222-3333-4444-555555555555") {
			t.Fatalf("secrets were written in plaintext to disk: %s", string(rawDisk))
		}
		if !strings.Contains(string(rawDisk), "dpapi:v1:") {
			t.Fatalf("expected DPAPI encrypted fields on disk")
		}
	}

	loaded, err := repo.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.UpstreamTunnelURL != in.UpstreamTunnelURL {
		t.Fatalf("UpstreamTunnelURL mismatch: got %q want %q", loaded.UpstreamTunnelURL, in.UpstreamTunnelURL)
	}
	if len(loaded.Configs) != 1 || loaded.Configs[0].RawURI != in.Configs[0].RawURI {
		t.Fatalf("RawURI mismatch: got %+v", loaded.Configs)
	}
	if len(loaded.Subscriptions) != 1 || loaded.Subscriptions[0].URL != in.Subscriptions[0].URL {
		t.Fatalf("Subscription URL mismatch: got %+v", loaded.Subscriptions)
	}
	if len(loaded.AppRules) != 1 || loaded.AppRules[0].ProxyURL != in.AppRules[0].ProxyURL {
		t.Fatalf("AppRule ProxyURL mismatch: got %+v", loaded.AppRules)
	}
}
