package storage

import (
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countryTransport func(*http.Request) (*http.Response, error)

func (f countryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCountryDownloadAndOfflineCache(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("LocalAppData", tmpDir)
	t.Setenv("ProgramData", t.TempDir())
	store := NewCountryStore()
	status := http.StatusOK
	body := `{"countryCode":"IR","prefixes":{"ipv4":["2.144.0.0/14","2.176.0.0/12"],"ipv6":["::/0"]}}`
	store.client.Transport = countryTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/ir/aggregated.json" {
			t.Fatalf("unexpected request: %s", req.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	if _, err := store.DownloadCountry(t.Context(), "../ir"); err == nil {
		t.Fatal("accepted invalid code")
	}
	set, err := store.DownloadCountry(t.Context(), " ir ")
	if err != nil || len(set.Prefixes()) != 2 {
		t.Fatalf("download: %v, %v", set, err)
	}
	filename := filepath.Join(tmpDir, "Vexel", "Countries", "country-IR-ipv4.json")
	if raw, err := os.ReadFile(filename); err != nil || strings.Contains(string(raw), "ipv6") {
		t.Fatalf("unexpected cache %q, %v", raw, err)
	}
	for _, bad := range []string{
		`{"countryCode":"IR","prefixes":{"ipv4":[]}}`,
		`{"countryCode":"US","prefixes":{"ipv4":["1.2.3.0/24"]}}`,
		`{"countryCode":"IR","prefixes":{"ipv4":["1.2.3.0/24","0.0.0.0/0"]}}`,
		`{"countryCode":"IR","prefixes":{"ipv4":["::/0"]}}`,
		`{"countryCode":"IR","prefixes":{"ipv4":["1.2.3.0/24"]`,
	} {
		body = bad
		if _, err := store.DownloadCountry(t.Context(), "IR"); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	status = http.StatusNotFound
	if _, err := store.DownloadCountry(t.Context(), "IR"); err == nil {
		t.Fatal("expected HTTP error")
	}
	cached, err := NewCountryStore().LoadCountry("IR")
	if err != nil || !cached.Equal(set) || !cached.Contains(netip.MustParseAddr("2.145.1.1")) {
		t.Fatalf("failed refresh changed cache: %v", err)
	}
}

func TestCountryLegacyCacheMigration(t *testing.T) {
	tmpLocal := t.TempDir()
	t.Setenv("LocalAppData", tmpLocal)
	t.Setenv("ProgramData", t.TempDir())
	dir := filepath.Join(tmpLocal, "Vexel")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "country-IR-ipv4.json")
	data := []byte(`{"countryCode":"IR","prefixes":{"ipv4":["2.144.0.0/14"]}}`)
	if err := os.WriteFile(old, data, 0644); err != nil {
		t.Fatal(err)
	}
	set, err := NewCountryStore().LoadCountry("IR")
	if err != nil || !set.Contains(netip.MustParseAddr("2.145.1.1")) {
		t.Fatalf("legacy read: %v", err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("legacy file still present: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "Countries", filepath.Base(old))); err != nil || string(got) != string(data) {
		t.Fatalf("unexpected migrated cache: %q, %v", got, err)
	}
}

func TestLiveCountryDownload(t *testing.T) {
	if os.Getenv("VEXEL_TEST_IPVERSE") != "1" {
		t.Skip("set VEXEL_TEST_IPVERSE=1 to check live GitHub data")
	}
	t.Setenv("ProgramData", t.TempDir())
	store := NewCountryStore()
	for _, code := range []string{"IR", "US", "AD"} {
		set, err := store.DownloadCountry(t.Context(), code)
		if err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		cached, err := store.LoadCountry(code)
		if err != nil || !cached.Equal(set) {
			t.Fatalf("offline read for %s: %v", code, err)
		}
		t.Logf("%s: %d IPv4 ranges", code, len(set.Prefixes()))
	}
}
