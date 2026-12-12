package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go4.org/netipx"

	"tunnelrouter/internal/domain"
)

const maxCountryBytes = 8 << 20

type CountryStore struct {
	dir    string
	client *http.Client
}

func NewCountryStore() *CountryStore {
	return &CountryStore{
		dir:    filepath.Join(resolveProgramDataDir(), "Vexel", "Countries"),
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

type countryFile struct {
	Code     string `json:"countryCode"`
	Prefixes struct {
		IPv4 []netip.Prefix `json:"ipv4"`
	} `json:"prefixes"`
}

func readCountry(r io.Reader, code string) (*countryFile, *netipx.IPSet, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxCountryBytes+1))
	if err != nil {
		return nil, nil, err
	}
	var file countryFile
	if len(data) > maxCountryBytes || json.Unmarshal(data, &file) != nil || file.Code != code || len(file.Prefixes.IPv4) == 0 {
		return nil, nil, fmt.Errorf("invalid or incomplete IPverse list for %s", code)
	}
	var builder netipx.IPSetBuilder
	for _, p := range file.Prefixes.IPv4 {
		a := p.Addr()
		if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || p.Bits() < 6 || p != p.Masked() {
			return nil, nil, fmt.Errorf("invalid public IPv4 range for %s: %s", code, p)
		}
		builder.AddPrefix(p)
	}
	set, err := builder.IPSet()
	return &file, set, err
}

func (s *CountryStore) path(code string) string {
	return filepath.Join(s.dir, "country-"+code+"-ipv4.json")
}

func (s *CountryStore) LoadCountry(raw string) (*netipx.IPSet, error) {
	code, err := domain.NormalizeCountryCode(raw)
	if err != nil {
		return nil, err
	}
	path := s.path(code)
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		// Older versions kept the cache beside vexel-config.json.
		legacy := filepath.Join(filepath.Dir(s.dir), filepath.Base(path))
		f, err = os.Open(legacy)
		if err != nil {
			return nil, err
		}
		_, set, err := readCountry(f, code)
		f.Close()
		if err == nil && os.MkdirAll(s.dir, 0755) == nil {
			// A read-only cache is still usable if the move fails.
			_ = os.Rename(legacy, path)
		}
		return set, err
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, set, err := readCountry(f, code)
	return set, err
}

func (s *CountryStore) DownloadCountry(ctx context.Context, raw string) (*netipx.IPSet, error) {
	code, err := domain.NormalizeCountryCode(raw)
	if err != nil {
		return nil, err
	}
	url := "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/" + strings.ToLower(code) + "/aggregated.json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IPverse download for %s failed (HTTP %d)", code, resp.StatusCode)
	}
	file, set, err := readCountry(resp.Body, code)
	if err != nil {
		return nil, err
	}

	// Commit only a complete, validated IPv4 list. Leave the previous file on failure.
	if err := os.MkdirAll(s.dir, 0755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(s.dir, "country-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(file)
	closeErr := tmp.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := os.Rename(tmp.Name(), s.path(code)); err != nil {
		return nil, err
	}
	return set, nil
}
