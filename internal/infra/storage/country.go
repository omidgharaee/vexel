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
	asUser userScope
}

func NewCountryStore() *CountryStore {
	return newCountryStore(resolveUserDataDir(), nil)
}

func newCountryStore(dir string, asUser userScope) *CountryStore {
	return &CountryStore{
		dir:    filepath.Join(dir, "Countries"),
		asUser: asUser,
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
	var set *netipx.IPSet
	err := s.asUser.run(func() error {
		var err error
		set, err = s.loadCountry(raw)
		return err
	})
	return set, err
}

func (s *CountryStore) loadCountry(raw string) (*netipx.IPSet, error) {
	code, err := domain.NormalizeCountryCode(raw)
	if err != nil {
		return nil, err
	}
	path := s.path(code)
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		// 1. Legacy flat layout beside vexel-config.json in the same user directory: move into Countries/.
		flatLegacy := filepath.Join(filepath.Dir(s.dir), filepath.Base(path))
		if flatLegacy != path {
			if lf, lErr := os.Open(flatLegacy); lErr == nil {
				_, set, readErr := readCountry(lf, code)
				_ = lf.Close()
				if readErr == nil {
					if os.MkdirAll(s.dir, 0o700) == nil {
						_ = os.Rename(flatLegacy, path)
					}
					return set, nil
				}
			}
		}
		// 2. Legacy ProgramData\Vexel\Countries cache: read-only copy into user cache.
		if pd := resolveProgramDataDir(); pd != "" {
			pdLegacy := filepath.Join(pd, "Vexel", "Countries", filepath.Base(path))
			if pdLegacy != path {
				if lf, lErr := os.Open(pdLegacy); lErr == nil {
					_, set, readErr := readCountry(lf, code)
					_ = lf.Close()
					if readErr == nil {
						if os.MkdirAll(s.dir, 0o700) == nil {
							if rawBytes, rErr := os.ReadFile(pdLegacy); rErr == nil {
								_ = atomicWriteDurable(path, rawBytes)
							}
						}
						return set, nil
					}
				}
			}
		}
		return nil, os.ErrNotExist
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
	if err := s.asUser.run(func() error { return s.commitCountry(code, file) }); err != nil {
		return nil, err
	}
	return set, nil
}

func (s *CountryStore) commitCountry(code string, file *countryFile) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "country-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(file)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), s.path(code))
}
