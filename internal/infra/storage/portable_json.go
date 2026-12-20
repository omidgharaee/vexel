package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"tunnelrouter/internal/domain"
)

const defaultConfigFileName = "vexel-config.json"

// PortableJSONRepository stores per-user configuration privately under %LOCALAPPDATA%\Vexel
// (falling back to %APPDATA%\Vexel or exe directory) with DPAPI encryption of sensitive fields
// at rest and durable fsync + atomic rename commits.
type PortableJSONRepository struct {
	mu     sync.Mutex
	path   string
	asUser userScope
}

type userScope func(func() error) error

func (s userScope) run(fn func() error) error {
	if s == nil {
		return fn()
	}
	return s(fn)
}

// NewDesktopStores never falls back to the administrator's environment, working
// directory or executable. Even migration and write probes use the desktop token.
func NewDesktopStores(local, roaming string, asUser userScope) (*PortableJSONRepository, *CountryStore, error) {
	if asUser == nil {
		return nil, nil, errors.New("desktop identity is required")
	}
	var path string
	err := asUser.run(func() error {
		var err error
		path, err = userConfigPath(local, roaming, false)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return &PortableJSONRepository{path: path, asUser: asUser}, newCountryStore(filepath.Dir(path), asUser), nil
}

// NewPortableJSONRepository resolves the best writable persistent config path.
func NewPortableJSONRepository(customPath string) *PortableJSONRepository {
	if customPath != "" {
		return &PortableJSONRepository{path: customPath}
	}
	return &PortableJSONRepository{path: resolvePortablePath()}
}

func resolveProgramDataDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return pd
	}
	if pd := os.Getenv("ALLUSERSPROFILE"); pd != "" {
		return pd
	}
	if runtime.GOOS == "windows" {
		return `C:\ProgramData`
	}
	return ""
}

// resolveUserDataDir returns the private per-user Vexel data directory (%LOCALAPPDATA%\Vexel
// or %APPDATA%\Vexel), which inherits Windows' per-user private ACL automatically.
func resolveUserDataDir() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "Vexel")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "Vexel")
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return "."
}

func resolvePortablePath() string {
	local, _ := os.UserCacheDir()
	roaming, _ := os.UserConfigDir()
	if path, err := userConfigPath(local, roaming, true); err == nil {
		return path
	}

	// Portable fallback next to executable.
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if isDirWritable(dir) {
			return filepath.Join(dir, defaultConfigFileName)
		}
	}

	return defaultConfigFileName
}

// migrateLegacyExeConfigIfNeeded copies a previously saved ProgramData/AppData/exe-adjacent config
// into the private per-user config path on first run so existing user rules & configs are preserved.
func migrateLegacyExeConfigIfNeeded(target, cfgDir string, includeShared bool) {
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		return
	}
	var candidates []string
	if filepath.IsAbs(cfgDir) {
		candidates = append(candidates,
			filepath.Join(cfgDir, "Vexel", defaultConfigFileName),
			filepath.Join(cfgDir, "NetPrism", "netprism-config.json"),
			filepath.Join(cfgDir, "TunnelRouter", "tunnelrouter-config.json"),
		)
	}
	if pd := resolveProgramDataDir(); includeShared && pd != "" {
		candidates = append(candidates,
			filepath.Join(pd, "Vexel", defaultConfigFileName),
			filepath.Join(pd, "NetPrism", "netprism-config.json"),
			filepath.Join(pd, "TunnelRouter", "tunnelrouter-config.json"),
		)
	}
	if exe, err := os.Executable(); includeShared && err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, defaultConfigFileName),
			filepath.Join(exeDir, "netprism-config.json"),
			filepath.Join(exeDir, "tunnelrouter-config.json"),
		)
	}
	for _, legacy := range candidates {
		if legacy == "" || legacy == target {
			continue
		}
		data, err := os.ReadFile(legacy)
		if err != nil || len(data) == 0 {
			continue
		}
		// A legacy file can contain secrets protected by a different account.
		// Don't install an unreadable copy that prevents the GUI from starting.
		var legacyConfig domain.AppConfig
		if json.Unmarshal(data, &legacyConfig) != nil || transformSecrets(&legacyConfig, decryptSecret) != nil {
			continue
		}
		if err := atomicWriteDurable(target, data); err == nil {
			return
		}
	}
}

func userConfigPath(local, roaming string, includeShared bool) (string, error) {
	failures := []error{errors.New("no writable AppData directory")}
	for _, root := range []string{local, roaming} {
		if !filepath.IsAbs(root) {
			continue
		}
		dir := filepath.Join(root, "Vexel")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			failures = append(failures, err)
			continue
		}
		if !isDirWritable(dir) {
			failures = append(failures, fmt.Errorf("cannot write to %s", dir))
			continue
		}
		target := filepath.Join(dir, defaultConfigFileName)
		migrateLegacyExeConfigIfNeeded(target, roaming, includeShared)
		return target, nil
	}
	return "", errors.Join(failures...)
}

func isDirWritable(dir string) bool {
	probe, err := os.CreateTemp(dir, ".vexel-write-check-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

// Path returns the active config file path.
func (r *PortableJSONRepository) Path() string {
	return r.path
}

// Load reads and parses AppConfig from disk, transparently decrypting DPAPI-protected secrets.
func (r *PortableJSONRepository) Load() (domain.AppConfig, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var cfg domain.AppConfig
	err := r.asUser.run(func() error {
		var err error
		cfg, err = r.load()
		return err
	})
	return cfg, err
}

func (r *PortableJSONRepository) load() (domain.AppConfig, error) {
	data, err := os.ReadFile(r.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return domain.DefaultConfig(), nil
		}
		return domain.DefaultConfig(), fmt.Errorf("failed to read config %s: %w", r.path, err)
	}

	cfg := domain.DefaultConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return domain.DefaultConfig(), fmt.Errorf("failed to parse config %s: %w", r.path, err)
	}
	if err := transformSecrets(&cfg, decryptSecret); err != nil {
		return domain.DefaultConfig(), fmt.Errorf("failed to load %s: %w", r.path, err)
	}

	if cfg.Rules == nil {
		cfg.Rules = []domain.Rule{}
	}
	if cfg.AppRules == nil {
		cfg.AppRules = []domain.AppRule{}
	}
	if cfg.Bridges == nil {
		cfg.Bridges = []domain.TCPBridge{}
	}
	if cfg.Configs == nil {
		cfg.Configs = []domain.ProxyConfig{}
	}
	if cfg.Subscriptions == nil {
		cfg.Subscriptions = []domain.Subscription{}
	}
	if cfg.SubAutoUpdateMinutes <= 0 {
		cfg.SubAutoUpdateMinutes = domain.DefaultSubAutoUpdateMinutes
	}
	if err := domain.ValidateCoreMode(cfg.CoreMode); err != nil {
		cfg.CoreMode = domain.CoreModeProxy
	}
	if cfg.CoreSelectionMode != domain.CoreSelectAuto && cfg.CoreSelectionMode != domain.CoreSelectManual {
		cfg.CoreSelectionMode = domain.CoreSelectAuto
	}
	if cfg.HealthCheckURL == "" {
		cfg.HealthCheckURL = domain.DefaultHealthCheckURL
	}
	if len(cfg.BlockedCountries) == 0 {
		cfg.BlockedCountries = domain.DefaultBlockedCountries()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = domain.DefaultConfig().ListenAddr
	}
	if err := domain.ValidateDefaultAction(cfg.DefaultAction); err != nil {
		cfg.DefaultAction = domain.ActionTunnel
	}
	return cfg, nil
}

// Save atomically persists AppConfig to disk with DPAPI-encrypted secrets and fsync durability.
func (r *PortableJSONRepository) Save(cfg domain.AppConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asUser.run(func() error { return r.save(cfg) })
}

func (r *PortableJSONRepository) save(cfg domain.AppConfig) error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	toDisk := cfg
	toDisk.Configs = slices.Clone(cfg.Configs)
	toDisk.Subscriptions = slices.Clone(cfg.Subscriptions)
	toDisk.AppRules = slices.Clone(cfg.AppRules)
	if err := transformSecrets(&toDisk, encryptSecret); err != nil {
		return err
	}
	data, err := json.MarshalIndent(toDisk, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize config: %w", err)
	}

	if err := atomicWriteDurable(r.path, data); err != nil {
		return fmt.Errorf("failed to commit config file: %w", err)
	}
	return nil
}

func transformSecrets(cfg *domain.AppConfig, transform func(string) (string, error)) error {
	apply := func(field *string) error {
		value, err := transform(*field)
		if err == nil {
			*field = value
		}
		return err
	}
	if err := apply(&cfg.UpstreamTunnelURL); err != nil {
		return err
	}
	for i := range cfg.Configs {
		if err := apply(&cfg.Configs[i].RawURI); err != nil {
			return err
		}
	}
	for i := range cfg.Subscriptions {
		if err := apply(&cfg.Subscriptions[i].URL); err != nil {
			return err
		}
	}
	for i := range cfg.AppRules {
		if err := apply(&cfg.AppRules[i].ProxyURL); err != nil {
			return err
		}
	}
	return nil
}

// atomicWriteDurable writes data to a unique temp file in the target directory, calls fsync
// (FlushFileBuffers on Windows), closes it, and atomically renames it into place with short
// retries to tolerate transient antivirus file scanners without switching config paths.
func atomicWriteDurable(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".vexel-cfg-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, 0o600)

	var renameErr error
	for attempt := 0; attempt < 5; attempt++ {
		renameErr = os.Rename(tmpPath, targetPath)
		if renameErr == nil {
			cleanup = false
			return nil
		}
		if !errors.Is(renameErr, os.ErrPermission) {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 25 * time.Millisecond)
	}
	return renameErr
}
