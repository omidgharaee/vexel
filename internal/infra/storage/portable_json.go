package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"tunnelrouter/internal/domain"
)

const defaultConfigFileName = "vexel-config.json"

// PortableJSONRepository stores per-user configuration privately under %LOCALAPPDATA%\Vexel
// (falling back to %APPDATA%\Vexel or exe directory) with DPAPI encryption of sensitive fields
// at rest and durable fsync + atomic rename commits.
type PortableJSONRepository struct {
	mu   sync.Mutex
	path string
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
	// 1. Prefer private per-user %LOCALAPPDATA%\Vexel (avoids multi-user secret exposure & ProgramData LPE).
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		appDir := filepath.Join(base, "Vexel")
		if err := os.MkdirAll(appDir, 0o700); err == nil && isDirWritable(appDir) {
			target := filepath.Join(appDir, defaultConfigFileName)
			migrateLegacyExeConfigIfNeeded(target)
			return target
		}
	}

	// 2. Fallback to %APPDATA%\Vexel.
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		appDir := filepath.Join(cfgDir, "Vexel")
		if err := os.MkdirAll(appDir, 0o700); err == nil && isDirWritable(appDir) {
			target := filepath.Join(appDir, defaultConfigFileName)
			migrateLegacyExeConfigIfNeeded(target)
			return target
		}
	}

	// 3. Portable fallback next to executable.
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
func migrateLegacyExeConfigIfNeeded(target string) {
	if _, err := os.Stat(target); err == nil {
		return
	}
	var candidates []string
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		candidates = append(candidates,
			filepath.Join(cfgDir, "Vexel", defaultConfigFileName),
			filepath.Join(cfgDir, "NetPrism", "netprism-config.json"),
			filepath.Join(cfgDir, "TunnelRouter", "tunnelrouter-config.json"),
		)
	}
	if pd := resolveProgramDataDir(); pd != "" {
		candidates = append(candidates,
			filepath.Join(pd, "Vexel", defaultConfigFileName),
			filepath.Join(pd, "NetPrism", "netprism-config.json"),
			filepath.Join(pd, "TunnelRouter", "tunnelrouter-config.json"),
		)
	}
	if exe, err := os.Executable(); err == nil {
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
		if err := atomicWriteDurable(target, data); err == nil {
			return
		}
	}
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
	decryptConfigSecrets(&cfg)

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

	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	toDisk := cloneAndEncryptConfigSecrets(cfg)
	data, err := json.MarshalIndent(toDisk, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize config: %w", err)
	}

	if err := atomicWriteDurable(r.path, data); err != nil {
		return fmt.Errorf("failed to commit config file: %w", err)
	}
	return nil
}

func cloneAndEncryptConfigSecrets(cfg domain.AppConfig) domain.AppConfig {
	out := cfg
	out.UpstreamTunnelURL = encryptSecret(cfg.UpstreamTunnelURL)

	if len(cfg.Configs) > 0 {
		out.Configs = make([]domain.ProxyConfig, len(cfg.Configs))
		for i, c := range cfg.Configs {
			c.RawURI = encryptSecret(c.RawURI)
			out.Configs[i] = c
		}
	}
	if len(cfg.Subscriptions) > 0 {
		out.Subscriptions = make([]domain.Subscription, len(cfg.Subscriptions))
		for i, s := range cfg.Subscriptions {
			s.URL = encryptSecret(s.URL)
			out.Subscriptions[i] = s
		}
	}
	if len(cfg.AppRules) > 0 {
		out.AppRules = make([]domain.AppRule, len(cfg.AppRules))
		for i, a := range cfg.AppRules {
			a.ProxyURL = encryptSecret(a.ProxyURL)
			out.AppRules[i] = a
		}
	}
	return out
}

func decryptConfigSecrets(cfg *domain.AppConfig) {
	cfg.UpstreamTunnelURL = decryptSecret(cfg.UpstreamTunnelURL)
	for i := range cfg.Configs {
		cfg.Configs[i].RawURI = decryptSecret(cfg.Configs[i].RawURI)
	}
	for i := range cfg.Subscriptions {
		cfg.Subscriptions[i].URL = decryptSecret(cfg.Subscriptions[i].URL)
	}
	for i := range cfg.AppRules {
		cfg.AppRules[i].ProxyURL = decryptSecret(cfg.AppRules[i].ProxyURL)
	}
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
