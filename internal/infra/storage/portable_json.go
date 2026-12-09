package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"tunnelrouter/internal/domain"
)

const defaultConfigFileName = "vexel-config.json"

// PortableJSONRepository stores configuration in ProgramData (C:\ProgramData\Vexel\vexel-config.json)
// so settings persist across executable moves/updates, falling back to UserConfigDir or exe directory if needed.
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

func resolvePortablePath() string {
	if pd := resolveProgramDataDir(); pd != "" {
		appDir := filepath.Join(pd, "Vexel")
		if err := os.MkdirAll(appDir, 0o755); err == nil {
			ensureSharedWritableACL(appDir)
			if isDirWritable(appDir) {
				target := filepath.Join(appDir, defaultConfigFileName)
				if canModifyTarget(target) {
					migrateLegacyExeConfigIfNeeded(target)
					return target
				}
			}
		}
	}

	if cfgDir, err := os.UserConfigDir(); err == nil {
		appDir := filepath.Join(cfgDir, "Vexel")
		if err := os.MkdirAll(appDir, 0o755); err == nil && isDirWritable(appDir) {
			target := filepath.Join(appDir, defaultConfigFileName)
			migrateLegacyExeConfigIfNeeded(target)
			return target
		}
	}

	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if isDirWritable(dir) {
			return filepath.Join(dir, defaultConfigFileName)
		}
	}

	return defaultConfigFileName
}

// migrateLegacyExeConfigIfNeeded copies a previously saved TunnelRouter/NetPrism or exe-adjacent config file
// into ProgramData\Vexel on first run so existing user rules are preserved.
func migrateLegacyExeConfigIfNeeded(target string) {
	if _, err := os.Stat(target); err == nil {
		return
	}
	var candidates []string
	if pd := resolveProgramDataDir(); pd != "" {
		candidates = append(candidates,
			filepath.Join(pd, "Vexel", defaultConfigFileName),
			filepath.Join(pd, "NetPrism", "netprism-config.json"),
			filepath.Join(pd, "TunnelRouter", "tunnelrouter-config.json"),
		)
	}
	if cfgDir, err := os.UserConfigDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(cfgDir, "NetPrism", "netprism-config.json"),
			filepath.Join(cfgDir, "TunnelRouter", "tunnelrouter-config.json"),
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
		if err := os.WriteFile(target, data, 0o644); err == nil {
			return
		}
	}
}

func canModifyTarget(target string) bool {
	st, err := os.Stat(target)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	if st.IsDir() {
		return false
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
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

// Load reads and parses AppConfig from disk, returning DefaultConfig if not yet created.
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
	if ValidateCoreErr := domain.ValidateCoreMode(cfg.CoreMode); ValidateCoreErr != nil {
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

// Save atomically persists AppConfig to disk.
func (r *PortableJSONRepository) Save(cfg domain.AppConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(r.path), 0o755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize config: %w", err)
	}

	tmpPath := r.path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return fmt.Errorf("failed to write temporary config: %w", err)
	}

	if err := os.Rename(tmpPath, r.path); err != nil {
		_ = os.Remove(tmpPath)
		if errors.Is(err, os.ErrPermission) {
			if fallback := fallbackUserConfigPath(); fallback != "" && fallback != r.path {
				if mkErr := os.MkdirAll(filepath.Dir(fallback), 0o755); mkErr == nil {
					fbTmp := fallback + ".tmp"
					if wErr := os.WriteFile(fbTmp, data, 0o644); wErr == nil {
						if rnErr := os.Rename(fbTmp, fallback); rnErr == nil {
							r.path = fallback
							return nil
						}
						_ = os.Remove(fbTmp)
					}
				}
			}
		}
		return fmt.Errorf("failed to commit config file: %w", err)
	}
	ensureSharedWritableACL(filepath.Dir(r.path))
	return nil
}

func fallbackUserConfigPath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil {
		appDir := filepath.Join(cfgDir, "Vexel")
		if err := os.MkdirAll(appDir, 0o755); err == nil && isDirWritable(appDir) {
			return filepath.Join(appDir, defaultConfigFileName)
		}
	}
	return ""
}
