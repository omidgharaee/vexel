package ports

import "tunnelrouter/internal/domain"

// ConfigRepository abstracts loading and saving persistent portable configuration.
type ConfigRepository interface {
	Load() (domain.AppConfig, error)
	Save(cfg domain.AppConfig) error
	Path() string
}
