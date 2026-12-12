package ports

import (
	"context"

	"go4.org/netipx"
	"tunnelrouter/internal/domain"
)

// CountryStore keeps downloaded IPv4 data separate from portable rule metadata.
type CountryStore interface {
	LoadCountry(code string) (*netipx.IPSet, error)
	DownloadCountry(ctx context.Context, code string) (*netipx.IPSet, error)
}

// ConfigRepository abstracts loading and saving persistent portable configuration.
type ConfigRepository interface {
	Load() (domain.AppConfig, error)
	Save(cfg domain.AppConfig) error
	Path() string
}
