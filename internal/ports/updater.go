package ports

import (
	"context"

	"tunnelrouter/internal/domain"
)

// AppUpdater checks GitHub Releases for newer Vexel tags, downloads & verifies binaries,
// and schedules safe self-replacement & restart on exit.
type AppUpdater interface {
	CheckLatest(ctx context.Context, currentVersion string) (domain.UpdateInfo, error)
	DownloadAndVerify(ctx context.Context, info domain.UpdateInfo, onProgress func(downloaded, total int64)) (string, error)
	ScheduleReplaceAndRestart(stagedExePath string, targetExePath string, pid int) error
}
