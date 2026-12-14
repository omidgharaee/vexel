package domain

import (
	"strconv"
	"strings"
)

// AppVersion is injected at build time via -ldflags "-X tunnelrouter/internal/domain.AppVersion=x.y.z".
var AppVersion = "1.0.4"

// DefaultGitHubRepo is the canonical upstream repository used for update checks.
const DefaultGitHubRepo = "omidgharaee/vexel"

// DefaultUpdateSnoozeSeconds is 3 days (72 hours), matching the user reminder interval.
const DefaultUpdateSnoozeSeconds int64 = 3 * 24 * 60 * 60

// UpdateInfo describes the latest release check outcome from GitHub.
type UpdateInfo struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion"`
	TagName         string `json:"tagName"`
	ReleaseName     string `json:"releaseName,omitempty"`
	ReleaseNotes    string `json:"releaseNotes,omitempty"`
	ReleaseURL      string `json:"releaseUrl,omitempty"`
	PublishedAt     string `json:"publishedAt,omitempty"`
	AssetName       string `json:"assetName,omitempty"`
	AssetSize       int64  `json:"assetSize,omitempty"`
	DownloadURL     string `json:"downloadUrl,omitempty"`
	ChecksumURL     string `json:"checksumUrl,omitempty"`
	AssetDigest     string `json:"assetDigest,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
	ShouldPrompt    bool   `json:"shouldPrompt"`
	SnoozedUntil    int64  `json:"snoozedUntil,omitempty"`
	CheckedAtUnix   int64  `json:"checkedAtUnix"`
	Error           string `json:"error,omitempty"`
}

// UpdateApplyStatus reports live progress while downloading, verifying, and applying an update.
type UpdateApplyStatus struct {
	State           string `json:"state"` // "idle", "downloading", "verifying", "applying", "restarting", "error"
	ProgressPercent int    `json:"progressPercent"`
	DownloadedBytes int64  `json:"downloadedBytes"`
	TotalBytes      int64  `json:"totalBytes"`
	Error           string `json:"error,omitempty"`
}

// NormalizeSemver strips any leading 'v'/'V' and whitespace.
func NormalizeSemver(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

// CompareSemver compares two semantic version strings (e.g. "v1.0.0" vs "v1.2.0").
// Returns -1 if current < latest, 0 if equal, 1 if current > latest.
func CompareSemver(current, latest string) int {
	curBase, curPre := splitSemverParts(current)
	latBase, latPre := splitSemverParts(latest)

	for i := 0; i < 3; i++ {
		if curBase[i] < latBase[i] {
			return -1
		}
		if curBase[i] > latBase[i] {
			return 1
		}
	}

	// Pre-release has lower precedence than stable release (e.g. 1.1.0-rc1 < 1.1.0).
	if curPre == "" && latPre == "" {
		return 0
	}
	if curPre != "" && latPre == "" {
		return -1
	}
	if curPre == "" && latPre != "" {
		return 1
	}
	return comparePreRelease(curPre, latPre)
}

// comparePreRelease implements SemVer 2.0.0 §11.4 dot-separated identifier comparison
// (numeric identifiers compare numerically so rc.2 < rc.10).
func comparePreRelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		if errA == nil && errB == nil {
			if na < nb {
				return -1
			}
			return 1
		}
		if errA == nil {
			return -1 // numeric identifiers always have lower precedence than non-numeric
		}
		if errB == nil {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
		return 1
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func splitSemverParts(raw string) ([3]int, string) {
	var nums [3]int
	clean := NormalizeSemver(raw)
	if idx := strings.IndexByte(clean, '+'); idx >= 0 {
		clean = clean[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(clean, '-'); idx >= 0 {
		pre = clean[idx+1:]
		clean = clean[:idx]
	}
	parts := strings.Split(clean, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(strings.TrimSpace(parts[i]))
		if err == nil && n >= 0 {
			nums[i] = n
		}
	}
	return nums, pre
}
