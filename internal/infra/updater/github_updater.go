package updater

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
)

const defaultAPIBaseURL = "https://api.github.com"

// ReleaseEd25519PubKeyHex can be injected at build time via -ldflags
// "-X tunnelrouter/internal/infra/updater.ReleaseEd25519PubKeyHex=<64-hex-chars>"
// to require cryptographic Ed25519 signatures over release checksums.txt.
var ReleaseEd25519PubKeyHex = ""

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	Body        string        `json:"body"`
	HTMLURL     string        `json:"html_url"`
	PublishedAt string        `json:"published_at"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

type githubTag struct {
	Name string `json:"name"`
}

// GitHubUpdater checks GitHub Releases/tags and verifies & installs updates.
type GitHubUpdater struct {
	repo       string
	apiBaseURL string
	pubKeyHex  string
	checkHTTP  *http.Client
	dlHTTP     *http.Client
}

// NewGitHubUpdater creates a GitHubUpdater for the given owner/repo (defaults to domain.DefaultGitHubRepo).
func NewGitHubUpdater(repo string) *GitHubUpdater {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		repo = domain.DefaultGitHubRepo
	}
	return &GitHubUpdater{
		repo:       repo,
		apiBaseURL: defaultAPIBaseURL,
		pubKeyHex:  strings.TrimSpace(ReleaseEd25519PubKeyHex),
		checkHTTP:  &http.Client{Timeout: 10 * time.Second},
		dlHTTP:     &http.Client{Timeout: 5 * time.Minute},
	}
}

// WithAPIBaseURL overrides the GitHub API endpoint (used in tests).
func (u *GitHubUpdater) WithAPIBaseURL(baseURL string) *GitHubUpdater {
	u.apiBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return u
}

// WithEd25519PublicKey configures a hex-encoded 32-byte Ed25519 public key for signature verification.
func (u *GitHubUpdater) WithEd25519PublicKey(pubKeyHex string) *GitHubUpdater {
	u.pubKeyHex = strings.TrimSpace(pubKeyHex)
	return u
}

// CheckLatest fetches the latest stable GitHub Release (or tag fallback) and compares semver against currentVersion.
func (u *GitHubUpdater) CheckLatest(ctx context.Context, currentVersion string) (domain.UpdateInfo, error) {
	if strings.TrimSpace(currentVersion) == "" {
		currentVersion = domain.AppVersion
	}
	curNorm := domain.NormalizeSemver(currentVersion)
	now := time.Now().Unix()

	relURL := fmt.Sprintf("%s/repos/%s/releases/latest", u.apiBaseURL, u.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relURL, nil)
	if err != nil {
		return domain.UpdateInfo{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Vexel-Updater/"+curNorm)

	resp, err := u.checkHTTP.Do(req)
	if err != nil {
		return domain.UpdateInfo{}, fmt.Errorf("failed to contact GitHub releases: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return u.checkLatestTagFallback(ctx, curNorm, now)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return domain.UpdateInfo{}, fmt.Errorf("GitHub API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return domain.UpdateInfo{}, fmt.Errorf("failed to decode GitHub release JSON: %w", err)
	}

	latestNorm := domain.NormalizeSemver(rel.TagName)
	info := domain.UpdateInfo{
		CurrentVersion:  curNorm,
		LatestVersion:   latestNorm,
		TagName:         rel.TagName,
		ReleaseName:     rel.Name,
		ReleaseNotes:    rel.Body,
		ReleaseURL:      rel.HTMLURL,
		PublishedAt:     rel.PublishedAt,
		UpdateAvailable: latestNorm != "" && domain.CompareSemver(curNorm, latestNorm) < 0,
		CheckedAtUnix:   now,
	}

	var zipAsset *githubAsset
	for i := range rel.Assets {
		a := rel.Assets[i]
		lower := strings.ToLower(a.Name)
		if lower == "checksums.txt" || strings.HasSuffix(lower, "checksums.txt") {
			info.ChecksumURL = a.BrowserDownloadURL
		} else if lower == "vexel.exe" {
			info.AssetName = a.Name
			info.AssetSize = a.Size
			info.DownloadURL = a.BrowserDownloadURL
			info.AssetDigest = a.Digest
		} else if zipAsset == nil && strings.HasSuffix(lower, ".zip") && strings.Contains(lower, "windows") {
			cp := a
			zipAsset = &cp
		}
	}
	if info.DownloadURL == "" && zipAsset != nil {
		info.AssetName = zipAsset.Name
		info.AssetSize = zipAsset.Size
		info.DownloadURL = zipAsset.BrowserDownloadURL
		info.AssetDigest = zipAsset.Digest
	}
	return info, nil
}

func (u *GitHubUpdater) checkLatestTagFallback(ctx context.Context, curNorm string, now int64) (domain.UpdateInfo, error) {
	tagsURL := fmt.Sprintf("%s/repos/%s/tags?per_page=1", u.apiBaseURL, u.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tagsURL, nil)
	if err != nil {
		return domain.UpdateInfo{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Vexel-Updater/"+curNorm)

	resp, err := u.checkHTTP.Do(req)
	if err != nil {
		return domain.UpdateInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return domain.UpdateInfo{
			CurrentVersion:  curNorm,
			LatestVersion:   curNorm,
			TagName:         "v" + curNorm,
			UpdateAvailable: false,
			CheckedAtUnix:   now,
		}, nil
	}

	var tags []githubTag
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&tags); err != nil || len(tags) == 0 {
		return domain.UpdateInfo{
			CurrentVersion:  curNorm,
			LatestVersion:   curNorm,
			TagName:         "v" + curNorm,
			UpdateAvailable: false,
			CheckedAtUnix:   now,
		}, nil
	}

	tag := tags[0].Name
	latestNorm := domain.NormalizeSemver(tag)
	return domain.UpdateInfo{
		CurrentVersion:  curNorm,
		LatestVersion:   latestNorm,
		TagName:         tag,
		ReleaseURL:      fmt.Sprintf("https://github.com/%s/releases/tag/%s", u.repo, tag),
		UpdateAvailable: latestNorm != "" && domain.CompareSemver(curNorm, latestNorm) < 0,
		CheckedAtUnix:   now,
	}, nil
}

func updateStageRootDir() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "Vexel", "updates")
	}
	return filepath.Join(os.TempDir(), "vexel-updates")
}

// DownloadAndVerify downloads the release executable (or zip archive) into an unpredictable private
// staging folder, strictly verifies SHA-256 (fail-closed) + optional Ed25519 signature + PE header,
// and returns the staged Vexel.exe path ready for native replacement.
func (u *GitHubUpdater) DownloadAndVerify(ctx context.Context, info domain.UpdateInfo, onProgress func(downloaded, total int64)) (string, error) {
	if strings.TrimSpace(info.DownloadURL) == "" {
		return "", fmt.Errorf("release has no downloadable Windows binary asset")
	}

	assetName := strings.TrimSpace(info.AssetName)
	if assetName == "" {
		assetName = "Vexel.exe"
	}

	// Fail closed BEFORE downloading large binaries if no trusted SHA-256 checksum can be resolved.
	expectedSHA, err := u.resolveExpectedSHA256(ctx, info, assetName)
	if err != nil {
		return "", fmt.Errorf("update integrity check failed (refusing unverified download): %w", err)
	}

	rootDir := updateStageRootDir()
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return "", fmt.Errorf("failed to prepare update root directory: %w", err)
	}
	stageDir, err := os.MkdirTemp(rootDir, "stage-*")
	if err != nil {
		return "", fmt.Errorf("failed to create isolated staging directory: %w", err)
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(stageDir)
		}
	}()

	rawPath := filepath.Join(stageDir, filepath.Base(assetName))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.DownloadURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Vexel-Updater/"+domain.NormalizeSemver(info.CurrentVersion))

	resp, err := u.dlHTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download server returned HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = info.AssetSize
	}

	out, err := os.OpenFile(rawPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("failed to create staged file: %w", err)
	}

	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	var downloaded int64
	var copyErr error
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := out.Write(buf[:n]); wErr != nil {
				copyErr = wErr
				break
			}
			_, _ = hasher.Write(buf[:n])
			downloaded += int64(n)
			if onProgress != nil {
				onProgress(downloaded, total)
			}
		}
		if rErr != nil {
			if rErr != io.EOF {
				copyErr = rErr
			}
			break
		}
	}
	_ = out.Sync()
	_ = out.Close()
	if copyErr != nil {
		return "", fmt.Errorf("download interrupted: %w", copyErr)
	}

	actualSHA := strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(strings.ToLower(expectedSHA))) != 1 {
		return "", fmt.Errorf("checksum mismatch for %s (got %s, want %s)", assetName, actualSHA, expectedSHA)
	}

	finalExe := rawPath
	if strings.HasSuffix(strings.ToLower(rawPath), ".zip") {
		extracted, err := extractExeFromZip(rawPath, stageDir)
		if err != nil {
			return "", err
		}
		finalExe = extracted
	}

	if err := verifyPEHeader(finalExe); err != nil {
		return "", err
	}
	cleanupDir = false
	return finalExe, nil
}

func (u *GitHubUpdater) resolveExpectedSHA256(ctx context.Context, info domain.UpdateInfo, assetName string) (string, error) {
	// If an Ed25519 release public key is configured, require checksums.txt + checksums.txt.sig.
	if u.pubKeyHex != "" {
		if strings.TrimSpace(info.ChecksumURL) == "" {
			return "", fmt.Errorf("release missing checksums.txt required for Ed25519 verification")
		}
		rawChecksums, err := u.fetchSmallAsset(ctx, info.ChecksumURL, info.CurrentVersion)
		if err != nil {
			return "", fmt.Errorf("failed to download checksums.txt: %w", err)
		}
		rawSig, err := u.fetchSmallAsset(ctx, info.ChecksumURL+".sig", info.CurrentVersion)
		if err != nil {
			return "", fmt.Errorf("failed to download checksums.txt.sig: %w", err)
		}
		if err := verifyEd25519Signature(u.pubKeyHex, rawChecksums, rawSig); err != nil {
			return "", err
		}
		if sum, ok := parseChecksumForAsset(rawChecksums, assetName); ok {
			return sum, nil
		}
		return "", fmt.Errorf("no SHA-256 entry for %s in signed checksums.txt", assetName)
	}

	if strings.HasPrefix(strings.ToLower(info.AssetDigest), "sha256:") {
		h := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(info.AssetDigest), "sha256:"))
		if len(h) == 64 && isHexString(h) {
			return h, nil
		}
	}
	if strings.TrimSpace(info.ChecksumURL) == "" {
		return "", fmt.Errorf("release provides neither asset sha256 digest nor checksums.txt")
	}

	rawChecksums, err := u.fetchSmallAsset(ctx, info.ChecksumURL, info.CurrentVersion)
	if err != nil {
		return "", fmt.Errorf("failed to fetch checksums.txt: %w", err)
	}
	if sum, ok := parseChecksumForAsset(rawChecksums, assetName); ok {
		return sum, nil
	}
	return "", fmt.Errorf("no SHA-256 checksum found for %s in checksums.txt", assetName)
}

func (u *GitHubUpdater) fetchSmallAsset(ctx context.Context, rawURL, curVer string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vexel-Updater/"+domain.NormalizeSemver(curVer))
	resp, err := u.checkHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<10))
}

func parseChecksumForAsset(raw []byte, assetName string) (string, bool) {
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 {
			sum := strings.ToLower(strings.TrimSpace(fields[0]))
			name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
			if len(sum) == 64 && isHexString(sum) && strings.EqualFold(filepath.Base(name), filepath.Base(assetName)) {
				return sum, true
			}
		}
	}
	return "", false
}

func verifyEd25519Signature(pubKeyHex string, payload, rawSig []byte) error {
	pubBytes, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid embedded Ed25519 public key")
	}
	sigText := strings.TrimSpace(string(rawSig))
	var sigBytes []byte
	if len(rawSig) == ed25519.SignatureSize {
		sigBytes = rawSig
	} else if dec, err := hex.DecodeString(sigText); err == nil && len(dec) == ed25519.SignatureSize {
		sigBytes = dec
	} else if dec, err := base64.StdEncoding.DecodeString(sigText); err == nil && len(dec) == ed25519.SignatureSize {
		sigBytes = dec
	} else {
		return fmt.Errorf("invalid Ed25519 signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), payload, sigBytes) {
		return fmt.Errorf("Ed25519 signature verification failed")
	}
	return nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return strings.ToLower(hex.EncodeToString(h.Sum(nil))), nil
}

func extractExeFromZip(zipPath, destDir string) (string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("failed to open zip archive: %w", err)
	}
	defer func() { _ = r.Close() }()

	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Base(f.Name), "Vexel.exe") {
			rc, err := f.Open()
			if err != nil {
				return "", err
			}
			outPath := filepath.Join(destDir, "Vexel-extracted.exe")
			out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				_ = rc.Close()
				return "", err
			}
			_, copyErr := io.Copy(out, io.LimitReader(rc, 256<<20))
			_ = rc.Close()
			_ = out.Sync()
			_ = out.Close()
			if copyErr != nil {
				return "", copyErr
			}
			return outPath, nil
		}
	}
	return "", fmt.Errorf("Vexel.exe not found inside %s", filepath.Base(zipPath))
}

func verifyPEHeader(exePath string) error {
	f, err := os.Open(exePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("downloaded file is empty or unreadable: %w", err)
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return fmt.Errorf("downloaded file is not a valid Windows executable")
	}
	return nil
}
