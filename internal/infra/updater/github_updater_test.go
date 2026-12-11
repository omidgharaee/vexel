package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"tunnelrouter/internal/domain"
)

func TestCompareSemver(t *testing.T) {
	if domain.CompareSemver("1.0.0", "v1.2.0") >= 0 {
		t.Fatalf("expected 1.0.0 < v1.2.0")
	}
	if domain.CompareSemver("v1.2.0", "1.2.0") != 0 {
		t.Fatalf("expected v1.2.0 == 1.2.0")
	}
	if domain.CompareSemver("v1.3.0", "v1.2.9") <= 0 {
		t.Fatalf("expected v1.3.0 > v1.2.9")
	}
	if domain.CompareSemver("1.1.0-beta.1", "v1.1.0") >= 0 {
		t.Fatalf("expected pre-release < stable release")
	}
}

func TestGitHubUpdaterCheckAndDownloadVerify(t *testing.T) {
	fakeExe := append([]byte("MZ"), []byte("FAKE_PE_PAYLOAD_FOR_UPDATE_TEST")...)
	sum := sha256.Sum256(fakeExe)
	hexSum := hex.EncodeToString(sum[:])

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/omidgharaee/vexel/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName:     "v1.2.0",
				Name:        "Vexel v1.2.0",
				Body:        "- Added favorites & updater",
				HTMLURL:     "https://github.com/omidgharaee/vexel/releases/tag/v1.2.0",
				PublishedAt: "2026-12-10T06:00:00Z",
				Assets: []githubAsset{
					{
						Name:               "Vexel.exe",
						Size:               int64(len(fakeExe)),
						BrowserDownloadURL: srvURL + "/dl/Vexel.exe",
					},
					{
						Name:               "checksums.txt",
						Size:               64,
						BrowserDownloadURL: srvURL + "/dl/checksums.txt",
					},
				},
			})
		case "/dl/Vexel.exe":
			_, _ = w.Write(fakeExe)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(fmt.Sprintf("%s  Vexel.exe\n", hexSum)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	u := NewGitHubUpdater("omidgharaee/vexel").WithAPIBaseURL(srv.URL)
	info, err := u.CheckLatest(context.Background(), "1.0.0")
	if err != nil {
		t.Fatalf("CheckLatest failed: %v", err)
	}
	if !info.UpdateAvailable || info.LatestVersion != "1.2.0" || info.DownloadURL == "" {
		t.Fatalf("unexpected UpdateInfo: %+v", info)
	}

	var seenProgress bool
	staged, err := u.DownloadAndVerify(context.Background(), info, func(dl, tot int64) {
		if dl > 0 && tot == int64(len(fakeExe)) {
			seenProgress = true
		}
	})
	if err != nil {
		t.Fatalf("DownloadAndVerify failed: %v", err)
	}
	defer func() { _ = os.RemoveAll(staged) }()
	if !seenProgress {
		t.Fatalf("expected progress callback during download")
	}

	// Verify checksum mismatch rejects tampered payload
	badInfo := info
	badInfo.AssetDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := u.DownloadAndVerify(context.Background(), badInfo, nil); err == nil {
		t.Fatalf("expected checksum mismatch error")
	}
}

func TestScheduleReplaceAndRestartReplacesTargetFile(t *testing.T) {
	tmp := t.TempDir()
	stageDir := tmp + `\stage`
	targetDir := tmp + `\target`
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staged := stageDir + `\Vexel.exe`
	target := targetDir + `\Vexel.exe`
	if err := os.WriteFile(staged, []byte("MZ_NEW_VERSION"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("MZ_OLD_VERSION"), 0o755); err != nil {
		t.Fatal(err)
	}

	u := NewGitHubUpdater("omidgharaee/vexel")
	if err := u.ScheduleReplaceAndRestart(staged, target, 0); err != nil {
		t.Fatalf("ScheduleReplaceAndRestart failed: %v", err)
	}

	// Poll up to 8s for detached PowerShell helper to copy staged -> target
	var got string
	for i := 0; i < 40; i++ {
		b, _ := os.ReadFile(target)
		if string(b) == "MZ_NEW_VERSION" {
			got = string(b)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if got != "MZ_NEW_VERSION" {
		b, _ := os.ReadFile(target)
		t.Fatalf("expected target replaced with MZ_NEW_VERSION, got %q", string(b))
	}
}
