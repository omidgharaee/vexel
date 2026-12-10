$ErrorActionPreference = "Stop"

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

$outDir = Join-Path $PSScriptRoot "dist"
if (-not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir | Out-Null
}

$outExe = Join-Path $outDir "Vexel.exe"
$iconPath = Join-Path $PSScriptRoot "cmd\tunnelrouter\icon.ico"
$rcPath = Join-Path $PSScriptRoot "cmd\tunnelrouter\app.rc"
$sysoPath = Join-Path $PSScriptRoot "cmd\tunnelrouter\resource_windows_amd64.syso"

if (-not (Test-Path $iconPath)) {
    Write-Host "Generating application icon..." -ForegroundColor Cyan
    go run ./tools/genicon $iconPath
}

$windres = Get-Command windres -ErrorAction SilentlyContinue
if ($windres -and (Test-Path $rcPath)) {
    Write-Host "Compiling Windows icon & version resource (.syso)..." -ForegroundColor Cyan
    & $windres.Source -F pe-x86-64 -i $rcPath -o $sysoPath
}

Write-Host "Running go vet..." -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Running unit & integration tests..." -ForegroundColor Cyan
go test -v ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$appVersion = "1.0.0"
if ($env:GITHUB_REF_NAME -and $env:GITHUB_REF_NAME -match '^v?(\d+\.\d+\.\d+.*)$') {
    $appVersion = $Matches[1]
} else {
    $gitTag = (git describe --tags --abbrev=0 2>$null)
    if ($LASTEXITCODE -eq 0 -and $gitTag) {
        $appVersion = $gitTag.Trim() -replace '^v', ''
    }
}

Write-Host "Building portable executable ($outExe, version $appVersion)..." -ForegroundColor Cyan
go build -trimpath -ldflags "-s -w -H=windowsgui -X tunnelrouter/internal/domain.AppVersion=$appVersion" -o $outExe ./cmd/tunnelrouter
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$info = Get-Item $outExe
Write-Host ("Build succeeded: {0} ({1:N2} MB)" -f $info.FullName, ($info.Length / 1MB)) -ForegroundColor Green
