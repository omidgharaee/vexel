#requires -Version 5.1
<#
.SYNOPSIS
  One-click Vexel enterprise/desktop installer (PowerShell).
  Copies Vexel.exe to Program Files, registers VexelService (one-time Admin with locked-down ACLs),
  and creates Start Menu & Desktop shortcuts so standard users never need Admin again.
#>
param(
    [string]$SourceExe = "",
    [string]$InstallDir = "$env:ProgramFiles\Vexel",
    [switch]$NoDesktopShortcut,
    [switch]$NoLaunch
)

$ErrorActionPreference = "Stop"

# Normalize trailing backslashes so Win32 CommandLineToArgvW quote escaping never breaks.
$InstallDir = $InstallDir.Trim().TrimEnd('\', '/')
if ($SourceExe) { $SourceExe = $SourceExe.Trim().TrimEnd('\', '/') }

# Self-elevate once if not running as Administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($SourceExe) { $argList += @("-SourceExe", "`"$SourceExe`"") }
    if ($InstallDir) { $argList += @("-InstallDir", "`"$InstallDir`"") }
    if ($NoDesktopShortcut) { $argList += "-NoDesktopShortcut" }
    if ($NoLaunch) { $argList += "-NoLaunch" }
    $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru
    exit $p.ExitCode
}

if (-not $SourceExe) {
    $candidates = @(
        (Join-Path $PSScriptRoot "Vexel.exe"),
        (Join-Path $PSScriptRoot "..\dist\Vexel.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $SourceExe = (Resolve-Path $c).Path; break }
    }
}
if (-not $SourceExe -or -not (Test-Path $SourceExe)) {
    throw "Vexel.exe not found. Pass -SourceExe <path-to-Vexel.exe> or run build.ps1 first."
}

$targetExe = Join-Path $InstallDir "Vexel.exe"

Write-Host "Stopping running Vexel instances gracefully..." -ForegroundColor Cyan
if (Test-Path $targetExe) {
    # Close running GUI cleanly so System Proxy / routes are restored instead of killed abruptly.
    Get-Process -Name "Vexel" -ErrorAction SilentlyContinue | ForEach-Object {
        $null = $_.CloseMainWindow()
    }
    Start-Sleep -Milliseconds 1200
}
Get-Process -Name "Vexel" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -LiteralPath $SourceExe -Destination $targetExe -Force

Write-Host "Installing Vexel Background Service (Automatic start + hardened ACLs + Named Pipe IPC)..." -ForegroundColor Cyan
$proc = Start-Process -FilePath $targetExe -ArgumentList "--install-service" -Wait -PassThru -WindowStyle Hidden
if ($proc.ExitCode -ne 0) {
    throw "Vexel --install-service failed with exit code $($proc.ExitCode)"
}

# Create Start Menu & Desktop shortcuts
$wsh = New-Object -ComObject WScript.Shell
$startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Vexel"
New-Item -ItemType Directory -Path $startMenuDir -Force | Out-Null
$smLink = $wsh.CreateShortcut((Join-Path $startMenuDir "Vexel.lnk"))
$smLink.TargetPath = $targetExe
$smLink.WorkingDirectory = $InstallDir
$smLink.IconLocation = "$targetExe,0"
$smLink.Save()

if (-not $NoDesktopShortcut) {
    $deskLink = $wsh.CreateShortcut((Join-Path ([Environment]::GetFolderPath("CommonDesktopDirectory")) "Vexel.lnk"))
    $deskLink.TargetPath = $targetExe
    $deskLink.WorkingDirectory = $InstallDir
    $deskLink.IconLocation = "$targetExe,0"
    $deskLink.Save()
}

Write-Host "Vexel installed successfully to $InstallDir and VexelService is running!" -ForegroundColor Green
if (-not $NoLaunch) {
    # Launch de-elevated via explorer.exe so the GUI runs under the standard user's token/HKCU.
    Start-Process -FilePath "explorer.exe" -ArgumentList "`"$targetExe`""
}
