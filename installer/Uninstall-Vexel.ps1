#requires -Version 5.1
<#
.SYNOPSIS
  Cleanly uninstalls Vexel: shuts down running GUI gracefully, restores System Proxy / NRPT / Firewall / AutoStart,
  removes VexelService, shortcuts, and installed Vexel files safely.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\Vexel"
)

$ErrorActionPreference = "Stop"

$InstallDir = $InstallDir.Trim().TrimEnd('\', '/')
if (-not $InstallDir -or $InstallDir.Length -lt 4) {
    throw "Refusing to uninstall from unsafe directory: '$InstallDir'"
}
$resolvedTarget = [IO.Path]::GetFullPath($InstallDir)
$unsafeRoots = @(
    [IO.Path]::GetPathRoot($resolvedTarget).TrimEnd('\'),
    [IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\'),
    [IO.Path]::GetFullPath(${env:ProgramFiles(x86)}).TrimEnd('\'),
    [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\')
)
if ($unsafeRoots -contains $resolvedTarget.TrimEnd('\')) {
    throw "Refusing to recursively remove system directory: '$resolvedTarget'"
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $p = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-InstallDir", "`"$resolvedTarget`"") -Verb RunAs -Wait -PassThru
    exit $p.ExitCode
}

$targetExe = Join-Path $resolvedTarget "Vexel.exe"
if (Test-Path $targetExe) {
    Write-Host "Preparing clean uninstall (restoring network settings & stopping VexelService)..." -ForegroundColor Cyan
    $proc = Start-Process -FilePath $targetExe -ArgumentList "--prepare-uninstall" -Wait -PassThru -WindowStyle Hidden
    if ($proc.ExitCode -ne 0) {
        Write-Warning "Vexel --prepare-uninstall exited with code $($proc.ExitCode); continuing cleanup..."
    }
}

Get-Process -Name "Vexel" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

Remove-Item -LiteralPath (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Vexel") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath("CommonDesktopDirectory")) "Vexel.lnk") -Force -ErrorAction SilentlyContinue

# Only delete $resolvedTarget if it actually looks like a Vexel install directory.
if ((Test-Path $targetExe) -or ((Split-Path -Leaf $resolvedTarget) -ieq "Vexel")) {
    Remove-Item -LiteralPath $resolvedTarget -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "Vexel uninstalled cleanly." -ForegroundColor Green
