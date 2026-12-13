#requires -Version 5.1
<#
.SYNOPSIS
  Cleanly uninstalls VexelService, shortcuts, and installed Vexel.exe.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\Vexel"
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-InstallDir", "`"$InstallDir`"") -Verb RunAs -Wait
    exit $LASTEXITCODE
}

Get-Process -Name "Vexel" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

$targetExe = Join-Path $InstallDir "Vexel.exe"
if (Test-Path $targetExe) {
    Start-Process -FilePath $targetExe -ArgumentList "--uninstall-service" -Wait -WindowStyle Hidden
}

Remove-Item -LiteralPath (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Vexel") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath("CommonDesktopDirectory")) "Vexel.lnk") -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "Vexel uninstalled cleanly." -ForegroundColor Green
