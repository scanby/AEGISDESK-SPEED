param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\AEGISDESK SPEED",
    [switch]$System
)

$ErrorActionPreference = 'Stop'

if ($System) {
    $InstallDir = "$env:ProgramFiles\AEGISDESK SPEED"
}

Write-Host "Desinstalando AEGISDESK SPEED de: $InstallDir"

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
$shortcut = Join-Path $startMenu 'AEGISDESK SPEED.lnk'
if (Test-Path $shortcut) {
    Remove-Item $shortcut -Force
}

if (Test-Path $InstallDir) {
    Remove-Item $InstallDir -Recurse -Force
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -like "*$InstallDir*") {
    $newPath = ($userPath -split ';' | Where-Object { $_ -ne $InstallDir }) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
}

Write-Host 'Desinstalación completada.'
