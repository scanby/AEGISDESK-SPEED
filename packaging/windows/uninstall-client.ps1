param([switch]$Silent)

$ErrorActionPreference = 'SilentlyContinue'
$installDir = Split-Path -Parent $MyInvocation.MyCommand.Path
function Say([string]$text) { if (-not $Silent) { Write-Host $text } }

Get-Process -Name 'aegis-ui','aegis' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith($installDir) } |
    Stop-Process -Force

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
Remove-Item (Join-Path $startMenu 'AegisDesk Cliente.lnk') -Force
Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'AegisDesk Cliente.lnk') -Force
Remove-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisDeskClient' -Recurse -Force
Remove-Item $installDir -Recurse -Force

Say 'AegisDesk Client desinstalado.'
