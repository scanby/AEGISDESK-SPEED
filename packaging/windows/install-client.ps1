param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\AegisDesk Client",
    [switch]$System,
    [switch]$Silent
)

$ErrorActionPreference = 'Stop'
if ($System) { $InstallDir = "$env:ProgramFiles\AegisDesk Client" }

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
function Say([string]$text) { if (-not $Silent) { Write-Host $text } }

Say "Instalando AegisDesk CLIENT en: $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

foreach ($name in @('aegis.exe','aegis-ui.exe','uninstall-client.ps1','README.md','INSTALL.md','PRODUCTO_SOPORTE.md')) {
    $item = Join-Path $source $name
    if (Test-Path $item) { Copy-Item $item $InstallDir -Force }
}

$config = Join-Path $InstallDir 'client.json'
if (-not (Test-Path $config)) {
    '{"mode":"client","history":false,"version":"0.2.0"}' | Set-Content $config -Encoding ascii
}

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell

$main = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk Cliente.lnk'))
$main.TargetPath = Join-Path $InstallDir 'aegis-ui.exe'
$main.WorkingDirectory = $InstallDir
$main.Description = 'AegisDesk Cliente - conexion 1 a 1 sin registro'
$main.Save()

$desktop = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'AegisDesk Cliente.lnk'))
$desktop.TargetPath = Join-Path $InstallDir 'aegis-ui.exe'
$desktop.WorkingDirectory = $InstallDir
$desktop.Description = 'AegisDesk Cliente'
$desktop.Save()

# Entrada de desinstalacion sin necesidad de permisos de administrador.
$uninstall = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisDeskClient'
New-Item -Path $uninstall -Force | Out-Null
Set-ItemProperty -Path $uninstall -Name 'DisplayName' -Value 'AegisDesk Client'
Set-ItemProperty -Path $uninstall -Name 'DisplayVersion' -Value '0.2.0'
Set-ItemProperty -Path $uninstall -Name 'Publisher' -Value 'AEGISDESK SPEED'
Set-ItemProperty -Path $uninstall -Name 'UninstallString' -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\uninstall-client.ps1`""
Set-ItemProperty -Path $uninstall -Name 'InstallLocation' -Value $InstallDir

Say 'Cliente instalado correctamente.'
Say "Abrir: $InstallDir\aegis-ui.exe"
