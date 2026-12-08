param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\AegisDesk Server",
    [switch]$System,
    [switch]$Silent,
    [string]$Listen = '0.0.0.0:7070'
)

$ErrorActionPreference = 'Stop'
if ($System) { $InstallDir = "$env:ProgramFiles\AegisDesk Server" }

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
function Say([string]$text) { if (-not $Silent) { Write-Host $text } }

Say "Instalando AegisDesk SERVER en: $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

foreach ($name in @('aegis.exe','aegis-ui.exe','uninstall-server.ps1','README.md','INSTALL.md','PRODUCTO_SOPORTE.md')) {
    $item = Join-Path $source $name
    if (Test-Path $item) { Copy-Item $item $InstallDir -Force }
}

# Agenda local del centro de soporte (sin BOM para que Rust la lea sin problema).
$desk = Join-Path $env:APPDATA 'AegisDesk\support-desk.json'
New-Item -ItemType Directory -Force -Path (Split-Path $desk) | Out-Null
if (-not (Test-Path $desk)) { '{"devices":[]}' | Set-Content $desk -Encoding ascii }

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell

$main = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk Servidor de soporte.lnk'))
$main.TargetPath = Join-Path $InstallDir 'aegis-ui.exe'
$main.Arguments = '--server'
$main.WorkingDirectory = $InstallDir
$main.Description = 'AegisDesk Server - consola de soporte con agenda y bitacora'
$main.Save()

$headless = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk Servidor (sin interfaz).lnk'))
$headless.TargetPath = Join-Path $InstallDir 'aegis.exe'
$headless.Arguments = "support-server --listen $Listen"
$headless.WorkingDirectory = $InstallDir
$headless.Description = 'Servidor de soporte en segundo plano'
$headless.Save()

$desktop = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'AegisDesk Servidor de soporte.lnk'))
$desktop.TargetPath = Join-Path $InstallDir 'aegis-ui.exe'
$desktop.Arguments = '--server'
$desktop.WorkingDirectory = $InstallDir
$desktop.Description = 'AegisDesk Servidor de soporte'
$desktop.Save()

$uninstall = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisDeskServer'
New-Item -Path $uninstall -Force | Out-Null
Set-ItemProperty -Path $uninstall -Name 'DisplayName' -Value 'AegisDesk Server'
Set-ItemProperty -Path $uninstall -Name 'DisplayVersion' -Value '0.2.0'
Set-ItemProperty -Path $uninstall -Name 'Publisher' -Value 'AEGISDESK SPEED'
Set-ItemProperty -Path $uninstall -Name 'UninstallString' -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\uninstall-server.ps1`""
Set-ItemProperty -Path $uninstall -Name 'InstallLocation' -Value $InstallDir

Say 'Servidor de soporte instalado correctamente.'
Say "Consola: $InstallDir\aegis-ui.exe --server"
Say "Agenda:  $desk"
