param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\AegisDesk Client",
    [switch]$System
)

$ErrorActionPreference = 'Stop'
if ($System) { $InstallDir = "$env:ProgramFiles\AegisDesk Client" }

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Instalando AegisDesk CLIENT en: $InstallDir"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item (Join-Path $source 'aegis.exe') $InstallDir -Force
Copy-Item (Join-Path $source 'aegis-ui.exe') $InstallDir -Force
Copy-Item (Join-Path $source 'README.md') $InstallDir -Force -ErrorAction SilentlyContinue
'{"mode":"client","history":false}' | Set-Content (Join-Path $InstallDir 'client.json') -Encoding ascii

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell

$ui = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk Client.lnk'))
$ui.TargetPath = Join-Path $InstallDir 'aegis-ui.exe'
$ui.WorkingDirectory = $InstallDir
$ui.Description = 'AegisDesk Client - conexion 1 a 1 sin registro'
$ui.Save()

$cli = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk CLI.lnk'))
$cli.TargetPath = Join-Path $InstallDir 'aegis.exe'
$cli.WorkingDirectory = $InstallDir
$cli.Description = 'AegisDesk CLI - herramientas de soporte'
$cli.Save()

Write-Host 'Cliente instalado.'
Write-Host "UI:  $InstallDir\aegis-ui.exe"
Write-Host "CLI: $InstallDir\aegis.exe"
