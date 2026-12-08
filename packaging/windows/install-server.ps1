param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\AegisDesk Server",
    [switch]$System,
    [string]$Listen = '0.0.0.0:7070',
    [string]$Web = '127.0.0.1:8080'
)

$ErrorActionPreference = 'Stop'
if ($System) { $InstallDir = "$env:ProgramFiles\AegisDesk Server" }

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Instalando AegisDesk SERVER en: $InstallDir"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item (Join-Path $source 'aegis.exe') $InstallDir -Force
Copy-Item (Join-Path $source 'aegis-ui.exe') $InstallDir -Force
Copy-Item (Join-Path $source 'README.md') $InstallDir -Force -ErrorAction SilentlyContinue

$appData = Join-Path $env:APPDATA 'AegisDesk'
New-Item -ItemType Directory -Force -Path $appData | Out-Null
$desk = Join-Path $appData 'support-desk.json'
if (-not (Test-Path $desk)) { '{"devices":[]}' | Set-Content $desk -Encoding utf8 }

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell

$server = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk Server.lnk'))
$server.TargetPath = Join-Path $InstallDir 'aegis.exe'
$server.Arguments = "support-server --listen $Listen --web $Web"
$server.WorkingDirectory = $InstallDir
$server.Description = 'AegisDesk Server - centro de soporte con agenda y bitacora'
$server.Save()

$contacts = $shell.CreateShortcut((Join-Path $startMenu 'AegisDesk Contactos.lnk'))
$contacts.TargetPath = Join-Path $InstallDir 'aegis.exe'
$contacts.Arguments = "contacts --desk `"$desk`""
$contacts.WorkingDirectory = $InstallDir
$contacts.Description = 'Agenda de equipos de soporte'
$contacts.Save()

Write-Host 'Servidor instalado.'
Write-Host "Servidor: $InstallDir\aegis.exe support-server --listen $Listen --web $Web"
Write-Host "Agenda:   $desk"
