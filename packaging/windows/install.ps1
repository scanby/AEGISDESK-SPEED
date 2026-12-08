param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\AEGISDESK SPEED",
    [switch]$System,
    [switch]$AddToPath
)

$ErrorActionPreference = 'Stop'

if ($System) {
    $InstallDir = "$env:ProgramFiles\AEGISDESK SPEED"
}

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Instalando AEGISDESK SPEED en: $InstallDir"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $source 'aegis.exe') -Destination $InstallDir -Force
Copy-Item -Path (Join-Path $source 'aegis-ui.exe') -Destination $InstallDir -Force
Copy-Item -Path (Join-Path $source 'README.md') -Destination $InstallDir -Force -ErrorAction SilentlyContinue
Copy-Item -Path (Join-Path $source 'RELEASE_NOTES_v0.1.0.md') -Destination $InstallDir -Force -ErrorAction SilentlyContinue

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut((Join-Path $startMenu 'AEGISDESK SPEED.lnk'))
$shortcut.TargetPath = Join-Path $InstallDir 'aegis-ui.exe'
$shortcut.WorkingDirectory = $InstallDir
$shortcut.Description = 'AEGISDESK SPEED — acceso remoto verificado y zero-trust'
$shortcut.Save()

if ($AddToPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($userPath -notlike "*$InstallDir*") {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$InstallDir", 'User')
        Write-Host 'Se añadió el directorio al PATH del usuario.'
    }
}

Write-Host 'Instalación completada.'
Write-Host "CLI:  $InstallDir\aegis.exe"
Write-Host "UI:   $InstallDir\aegis-ui.exe"
