param([string]$Version = '0.2.0')

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent (Split-Path -Parent $here)
$release = Join-Path $root 'target\release'
$artifacts = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $artifacts | Out-Null

$packages = @(
    @{
        Name = "AegisDesk-Client-v$Version-windows-x86_64"
        Script = 'install-client.ps1'
        Uninstall = 'uninstall-client.ps1'
    },
    @{
        Name = "AegisDesk-Server-v$Version-windows-x86_64"
        Script = 'install-server.ps1'
        Uninstall = 'uninstall-server.ps1'
    }
)

$sums = @()
foreach ($package in $packages) {
    $staging = Join-Path $root "packaging\staging\$($package.Name)"
    New-Item -ItemType Directory -Force -Path $staging | Out-Null
    Remove-Item (Join-Path $staging '*') -Recurse -Force -ErrorAction SilentlyContinue

    Copy-Item (Join-Path $release 'aegis.exe') $staging -Force
    Copy-Item (Join-Path $release 'aegis-ui.exe') $staging -Force
    Copy-Item (Join-Path $here $package.Script) $staging -Force
    Copy-Item (Join-Path $here $package.Uninstall) $staging -Force
    Copy-Item (Join-Path $here 'README.md') (Join-Path $staging 'INSTALL.md') -Force
    Copy-Item (Join-Path $root 'PRODUCTO_SOPORTE.md') $staging -Force -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $root 'WINDOWS_COMPAT.md') $staging -Force -ErrorAction SilentlyContinue

    $zip = Join-Path $artifacts "$($package.Name).zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip -CompressionLevel Optimal
    $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
    $sums += "$hash  $($package.Name).zip"
    Write-Host "PAQUETE: $zip"
}

$sums | Set-Content (Join-Path $artifacts 'SHA256SUMS-support.txt') -Encoding ascii
