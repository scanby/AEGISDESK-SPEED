param([string]$Version = '0.1.0')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
$release = Join-Path $root 'target\release'
$artifacts = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $artifacts | Out-Null

$packages = @(
    @{ Name = "AegisDesk-Client-v$Version-windows-x86_64"; Script = 'install-client.ps1' },
    @{ Name = "AegisDesk-Server-v$Version-windows-x86_64"; Script = 'install-server.ps1' }
)

$sums = @()
foreach ($package in $packages) {
    $staging = Join-Path $root "packaging\staging\$($package.Name)"
    New-Item -ItemType Directory -Force -Path $staging | Out-Null
    Remove-Item (Join-Path $staging '*') -Recurse -Force -ErrorAction SilentlyContinue

    Copy-Item (Join-Path $release 'aegis.exe') $staging -Force
    Copy-Item (Join-Path $release 'aegis-ui.exe') $staging -Force
    Copy-Item (Join-Path $root $package.Script -ErrorAction SilentlyContinue) $staging -Force -ErrorAction SilentlyContinue
    Copy-Item (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) $package.Script) $staging -Force
    Copy-Item (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'README.md') (Join-Path $staging 'INSTALL.md') -Force
    Copy-Item (Join-Path $root 'PRODUCTO_SOPORTE.md') $staging -Force -ErrorAction SilentlyContinue

    $zip = Join-Path $artifacts "$($package.Name).zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip -CompressionLevel Optimal
    $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
    $sums += "$hash  $($package.Name).zip"
    Write-Host "PAQUETE: $zip"
}

$sums | Set-Content (Join-Path $artifacts 'SHA256SUMS-support.txt') -Encoding ascii
