param(
    [string]$Version = '0.1.0',
    [string]$ReleaseDir = '..\..\target\release'
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
$release = Join-Path $root 'target\release'
if ($ReleaseDir -ne '..\..\target\release') { $release = (Resolve-Path $ReleaseDir).Path }

$name = "AEGISDESK-SPEED-v$Version-windows-x86_64"
$staging = Join-Path $root "packaging\staging\$name"
$artifacts = Join-Path $root 'artifacts'

New-Item -ItemType Directory -Force -Path $staging | Out-Null
New-Item -ItemType Directory -Force -Path $artifacts | Out-Null
Remove-Item (Join-Path $staging '*') -Recurse -Force -ErrorAction SilentlyContinue

foreach ($file in @('aegis.exe', 'aegis-ui.exe')) {
    Copy-Item (Join-Path $release $file) $staging -Force
}
foreach ($file in @('README.md', 'RELEASE_NOTES_v0.1.0.md', 'sbom.spdx.json', 'Cargo.lock')) {
    Copy-Item (Join-Path $root $file) $staging -Force -ErrorAction SilentlyContinue
}
Copy-Item (Join-Path $root 'packaging\windows\*') $staging -Force
Copy-Item (Join-Path $staging 'README.md') (Join-Path $staging 'INSTALL.md') -Force

$zip = Join-Path $artifacts "$name.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip -CompressionLevel Optimal

$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
$sums = Join-Path $artifacts 'SHA256SUMS.txt'
"$hash  $name.zip" | Set-Content -Path $sums -Encoding ascii

Write-Host "PAQUETE: $zip"
Write-Host "SHA256:  $hash"
