param(
    [string]$Version = "0.1.0",
    [switch]$Sign
)

$ErrorActionPreference = "Stop"
$env:PATH += ";$env:USERPROFILE\.cargo\bin"

# Build reproducible: dependencias fijadas en Cargo.lock y timestamp estable.
$env:SOURCE_DATE_EPOCH = "1700000000"
$env:CARGO_TERM_COLOR = "never"

Write-Host "== Compilación bloqueada (--locked) =="
cargo build --release --locked --workspace
if ($LASTEXITCODE -ne 0) { throw "cargo build falló" }

Write-Host "== Auditoría de dependencias =="
cargo audit
if ($LASTEXITCODE -ne 0) { throw "cargo audit encontró vulnerabilidades" }

Write-Host "== SBOM SPDX 2.3 =="
cmd /c "cargo sbom --output-format spdx_json_2_3 > sbom.spdx.json"
if ($LASTEXITCODE -ne 0) { throw "cargo sbom falló" }

Write-Host "== Huellas SHA-256 =="
Get-ChildItem -Path "target\release" -Filter "aegis*.exe" | ForEach-Object {
    $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLowerInvariant()
    "{0}  {1}" -f $hash, $_.Name | Tee-Object -FilePath "SHA256SUMS.txt" -Append
}

if ($Sign) {
    if (Get-Command cosign -ErrorAction SilentlyContinue) {
        Write-Host "== Firma Sigstore (keyless) =="
        cosign sign-blob --yes --output-signature aegis.exe.sig target\release\aegis.exe
    }
    else {
        Write-Warning "cosign no está instalado; se omite la firma. Instalar desde https://sigstore.dev"
    }
}

Write-Host "Listo. Versión $Version"
