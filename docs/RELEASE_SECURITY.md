# Seguridad de releases (cadena de suministro)

Corrige la deficiencia de AnyDesk de 2024: compromiso de producción y robo del certificado de firma, sin verificación en el cliente.

## Principios

1. **Nada se ejecuta sin verificar.** Cada binario debe tener firma verificable antes de ejecutarse.
2. **Artefactos reproducibles.** `SOURCE_DATE_EPOCH` fijo y `Cargo.lock` congelado (`--locked`).
3. **Transparencia.** SBOM SPDX 2.3 por release (`cargo sbom`).
4. **Auditoría continua.** `cargo audit` en local y en CI.

## Proceso

```powershell
.\scripts\build-release.ps1 -Version 0.1.0 -Sign
```

El script:
- compila con `--locked` y timestamp estable;
- ejecuta `cargo audit` (falla si hay vulnerabilidades; avisos permitidos se documentan);
- genera `sbom.spdx.json` (UTF-8);
- escribe `SHA256SUMS.txt`;
- si `cosign` está disponible, firma el binario con Sigstore **keyless** (identidad OIDC, sin clave privada que pueda robarse).

## Verificación por el usuario (Fase 2)

El actualizador deberá:
1. Descargar binario + firma + SBOM desde el canal firmado.
2. Verificar la firma con `cosign verify-blob --certificate-identity ... --certificate-oidc-issuer ...`.
3. Comprobar SHA-256 contra `SHA256SUMS.txt` firmado.
4. Solo entonces ejecutar el instalador.

> En la Fase 1 el pipeline deja un *placeholder*; la verificación real se implementa en el actualizador de la Fase 2 (ADR-002 / SEC-09).

## Excepciones documentadas

- `rustls-pemfile` aparece como *unmaintained* en RustSec (RUSTSEC-2025-0134). Se mantiene temporalmente por compatibilidad con rustls 0.23; se sustituirá por parsing PEM propio antes de GA. `cargo audit` lo reporta como aviso, no como vulnerabilidad.
- El proveedor criptográfico `ring` está marcado como deprecated por no incluir algoritmos post-cuánticos; migración prevista en Fase 3.
