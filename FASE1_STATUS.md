# Informe de avance — Fase 1 (incrementos 1 y 2)

**Fecha:** 06-dic-2026 · **Estado:** Fase 1 completada · **Toolchain:** Rust 1.100.1 stable + nightly 1.102.0, VS Build Tools 2022

## Entregables implementados

| Módulo | Contenido | Archivo |
|---|---|---|
| `aegis-crypto` | Argon2id (m=19 MiB, t=2), X25519 (v3 / curve25519-dalek 5.1.0), ChaCha20-Poly1305, SHA-256 domain-separated, `zeroize` en Drop | `crates/aegis-crypto/src/lib.rs` |
| `aegis-protocol` | Frame v0.1 (18 B), CRC32, 10 tipos de mensaje, límites estrictos, freshness de 30 s, **`ReplayGuard` con TTL/capacidad** | `crates/aegis-protocol/src/lib.rs` |
| `aegis-credentials` | `SecretStore` + `MemoryStore` + `WindowsStore` con **DPAPI real**; único `unsafe` confinado | `crates/aegis-credentials/src/lib.rs` |
| `aegis-relay` | Registro, rendezvous, reenvío opaco, límites de capacidad y tamaño | `crates/aegis-relay/src/lib.rs` |
| **`aegis-tls`** | **TLS 1.3** bloqueante sobre `rustls` 0.23/ring, ALPN `aegisdesk/1`, certificados de desarrollo | `crates/aegis-tls/src/lib.rs` |
| `aegis-cli` | `keygen`, `hash-password`, `verify-password`, `credential`, `doctor`, `cert-gen`, `serve` (TCP o TCP+TLS) | `crates/aegis-cli/src/main.rs` |
| Seguridad | Threat model STRIDE, 4 ADRs, spec v0.1, 12 requisitos SEC-xx, guía de releases | `docs/` |
| **Fuzzing** | Target libFuzzer `decode_frame` (nightly) | `fuzz/` |
| **Supply chain** | `cargo audit`, SBOM SPDX 2.3, SHA256SUMS, script con firma Sigstore | `scripts/build-release.ps1`, `sbom.spdx.json` |
| CI | fmt + clippy + tests + audit + SBOM + job de fuzz | `.github/workflows/ci.yml` |
| Integración | Smoke tests TCP y TCP/TLS 1.3 | `tests/smoke_relay.py` |

## Evidencia de verificación

```
cargo fmt --all -- --check                              -> exit 0
cargo clippy --workspace --all-targets -- -D warnings   -> exit 0
cargo test --workspace                                  -> 32 tests, 0 fallos
    crypto 8 / protocolo 12 / credenciales 3 / relay 5 / TLS 3 / cli 1
python tests/smoke_relay.py                             -> SMOKE TEST OK (TCP)
python tests/smoke_relay.py --tls                       -> SMOKE TEST OK (TLSv1.3)
aegis doctor                                            -> 11/11 controles OK
cargo audit                                             -> 0 vulnerabilidades
    1 aviso documentado: rustls-pemfile unmaintained (RUSTSEC-2025-0134)
cargo +nightly fuzz run decode_frame -- -max_total_time=10
                                                        -> 641.827 ejecuciones, 0 crashes
cargo sbom --output-format spdx_json_2_3                 -> sbom.spdx.json (UTF-8, 92 KB)
dpapi_store_never_writes_plaintext                       -> OK
```

`aegis doctor` verifica en tiempo de ejecución: SEC-01, SEC-02, SEC-03, SEC-04, SEC-05, SEC-06, SEC-07 (freshness + anti-replay), SEC-12 y el roundtrip del protocolo.

## Incremento 2: qué se añadió

1. **Anti-replay completo**: `ReplayGuard` con TTL de 60 s, 65.536 entradas y expulsión del nonce más antiguo. Integrado en el servidor: un `Hello` repetido responde `ERR_REPLAY (0x0009)`. Tests de rechazo, expiración y límite.
2. **TLS 1.3 real**: crate `aegis-tls` con wrapper bloqueante sobre `TcpStream`, ALPN y comando `cert-gen`. El smoke test negocia TLSv1.3 y completa registro, rendezvous y reenvío E2E. Se corrigió un bug de `wants_read()` que impedía leer datos de aplicación tras el handshake.
3. **Fuzzing continuo**: 641.827 ejecuciones sin crashes sobre el parser. En Windows fue necesario añadir el directorio `bin\Hostx64\x64` de MSVC al PATH para `clang_rt.asan_dynamic-x86_64.dll`.
4. **Auditoría y cadena de suministro**: `cargo audit` detectó RUSTSEC-2026-0620 en `curve25519-dalek` 4.1.3 (vía x25519-dalek 2); se actualizó a x25519-dalek 3 / curve25519-dalek 5.1.0 → **0 vulnerabilidades**. Aviso restante documentado.
5. **Builds reproducibles y firma**: `SOURCE_DATE_EPOCH`, `--locked`, SBOM SPDX, SHA256SUMS y firma Sigstore opcional con `cosign`.

## Deficiencias de AnyDesk neutralizadas

| Deficiencia | Mitigación |
|---|---|
| Secretos en claro (`service.conf`) | DPAPI; test confirma que el disco no contiene el secreto |
| SHA-256 de una ronda | Argon2id con parámetros explícitos |
| Robo del certificado y sin verificación de firma | SBOM + SHA256SUMS + firma Sigstore; verificación en el actualizador (Fase 2) |
| CVE-2025-27918 (heap overflow UDP) | Longitudes validadas antes de asignar + 641k ejecuciones de fuzz sin crashes |
| Replay de sesiones | `ReplayGuard` con TTL y capacidad acotada |
| Relay que puede espiar | TLS 1.3 + E2E ChaCha20-Poly1305; el relay no descifra |
| Escaladas a SYSTEM | Servicio con privilegio mínimo documentado; daemon en Fase 2 |

## Pendiente (Fase 2 y 3)

- [ ] Revisión criptográfica externa del esquema y del wrapper DPAPI (Fase 3).
- [ ] Autenticación del técnico y verificación de firma en el actualizador (Fase 2).
- [ ] Sustituir `rustls-pemfile` (unmaintained) por parsing PEM propio antes de GA.
- [ ] Migrar de `ring` a proveedor con post-cuánticos (Fase 3).
- [ ] Iniciar repositorio Git y aplicar el workflow de CI.

## Notas

- El proyecto está en `aegisdesk/`, separado del proyecto Java `unicenta/` existente, que no se ha modificado.
- `dev-cert/` contiene un certificado **autofirmado solo para desarrollo**; está excluido por `.gitignore`.
- El smoke test usa el puerto TCP 7071; el CLI por defecto usa 7070.
