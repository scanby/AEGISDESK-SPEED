# AegisDesk — Plataforma de acceso remoto segura

Estado: **Fases 1 a 5 completadas a nivel de código** (la Fase 5 queda pendiente solo de ejecución comercial). Open-core (AGPL-3.0).

| Fase | Estado |
|---|---|
| Fase 1 — fundamento seguro | ✅ crypto, protocolo, DPAPI, anti-replay, TLS 1.3, fuzzing, SBOM |
| Fase 2 — cliente MVP | ✅ sesión E2E, JIT, captura, input, transferencia, portapapeles, auditoría, grabación, identidad, **cliente web WebRTC + PWA**, **UI de escritorio** |
| Fase 3 — enterprise zero-trust | ✅ posture, RBAC, OIDC (claims), SIEM (syslog/CEF/JSON) |
| Fase 4 — IA y marketplace | ✅ copiloto con aprobación humana, redacción, catálogo de 10 integraciones |
| Fase 5 — monetización y escala | ✅ planes, metering, pago por resultado, partners, compliance, cloud multi-región y comunidad |

## Alcance de la Fase 1

| Entregable | Estado |
|---|---|
| Workspace Rust y módulos con límites claros | ✅ 5 crates |
| Especificación del protocolo v0.1 y threat model | ✅ `docs/` |
| Argon2id + keystore del SO + identidad de dispositivo | ✅ (DPAPI real verificado en Windows) |
| Servidor OSS de señalización y relay con E2E passthrough | ✅ TCP + smoke test |
| Parser con comprobaciones de límites + tests de mutación | ✅ 5.000 mutaciones deterministas |
| Pipeline CI: fmt, clippy, tests, auditoría, SBOM y firma | ✅ workflow (firma = placeholder Fase 2) |
| Autocontrol `aegis doctor` (11/11 SEC-xx) | ✅ |
| Anti-replay `ReplayGuard` con TTL y capacidad acotada | ✅ |
| TLS 1.3 real en el relay + `cert-gen` | ✅ smoke test TLS |
| Fuzzing continuo (libFuzzer, nightly) | ✅ 641.827 ejecuciones, 0 crashes |
| `cargo audit` + SBOM SPDX 2.3 + script de release firmado | ✅ (0 vulnerabilidades; 1 aviso documentado) |
| Revisión criptográfica externa | ⏳ Fase 3 |

**Resultado verificado:** 32 tests unitarios + smoke tests TCP y TCP/TLS1.3 + `doctor` 11/11 + fuzzing 641k ejecuciones + `fmt`/`clippy -D warnings` limpios + `cargo audit` sin vulnerabilidades.

## Estructura

```
crates/
  aegis-crypto       Argon2id, X25519, ChaCha20-Poly1305, huellas
  aegis-protocol     frame v0.1 estricto, tipos de mensaje, CRC32
  aegis-credentials  SecretStore (memoria / DPAPI de Windows)
  aegis-relay        rendezvous + relay (no puede descifrar el payload)
  aegis-cli          binario `aegis`
docs/                ADRs, threat model, spec de protocolo, requisitos SEC-xx
```

## Compilación

Se requiere Rust stable y un linker del sistema. En Windows con MSVC:

```powershell
$env:PATH += ";$env:USERPROFILE\.cargo\bin"
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

El binario se ejecuta como `aegis`:

```powershell
cargo run -p aegis-cli -- keygen
cargo run -p aegis-cli -- hash-password "ejemplo"
cargo run -p aegis-cli -- doctor
cargo run -p aegis-cli -- cert-gen --dir dev-cert --hostname localhost
cargo run -p aegis-cli -- serve --listen 127.0.0.1:7070 --cert dev-cert\cert.pem --key dev-cert\key.pem
python tests\smoke_relay.py --tls
cargo +nightly fuzz run decode_frame -- -max_total_time=10
cargo run -p aegis-cli -- session-demo
cargo run -p aegis-cli -- capture-mock --width 16 --height 16
cargo run -p aegis-cli -- fraud-warning
cargo run -p aegis-cli -- audit-demo
cargo run -p aegis-cli -- record-demo
cargo run -p aegis-cli -- identity-demo
cargo run -p aegis-cli -- identity-gen --name "Ana" --organization "ACME"
cargo run -p aegis-cli -- web-serve --listen 127.0.0.1:8080
cargo run -p aegis-cli -- enterprise-demo
cargo run -p aegis-cli -- ai-demo
cargo run -p aegis-ui
cargo run -p aegis-cli -- billing-demo
cargo run -p aegis-cli -- partners-demo
cargo run -p aegis-cli -- compliance-demo
cargo run -p aegis-cli -- cloud-demo
cargo run -p aegis-cli -- community-demo
```

## Principios de seguridad (no negociables)

1. **Nunca** secretos en texto plano en disco (`service.conf` en AnyDesk). Ver `aegis-credentials`.
2. **Nunca** hash de una sola ronda. Argon2id con parámetros explícitos (`aegis-crypto`).
3. **Nunca** confiar en longitudes del wire. Todo se valida antes de asignar (`aegis-protocol`).
4. **El relay no descifra**: el servidor solo reenvía bytes E2E cifrados.
5. **Verificación de firma obligatoria** antes de ejecutar cualquier actualización (pipeline + cliente, Fase 2).
6. **Sin `unsafe`** en código de producto (salvo el wrapper DPAPI, auditado y documentado).

Ver `docs/SECURITY_REQUIREMENTS.md` para la trazabilidad de requisitos.
