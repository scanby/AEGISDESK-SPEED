# Requisitos de seguridad verificables (trazabilidad)

| ID | Requisito | Deficiencia de AnyDesk que corrige | Verificación |
|---|---|---|---|
| SEC-01 | Ningún secreto en claro en ficheros de configuración | Contraseña y clave RSA en texto plano en `service.conf` | `aegis-credentials::SecretStore` + tests |
| SEC-02 | Derivación de contraseña con Argon2id (m≥19 MiB, t≥2) | `SHA256(pw+\0+salt)` de una ronda | tests en `aegis-crypto` |
| SEC-03 | Identidad de dispositivo X25519 con huella verificable | Certificado de firma robado en 2024 | `keygen`/`fingerprint` + tests |
| SEC-04 | Contenido de sesión cifrado E2E; relay no descifra | Confianza ciega en la nube del proveedor | `RelayData` opaco + tests del relay |
| SEC-05 | Integridad de tramas con CRC32 + **TLS 1.3 real en el socket relay** (ALPN `aegisdesk/1`) | Falta de verificación de firma en updates | `Frame::decode`, `aegis-tls`, smoke test TLS + pipeline CI |
| SEC-06 | Todo parseo acotado y sin panics (≤16 MiB/frame) | CVE-2025-27918 (heap overflow UDP) y 27917 | tests de mutación + clippy `-D warnings` |
| SEC-07 | Ventana de freshness, nonce de 32 bytes y `ReplayGuard` con TTL en el servidor | Replay de sesiones | validación en `Hello`, caché acotada en el relay + tests (rechazo, expiración y límite) |
| SEC-08 | Auditoría inmutable con cadena SHA-256, verificación y export JSONL/CEF | Logs insuficientes / no exportables | `aegis-audit` + `audit-demo`; detecta manipulación, reorden y truncamiento |
| SEC-09 | Artefactos con SBOM SPDX 2.3, SHA256SUMS, builds `--locked` reproducibles y firma Sigstore preparada | Robo del certificado de firma (2024) | `scripts/build-release.ps1`, `docs/RELEASE_SECURITY.md`, CI; verificación en el actualizador (Fase 2) |
| SEC-10 | Servicio con privilegio mínimo; sin rutas escribibles por el usuario | CVE-2022-32450, 2021-40854 (SYSTEM) | ADR-004 + diseño del daemon (Fase 2) |
| SEC-11 | Sin `unsafe` en código de producto salvo DPAPI auditado | Código RWX / sin DEP | revisión de diff + clippy |
| SEC-12 | Cifrado autenticado ChaCha20-Poly1305 con nonces aleatorios | Cifrado sin autenticación / nonce reutilizable | tests AEAD |
| SEC-13 | Portapapeles sujeto a permiso granular y mensaje acotado | Acceso no controlado a datos del usuario | `MSG_CLIPBOARD` + prueba `clipboard_requires_permission` |
| SEC-14 | Grabación de sesión cifrada e encadenada; ilegible sin clave | Grabaciones accesibles / sin integridad | `aegis-recording` + `record-demo` (clave errónea rechazada) |
| SEC-15 | Identidad del técnico verificada por desafío-respuesta Ed25519 | Suplantación de soporte técnico (estafas) | `aegis-identity` + `identity-demo` (replay rechazado) |
| SEC-16 | Posture continuo con corte en caliente y RBAC por rol |Acceso con privilegios excesivos | `aegis-enterprise::PostureEngine` y `permissions_for` + tests |
| SEC-17 | SSO/OIDC con validación de emisor, audiencia y caducidad | Acceso con tokens ajenos o caducados | `validate_claims` + test `oidc_validation` |
| SEC-18 | Export SIEM syslog/CEF/JSON para correlación | Falta de integración con SOC | `to_syslog`, `AuditLog::export_cef/jsonl` + demos |
| SEC-19 | Copiloto IA sin ejecución autónoma y redacción de sensibles | Acciones peligrosas por IA / fuga de PII | `requires_approval`, `redact` + tests |
| SEC-20 | Facturación por uso agregado (sin contenido de sesión) y selección de región por soberanía | Fuga de datos al proveedor / CLOUD Act | `aegis-billing::Usage` (solo contadores) y `aegis-cloud::recommend` + tests |
