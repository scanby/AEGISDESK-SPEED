# Informe de avance — Fase 2 (incrementos 1 y 2)

**Fecha:** 06-dic-2026 · **Estado:** incrementos 1 y 2 completados · **Base:** Fase 1 en verde

---

## Incremento 1 — núcleo de sesión

| Entregable | Contenido |
|---|---|
| `aegis-session` | 12 mensajes E2E con CRC32 y límites estrictos; `seal`/`open` con ChaCha20-Poly1305 |
| Motor de políticas | 7 permisos granulares con caducidad |
| Máquina de sesión | Handshake, aviso anti-fraude obligatorio, elevación JIT con aprobación y auto-expiración |
| `aegis-client` | Captura (mock + GDI Windows), input (logging + Windows), transferencia por chunks |
| Anti-fraude | Texto con hash SHA-256 y `FraudGate` |

## Incremento 2 — confianza y persistencia

| Entregable | Contenido | Archivo |
|---|---|---|
| **Portapapeles** | Mensaje `Clipboard` (tipo `0x0d`), límite 4 KiB, validación UTF-8 y control por permiso `CLIPBOARD` | `aegis-session/src/message.rs`, `lib.rs` |
| **Auditoría inmutable** | Cadena de hashes SHA-256, verificación de manipulación/reorden, fichero append-only, export JSONL y CEF | `aegis-audit/src/lib.rs` |
| **Grabación cifrada** | Eventos cifrados con ChaCha20-Poly1305, nonce aleatorio, cadena de hashes, serialización y verificación con clave | `aegis-recording/src/lib.rs` |
| **Identidad del técnico** | Ed25519, desafío-respuesta, huella de 16 hex, clave privada en keystore del SO, rechazo de replay | `aegis-identity/src/lib.rs` |
| **CLI** | `session-demo` ampliado, `audit-demo`, `record-demo`, `identity-gen`, `identity-demo` | `aegis-cli/src/main.rs` |
| **Fuzzing** | Nuevo target `decode_session` además de `decode_frame` | `fuzz/` |

## Evidencia de verificación

```
cargo test --workspace                                  -> 72 tests, 0 fallos
cargo clippy --workspace --all-targets -- -D warnings   -> exit 0
cargo fmt --all -- --check                              -> exit 0
python tests/smoke_relay.py                             -> SMOKE TEST OK
python tests/smoke_relay.py --tls                       -> SMOKE TEST OK (TLSv1.3)
python tests/smoke_web.py                               -> SMOKE WEB OK
aegis doctor                                            -> 11/11
cargo audit                                             -> 0 vulnerabilidades (1 aviso documentado)
cargo +nightly fuzz run decode_frame  (8 s)             -> 508.491 ejecuciones, 0 crashes
cargo +nightly fuzz run decode_session (8 s)            -> 621.665 ejecuciones, 0 crashes
```

Salida real del `session-demo` ampliado:

```
[OK] aviso anti-fraude aceptado por ambas partes
[OK] handshake E2E: host=Active, tecnico=Active
[OK] política granular aplicada (permisos=0x005f)
[OK] marco de pantalla 16x16 autorizado y cifrado E2E
[OK] evento de input autorizado
[OK] archivo transferido en 6 chunks y verificado
[OK] chat cifrado
[OK] portapapeles sincronizado con permiso
[OK] elevación JIT aprobada y con caducidad automática
[OK] auditoría inmutable (3 eventos) y grabación cifrada (2 eventos)
```

## Decisiones de seguridad añadidas

1. **Auditoría a prueba de manipulación**: cada evento enlaza con el hash anterior; cambiar un detalle, reordenar o truncar rompe la cadena y `verify()` falla.
2. **Grabación ilegible sin clave**: ni el relay ni quien lea el fichero puede ver la pantalla; una clave distinta falla en el descifrado.
3. **Identidad verificada, no declarada**: el técnico firma un desafío aleatorio del host; una prueba capturada no sirve para otra sesión.
4. **Portapapeles con permiso explícito**: forma parte de la política granular (`CLIPBOARD`); sin él, `Session::handle` devuelve `Denied`.
5. **Ed25519 v3**: se usó la versión 3 para evitar `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620); `cargo audit` sigue en 0 vulnerabilidades.

## Cierre de la Fase 2

- [x] Cliente web WebRTC (invitado sin instalación): `aegis-web` con señalización HTTP, DataChannel y AES-GCM en WebCrypto.
- [x] Apps Android/iOS como **PWA instalable** (`manifest.json` + service worker).
- [x] UI de escritorio (`aegis-ui`, egui/eframe) con banner anti-fraude y aprobación JIT interactiva.
- [x] Verificación HTTP real del cliente web (`tests/smoke_web.py`).

Pendiente operativo (no de código): reclutar 50–100 pilotos y publicar métricas de latencia/éxito; migrar la inyección Windows a `SendInput` antes de GA.
