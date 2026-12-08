# AegisDesk Wire Protocol v0.1

Documento normativo. Todo campo en **little-endian**. Sin padding implícito. Sin strings terminadas en NUL.

## Frame

| Offset | Tamaño | Campo | Regla |
|---|---:|---|---|
| 0 | 4 | `magic` | `A`, `G`, `D`, `S` (`0x41 0x47 0x44 0x53`) |
| 4 | 1 | `version` | Debe ser `0x01` en esta versión |
| 5 | 1 | `msg_type` | Ver tabla; desconocido → error |
| 6 | 2 | `flags` | Reservado; debe ser `0x0000` en v0.1 |
| 8 | 2 | `session_id` | `0x0000` en mensajes de señalización |
| 10 | 4 | `payload_len` | 0..=16.777.216 (16 MiB) |
| 14 | 4 | `checksum` | CRC32 IEEE de bytes `[0..14)` + payload |
| 18 | N | `payload` | Exactamente `payload_len` bytes |

El parseo **nunca asigna** antes de validar `payload_len` y la longitud real del buffer.

## Tipos de mensaje

| Code | Nombre | Payload |
|---:|---|---|
| `0x01` | `Hello` | `protocol_ver:u8`, `device_id:[u8;32]`, `nonce:[u8;32]`, `timestamp_ms:u64` (73 bytes) |
| `0x02` | `HelloAck` | `timestamp_ms:u64`, `echo_nonce:[u8;32]` (40 bytes) |
| `0x03` | `Register` | `device_id:[u8;32]`, `public_key:[u8;32]` (64 bytes) |
| `0x04` | `RegisterAck` | `status:u8` (1 byte) |
| `0x05` | `RendezvousRequest` | `target_id:[u8;32]`, `session_id:u16` (34 bytes) |
| `0x06` | `RendezvousResponse` | `session_id:u16`, `mode:u8` (0=direct,1=relayed) (3 bytes) |
| `0x07` | `RelayData` | `session_id:u16`, `ciphertext` (variable, ≥ 28 bytes: 12 nonce + 16 tag) |
| `0x08` | `Error` | `code:u16`, `reason` (UTF-8, ≤ 256 bytes) |
| `0x09` | `Ping` | vacío |
| `0x0A` | `Pong` | vacío |

## Reglas de seguridad

1. **Longitudes fijas:** un payload con tamaño distinto al declarado se rechaza (`Malformed`).
2. **Flags reservados:** `flags != 0` se rechaza (`UnsupportedFlag`).
3. **Freshness:** `|now - timestamp_ms| > 30_000` se rechaza (`Stale`).
4. **Nonce:** 32 bytes de `OsRng`; el receptor mantiene `ReplayGuard` (caché acotada con TTL de 60 s y 65.536 entradas por defecto). Un nonce repetido dentro de la ventana se rechaza con `ERR_REPLAY` (`0x0009`).
5. **E2E:** `RelayData.ciphertext` es ChaCha20-Poly1305 con clave derivada de X25519 + SHA-256 del label `aegisdesk-v1-session`. El relay **no** tiene la clave.
6. **Sin downgrade:** `version` distinto de `0x01` se rechaza (`UnsupportedVersion`).
7. **Sin heap agresivo:** límite global de 16 MiB por frame; el relay limita el número de frames en vuelo por conexión (Fase 2).

## Errores

| Code | Nombre |
|---:|---|
| `0x0001` | `Malformed` |
| `0x0002` | `UnsupportedVersion` |
| `0x0003` | `UnsupportedType` |
| `0x0004` | `UnsupportedFlag` |
| `0x0005` | `ChecksumMismatch` |
| `0x0006` | `PayloadTooLarge` |
| `0x0007` | `Stale` |
| `0x0008` | `Internal` |
| `0x0009` | `Replay` |

## Notas de implementación

- El módulo `aegis-protocol` expone `Frame::decode` y `Message::decode` con resultados `Result<_, ProtocolError>`; ninguna función hace `unwrap` sobre datos del wire.
- Los tests de mutación (`tests/fuzz_mutation.rs`) verifican que cualquier alteración aleatoria de un frame válido devuelve error o un frame válido distinto, pero **nunca hace panic**.
