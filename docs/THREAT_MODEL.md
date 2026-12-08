# Threat model — AegisDesk v0.1

Metodología: STRIDE sobre los límites de confianza del MVP (Fase 1 y Fase 2, incrementos 1–2).

## Activos

| Activo | Sensibilidad |
|---|---|
| Clave privada del dispositivo | Crítica (identidad del host) |
| Contraseña de acceso desatendido | Crítica |
| Clave de sesión derivada (X25519) | Alta (cifrado de pantalla/input) |
| Metadatos de sesión (IDs, timestamps) | Media |
| Registro de auditoría | Alta (integridad) |
| Clave privada del técnico (Ed25519) | Crítica (identidad del soporte) |
| Contenido del portapapeles | Alta (datos del usuario) |
| Grabación de pantalla | Alta (contiene información sensible) |

## Límites de confianza

1. **Proceso cliente (usuario)** — no confiable; puede ser coercitado por un estafador.
2. **Servicio/daemon** — privilegiado; debe tratar toda entrada del cliente como hostil.
3. **Relay/rendezvous** — infraestructura propia o de terceros; **no confiable** para contenido (solo reenvía).
4. **Red** — siempre hostil (MITM, replay, inyección, DoS).

## STRIDE

| Categoría | Amenaza | Mitigación en Fase 1 | Requisito |
|---|---|---|---|
| **S**poofing | Atacante se hace pasar por dispositivo o técnico legítimo | Identidad X25519 + **desafío-respuesta Ed25519 del técnico** y huella verificable fuera de banda | SEC-03/15 |
| **S**poofing | Replay de un Hello capturado | `timestamp_ms` con ventana de ±30 s, `nonce` de 32 bytes y `ReplayGuard` con TTL/capacidad en el servidor (`ERR_REPLAY`) | SEC-07 |
| **T**ampering | Modificación de tramas en tránsito | CRC32 sobre cabecera+payload, longitudes acotadas y **TLS 1.3 en el socket relay** (ALPN `aegisdesk/1`) | SEC-05 |
| **T**ampering | Firma de actualización falsificada (fallo de AnyDesk 2024) | Pipeline con SBOM + firma; verificación en cliente antes de ejecutar | SEC-09 |
| **R**epudiation | Técnico niega haber elevado privilegios | Cadena SHA-256 append-only en `aegis-audit`, verificable y exportable a JSONL/CEF | SEC-08 |
| **I**nfo disclosure | Secretos en claro en ficheros | `SecretStore` con DPAPI/keystore del SO; la clave RSA nunca se escribe en claro | SEC-01/02 |
| **I**nfo disclosure | El relay o un lector del fichero lee la sesión | E2E: el relay solo ve ciphertext AEAD; la grabación se cifra con la clave de sesión | SEC-04/14 |
| **D**oS | `payload_len` gigante → OOM | Límite de 16 MiB, rechazo antes de asignar | SEC-06 |
| **D**oS | Tramas malformadas o checksum inválido | Parser sin `unsafe`, sin panics, tests de mutación | SEC-06 |
| **E**levation | Service corre como SYSTEM y escribe en rutas del usuario | Diseño de privilegio mínimo; sin rutas controladas por el usuario en el servicio | SEC-10 |

## Fuera de alcance hasta ahora

- Cliente web WebRTC, apps móviles y UI de escritorio (cierre de la Fase 2).
- Posture checks, SSO corporativo y SIEM (Fase 3).
- IA y marketplace (Fase 4).

## Revisión

Este documento debe revisarse tras el pentest externo de la Fase 3 y ante cualquier cambio del formato de wire.
