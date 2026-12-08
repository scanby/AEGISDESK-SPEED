# AEGISDESK SPEED v0.1.0 — Fundamento seguro, cliente completo y monetización

**Fecha:** 07-dic-2026

## Título del release

**AEGISDESK SPEED v0.1.0 — Acceso remoto verificado, rápido y zero-trust**

## Descripción

Primera versión pública de **AEGISDESK SPEED**, una plataforma de acceso y soporte remoto segura por diseño, open-core (AGPL-3.0), creada para corregir las deficiencias detectadas en AnyDesk y competir en rendimiento, confianza y modelo comercial.

Esta release incluye las cinco fases de desarrollo completas a nivel de código:

- **Fase 1 — Fundamento seguro:** Argon2id, X25519, ChaCha20-Poly1305, protocolo de wire estricto, DPAPI, anti-replay, TLS 1.3, SBOM y fuzzing continuo.
- **Fase 2 — Cliente MVP:** sesión E2E, políticas granulares, elevación JIT, captura e input multiplataforma, transferencia de archivos, portapapeles, auditoría inmutable, grabación cifrada, identidad Ed25519, cliente web WebRTC/PWA y UI de escritorio.
- **Fase 3 — Enterprise zero-trust:** posture checks, RBAC, OIDC y export SIEM.
- **Fase 4 — IA y marketplace:** copiloto con humano en el bucle, redacción de sensibles y catálogo de 10 integraciones.
- **Fase 5 — Monetización y escala:** planes transparentes, medición de uso, pago por resultado, programa de partners, madurez de certificaciones, cloud multi-región y comunidad.

## Novedades principales

1. **Seguridad verificable en lugar de confianza ciega:** cadena de hashes para auditoría, grabación cifrada e identidad del técnico firmada con Ed25519.
2. **Sin secretos en claro:** keystore del SO y claves de dispositivo; corrige el fallo de `service.conf` de AnyDesk.
3. **Concurrencia ilimitada incluida:** frente al modelo de conexiones limitadas por plan de AnyDesk.
4. **Cliente sin instalación:** invitado WebRTC con cifrado AES-GCM en el navegador y PWA instalable para Android/iOS.
5. **Zero-trust nativo:** tokens ligados a hardware, políticas por sesión y elevación just-in-time con caducidad automática.
6. **AEGISDESK SPEED:** el motor de transporte rápido (baja latencia y poco ancho de banda) queda integrado como sub-brand de rendimiento.

## Calidad y verificación

- 86 tests unitarios, 0 fallos.
- `fmt --check`, `clippy -D warnings` y `cargo audit`: limpios (0 vulnerabilidades).
- Smoke tests de relay TCP, relay TCP/TLS 1.3 y cliente web HTTP: OK.
- `aegis doctor`: 11/11 controles de seguridad.
- Fuzzing libFuzzer: 1.130.156 ejecuciones, 0 crashes.

## Instalación y uso

```powershell
cargo build --workspace --release
cargo test --workspace
cargo run -p aegis-cli -- doctor
cargo run -p aegis-cli -- session-demo
cargo run -p aegis-cli -- web-serve --listen 127.0.0.1:8080
cargo run -p aegis-ui
```

## Notas

Proyecto separado del repositorio Java `unicenta` existente. La ejecución comercial (cloud real, cobros, certificaciones externas y pilotos) queda para la operación; el código de las cinco fases está completo.

**Licencia:** AGPL-3.0-only.
