# Architecture Decision Records

## ADR-001 — Rust como lenguaje del núcleo

- **Estado:** aceptado
- **Contexto:** AnyDesk acumula CVEs de corrupción de memoria, *link following* y escaladas al servicio SYSTEM; su binario deja 30 MB de código RWX.
- **Decisión:** implementar protocolo, credenciales y relay en Rust, sin `unsafe` en el código de producto salvo el wrapper DPAPI.
- **Consecuencias:** seguridad de memoria por diseño; curva de aprendizaje del equipo; dependencias auditables mediante SBOM.

## ADR-002 — Argon2id y keystore del SO

- **Estado:** aceptado
- **Contexto:** AnyDesk usa `SHA256(pw + \0 + salt)` (una ronda) y guarda contraseña y clave privada en texto plano en `service.conf`.
- **Decisión:** Argon2id (m=19 MiB, t=2, p=1, 32 bytes de salida) y abstracción `SecretStore` con backend DPAPI en Windows. La clave privada se mantiene en memoria del proceso y se protege con `zeroize` al caer.
- **Consecuencias:** coste de verificación mayor (deliberado); dependencia del perfil de usuario de Windows para DPAPI.

## ADR-003 — Protocolo abierto, estricto y acotado

- **Estado:** aceptado
- **Contexto:** los parsers propietarios cerrados de AnyDesk han tenido desbordamientos por UDP (CVE-2025-27918, CVSS 9,8) y errores de deserialización (CVE-2025-27917).
- **Decisión:** formato de frame público con cabecera fija de 18 bytes, `magic`, versión, tipo, flags reservados, `payload_len` ≤ 16 MiB y CRC32. Todo acceso a buffers mediante helpers que validan límites; ningún `unsafe`.
- **Consecuencias:** interoperabilidad y auditabilidad; overhead de 18 bytes por trama; easier fuzzing.

## ADR-004 — Relay sin capacidad de descifrado

- **Estado:** aceptado
- **Contexto:** el 2024 AnyDesk sufrió compromiso de producción y robo del certificado de firma; concentrar confianza en el proveedor amplía el blast radius.
- **Decisión:** el servidor de relay solo enruta `RelayData` ya cifrado con ChaCha20-Poly1305 usando una clave derivada por X25519 entre pares. El servidor no almacena secretos ni claves.
- **Consecuencias:** el relay no puede inspeccionar tráfico (bueno para privacidad, malo para debugging); la señalización debe autenticarse por separado.

## ADR-005 — Auditoría encadenada y grabación cifrada

- **Estado:** aceptado
- **Contexto:** AnyDesk ofrece registros de sesión limitados y no exportables, y su historial de brecha hace necesario probar qué ocurrió en cada sesión.
- **Decisión:** `aegis-audit` usa una cadena SHA-256 sobre la representación canónica de cada evento (fichero append-only, export JSONL/CEF). `aegis-recording` cifra cada evento con ChaCha20-Poly1305 y encadena los hashes de los registros.
- **Consecuencias:** cualquier modificación en el historial es detectable; la grabación solo se puede reproducir con la clave de sesión; coste de almacenamiento algo mayor.

## ADR-006 — Identidad del técnico con Ed25519

- **Estado:** aceptado
- **Contexto:** AnyDesk es usado habitualmente en estafas de soporte técnico: el atacante convence a la víctima de instalar la app y conceder acceso.
- **Decisión:** cada técnico tiene una identidad Ed25519; el host genera un desafío aleatorio y verifica la firma antes de aceptar la sesión. La clave privada se guarda en el keystore del SO. Se usa ed25519-dalek v3 para evitar la dependencia vulnerable `curve25519-dalek` 4.1.3.
- **Consecuencias:** se puede mostrar una huella verificable fuera de banda; una prueba firmada no sirve para otra sesión; el usuario debe verificar la huella por un canal independiente.

## ADR-007 — Cliente web WebRTC y PWA

- **Estado:** aceptado
- **Contexto:** exigir instalación previa es la principal fricción (y la principal estafa: convencer a la víctima de instalar la app).
- **Decisión:** cliente invitado en el navegador con `RTCPeerConnection` + DataChannel; señalización HTTP en `aegis-web`; cifrado AES-GCM con clave derivada por PBKDF2 en WebCrypto; PWA instalable para Android/iOS.
- **Consecuencias:** cero instalación para el invitado; el servidor de señalización no ve la clave; requiere HTTPS en producción.

## ADR-008 — UI nativa con eframe sin accessibility bridge

- **Estado:** aceptado
- **Contexto:** la UI debe mostrar el aviso anti-fraude y la aprobación JIT; `eframe` con sus features por defecto arrastra `atspi`/`zbus` (quick-xml 0.30, RUSTSEC-2026-0194/0195).
- **Decisión:** `eframe` con `default-features = false, features = ["glow", "default_fonts"]`. Se conserva OpenGL multiplataforma sin el stack de accesibilidad Linux vulnerable.
- **Consecuencias:** `cargo audit` vuelve a 0 vulnerabilidades; se pierde el puente AT-SPI en Linux (a evaluar en GA).

## ADR-009 — Copiloto IA con humano en el bucle

- **Estado:** aceptado
- **Contexto:** un agente que ejecuta comandos sin supervisión puede causar daño irreversible.
- **Decisión:** `aegis-ai` solo sugiere; `requires_approval()` bloquea acciones destructivas/privilegiadas y éstas pasan por la elevación JIT de la Fase 2.
- **Consecuencias:** respuesta menos "autónoma" pero auditables y seguras; la confianza se construye con conocimiento explícito.

## ADR-010 — Facturación por contadores, no por contenido

- **Estado:** aceptado
- **Contexto:** medir uso para facturar puede tentar a recolectar contenido de sesiones, rompiendo el E2E.
- **Decisión:** `aegis-billing::Usage` almacena solo contadores (sesiones, minutos, créditos, MB, tickets); la factura se calcula con umbrales por plan y tarifas explícitas, sin leer pantallas ni archivos. La región se elige por soberanía (`aegis-cloud::recommend`).
- **Consecuencias:** facturación auditable y compatible con GDPR; requiere que el cliente reporte contadores de forma verificable (Fase 5 operativa).
