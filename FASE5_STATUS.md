# Informe de avance — Fase 5: monetización y escala

**Estado:** completada a nivel de código (andamiaje comercial). Los resultados económicos reales dependen de la operación.

| Entregable | Contenido | Crate |
|---|---|---|
| Planes y precios transparentes | Community/Personal/Technician/Business/Enterprise, mensual o anual (10 meses), concurrencia ilimitada incluida | `aegis-billing` |
| Medición de uso | Sesiones, minutos, créditos IA, relay MB, grabación MB y tickets resueltos con líneas de factura | `aegis-billing` |
| Pago por resultado | Precio por ticket resuelto (200 céntimos) activable | `aegis-billing` |
| Programa MSP/partner | Niveles Silver/Gold/Platinum con revenue share 10/15/20 %, alta y búsqueda de partners | `aegis-partners` |
| Marca blanca | Nombre, color primario y dominio de soporte derivados | `aegis-partners` |
| Certificaciones | Matriz de 13 controles SOC 2 / ISO 27001 / GDPR con estado, evidencia y % de madurez | `aegis-compliance` |
| Cloud multi-región | Regiones EU/EE.UU./APAC, selección por soberanía, SLA 99,95 %, 3 réplicas y 24/7 | `aegis-cloud` |
| Comunidad | Catálogo de 10 recursos (tutoriales, anti-fraude, casos de estudio, FAQ) | `aegis-community` |
| CLI | `billing-demo`, `partners-demo`, `compliance-demo`, `cloud-demo`, `community-demo` | `aegis-cli` |

## Evidencia de verificación

```
cargo test --workspace                  -> 86 tests, 0 fallos
cargo clippy --workspace --all-targets -- -D warnings -> exit 0
cargo fmt --all -- --check              -> exit 0
cargo audit                             -> 0 vulnerabilidades
smoke relay / relay+TLS / web           -> OK / OK / SMOKE WEB OK
aegis doctor                            -> 11/11
```

Salida real de los demos:

```
[OK] factura Technician: 4 líneas, 2110 céntimos
[OK] pago por resultado: 3 tickets × 200 céntimos
[OK] concurrencia ilimitada incluida (sin recargo por conexión)
[OK] partner Soporte Norte (Gold): comisión 1500 céntimos sobre 100 EUR de MRR
[OK] SOC 2: 5 controles, 4 implementados, 1 parciales, 0 ausentes (90% madurez)
[OK] ISO 27001: 5 controles, 3 implementados, 1 parciales, 1 ausentes (70% madurez)
[OK] GDPR: 3 controles, 2 implementados, 1 parciales, 0 ausentes (83% madurez)
[OK] despliegue recomendado: UE (centro) (eu-central-1) — 99.95% SLA, 3 réplicas
[OK] catálogo de comunidad: 10 recursos, 3 guías anti-fraude
```

## Diferenciadores comerciales

1. **Sin topes de concurrencia**: el plan Technician incluye conexiones simultáneas ilimitadas, frente al modelo de AnyDesk (1 conexión en Solo/Standard, 2 en Advanced y add-ons por nivel).
2. **Facturación mensual o anual** con 2 meses gratis en la modalidad anual, sin renovación silenciosa.
3. **Pago por resultado** opcional: el cliente paga por ticket resuelto, alineando coste con valor.
4. **Soberanía de datos**: selección automática de región UE para cumplir GDPR, sin salto por servidores sujetos a CLOUD Act.

## Pendiente puramente operativo

- Desplegar cloud gestionada multi-región real y publicar el SLA contractual.
- Integrar Stripe/Chargebee con el catálogo de planes y cobro híbrido.
- Ejecutar el programa de partners y emitir certificados SOC 2 Type II / ISO 27001 con auditor externo.
- Medir MRR, conversión freemium→paid (>5 %), LTV/CAC (>3) y churn (<2 % mensual).
- Publicar los contenidos de comunidad y impartir conferencias anti-estafa.
