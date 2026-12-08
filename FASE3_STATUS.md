# Informe de avance — Fase 3: enterprise zero-trust

**Estado:** completada a nivel de código · **Crate:** `aegis-enterprise`

| Requisito | Implementación | Evidencia |
|---|---|---|
| Posture checks continuos con corte en caliente | `PostureEngine`: checks (cifrado de disco, EDR, parches), `evaluate()` y `should_drop()` | test `posture_drops_session_on_failure` + `enterprise-demo` |
| RBAC corporativo | `CorpRole::{Viewer, Technician, Admin}` y `permissions_for()` sobre los flags de `aegis-session` | test `rbac_limits_permissions` |
| SSO/OIDC | `OidcConfig` + `Claims` + `validate_claims()` (emisor, audiencia, exp) | test `oidc_validation` + `enterprise-demo` |
| Export SIEM | `to_syslog()` (RFC5424-like), `AuditLog::export_cef()` y `export_jsonl()` | test `siem_export_contains_action` + `audit-demo` |
| White-label | Generador de cliente previsto en Server Pro (Fase 5 comercial) | documentado |
| Pentest externo / SOC 2 | Actividades operativas; requieren auditoría externa | pendiente operativo |

## Nota de seguridad

`validate_claims` comprueba emisor, audiencia y caducidad, **pero no verifica la firma JWT**: esa responsabilidad recae en el SDK del IdP (Entra/Okta/Keycloak) antes de construir los `Claims`. Está documentado en el código para evitar una falsa sensación de seguridad.

## Salida real

```
[OK] posture: sesión se corta por ["edr_running"]
[OK] RBAC: viewer sin input=true
[OK] OIDC: claims válidos para u-1
[OK] SIEM: <14>1 ... aegisdesk audit - 0 - event | action=elevation.grant | session=s-1 | actor=tech
```

## Pendiente operativo

- Firmar la integración real con un IdP y verificar la firma del token.
- Ejecutar pentest externo y bug bounty (KPI: MTTR <15 min, parche critical <72 h).
- Preparar SOC 2 Type I / ISO 27001.
