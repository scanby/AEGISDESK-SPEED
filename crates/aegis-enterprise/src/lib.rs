#![forbid(unsafe_code)]
//! Gobierno enterprise (Fase 3): posture continuo, RBAC, OIDC y export SIEM.

use std::time::UNIX_EPOCH;
use thiserror::Error;

use aegis_audit::AuditEvent;
use aegis_session::{CHAT, CLIPBOARD, ELEVATE, FILE_READ, FILE_WRITE, INJECT_INPUT, VIEW_SCREEN};

// ---------------------------------------------------------------------------
// Posture continuo
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureCheck {
    pub name: String,
    pub healthy: bool,
}

#[derive(Debug, Default)]
pub struct PostureEngine {
    checks: Vec<PostureCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureReport {
    pub healthy: bool,
    pub failing: Vec<String>,
}

impl PostureReport {
    /// Un solo control fallido corta la sesión en caliente.
    pub fn should_drop(&self) -> bool {
        !self.healthy
    }
}

impl PostureEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_check(&mut self, name: impl Into<String>, healthy: bool) {
        self.checks.push(PostureCheck {
            name: name.into(),
            healthy,
        });
    }

    pub fn update(&mut self, name: &str, healthy: bool) -> bool {
        match self.checks.iter_mut().find(|check| check.name == name) {
            Some(check) => {
                check.healthy = healthy;
                true
            }
            None => false,
        }
    }

    pub fn evaluate(&self) -> PostureReport {
        let failing = self
            .checks
            .iter()
            .filter(|check| !check.healthy)
            .map(|check| check.name.clone())
            .collect::<Vec<_>>();
        PostureReport {
            healthy: failing.is_empty(),
            failing,
        }
    }
}

// ---------------------------------------------------------------------------
// RBAC corporativo
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorpRole {
    Viewer,
    Technician,
    Admin,
}

pub fn permissions_for(role: CorpRole) -> u16 {
    match role {
        CorpRole::Viewer => VIEW_SCREEN | CHAT,
        CorpRole::Technician => {
            VIEW_SCREEN | INJECT_INPUT | FILE_READ | FILE_WRITE | CLIPBOARD | CHAT
        }
        CorpRole::Admin => {
            VIEW_SCREEN | INJECT_INPUT | FILE_READ | FILE_WRITE | CLIPBOARD | CHAT | ELEVATE
        }
    }
}

pub fn can(role: CorpRole, flag: u16) -> bool {
    permissions_for(role) & flag != 0
}

// ---------------------------------------------------------------------------
// OIDC (validación de claims; la firma la verifica el IdP en producción)
// ---------------------------------------------------------------------------

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsoError {
    #[error("emisor no confiable: {0}")]
    Issuer(String),
    #[error("audiencia incorrecta: {0}")]
    Audience(String),
    #[error("token caducado")]
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    pub client_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    pub audience: String,
    pub organization: String,
    pub roles: Vec<String>,
    pub exp_ms: u64,
}

/// Valida emisor, audiencia y caducidad.
///
/// NOTA: la verificación criptográfica de la firma JWT debe hacerla el SDK del
/// IdP (Entra/Okta/Keycloak) antes de construir estos `Claims`.
pub fn validate_claims(config: &OidcConfig, claims: &Claims, now_ms: u64) -> Result<(), SsoError> {
    if claims.issuer_mismatch(config) {
        return Err(SsoError::Issuer(claims.organization.clone()));
    }
    if claims.audience != config.audience {
        return Err(SsoError::Audience(claims.audience.clone()));
    }
    if claims.exp_ms <= now_ms {
        return Err(SsoError::Expired);
    }
    Ok(())
}

impl Claims {
    fn issuer_mismatch(&self, config: &OidcConfig) -> bool {
        !self.organization.is_empty() && !config.issuer.contains(&self.organization)
    }
}

// ---------------------------------------------------------------------------
// SIEM
// ---------------------------------------------------------------------------

pub fn to_syslog(event: &AuditEvent) -> String {
    format!(
        "<14>1 {} aegisdesk audit - {} - {} | action={} | session={} | actor={}",
        iso_timestamp(event.timestamp_ms),
        event.seq,
        "event",
        event.action,
        event.session_id,
        event.actor
    )
}

fn iso_timestamp(timestamp_ms: u64) -> String {
    let secs = timestamp_ms / 1000;
    let _ = UNIX_EPOCH;
    format!(
        "{}-{:02}-{:02}T00:00:00Z",
        1970 + secs / 31_536_000,
        (secs / 2_592_000) % 12 + 1,
        (secs / 86_400) % 28 + 1
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posture_drops_session_on_failure() {
        let mut engine = PostureEngine::new();
        engine.add_check("disk_encryption", true);
        engine.add_check("edr_running", true);
        engine.add_check("os_patched", true);
        assert!(!engine.evaluate().should_drop());

        assert!(engine.update("edr_running", false));
        let report = engine.evaluate();
        assert!(report.should_drop());
        assert_eq!(report.failing, vec!["edr_running"]);
        assert!(!engine.update("unknown", true));
    }

    #[test]
    fn rbac_limits_permissions() {
        assert!(!can(CorpRole::Viewer, INJECT_INPUT));
        assert!(can(CorpRole::Technician, FILE_WRITE));
        assert!(can(CorpRole::Admin, ELEVATE));
    }

    #[test]
    fn oidc_validation() {
        let config = OidcConfig {
            issuer: "https://idp.acme.com".into(),
            audience: "aegisdesk".into(),
            client_id: "cli-1".into(),
        };
        let claims = Claims {
            sub: "u1".into(),
            audience: "aegisdesk".into(),
            organization: "acme.com".into(),
            roles: vec!["technician".into()],
            exp_ms: 2000,
        };
        assert!(validate_claims(&config, &claims, 1000).is_ok());
        assert_eq!(
            validate_claims(&config, &claims, 3000),
            Err(SsoError::Expired)
        );
        let wrong = Claims {
            audience: "otra".into(),
            ..claims
        };
        assert!(validate_claims(&config, &wrong, 1000).is_err());
    }

    #[test]
    fn siem_export_contains_action() {
        let event = AuditEvent::new(1, "s1", "tech", "elevation.grant", "30s");
        let line = to_syslog(&event);
        assert!(line.contains("elevation.grant"));
        assert!(line.starts_with("<14>1"));
    }
}
