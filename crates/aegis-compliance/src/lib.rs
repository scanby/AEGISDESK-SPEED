#![forbid(unsafe_code)]
//! Seguimiento de madurez para certificaciones (Fase 5).

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framework {
    Soc2,
    Iso27001,
    Gdpr,
}

impl Framework {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Soc2 => "SOC 2",
            Self::Iso27001 => "ISO 27001",
            Self::Gdpr => "GDPR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlStatus {
    Implemented,
    Partial,
    Missing,
}

impl ControlStatus {
    fn score(self) -> u8 {
        match self {
            Self::Implemented => 100,
            Self::Partial => 50,
            Self::Missing => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Control {
    pub id: &'static str,
    pub name: &'static str,
    pub framework: Framework,
    pub status: ControlStatus,
    pub evidence: &'static str,
}

pub const CONTROLS: [Control; 13] = [
    Control {
        id: "CC6.1",
        name: "Control de acceso",
        framework: Framework::Soc2,
        status: ControlStatus::Implemented,
        evidence: "aegis-credentials + SecretStore",
    },
    Control {
        id: "CC6.6",
        name: "Protección frente a amenazas externas",
        framework: Framework::Soc2,
        status: ControlStatus::Implemented,
        evidence: "TLS 1.3 + AEAD + ReplayGuard",
    },
    Control {
        id: "CC7.2",
        name: "Monitorización",
        framework: Framework::Soc2,
        status: ControlStatus::Implemented,
        evidence: "aegis-audit (cadena SHA-256)",
    },
    Control {
        id: "CC7.3",
        name: "Respuesta a incidentes",
        framework: Framework::Soc2,
        status: ControlStatus::Partial,
        evidence: "runbook pendiente de ejercicio",
    },
    Control {
        id: "CC8.1",
        name: "Gestión de cambios",
        framework: Framework::Soc2,
        status: ControlStatus::Implemented,
        evidence: "CI + SBOM + builds --locked",
    },
    Control {
        id: "A.5.15",
        name: "Gestión de acceso",
        framework: Framework::Iso27001,
        status: ControlStatus::Implemented,
        evidence: "RBAC corp/permissions",
    },
    Control {
        id: "A.6.7",
        name: "Trabajo remoto",
        framework: Framework::Iso27001,
        status: ControlStatus::Implemented,
        evidence: "sesión E2E + políticas",
    },
    Control {
        id: "A.8.12",
        name: "Prevención de fuga de datos",
        framework: Framework::Iso27001,
        status: ControlStatus::Partial,
        evidence: "redact() + DLP pendiente",
    },
    Control {
        id: "A.8.16",
        name: "Actividades de monitorización",
        framework: Framework::Iso27001,
        status: ControlStatus::Implemented,
        evidence: "SIEM syslog/CEF/JSON",
    },
    Control {
        id: "A.8.23",
        name: "Filtrado web",
        framework: Framework::Iso27001,
        status: ControlStatus::Missing,
        evidence: "sin implementar",
    },
    Control {
        id: "ART32",
        name: "Seguridad del tratamiento",
        framework: Framework::Gdpr,
        status: ControlStatus::Implemented,
        evidence: "Argon2id + cifrado E2E",
    },
    Control {
        id: "ART33",
        name: "Notificación de brechas",
        framework: Framework::Gdpr,
        status: ControlStatus::Partial,
        evidence: "plan de incidentes previsto",
    },
    Control {
        id: "ART25",
        name: "Privacidad por diseño",
        framework: Framework::Gdpr,
        status: ControlStatus::Implemented,
        evidence: "self-hosting + soberanía de datos",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    pub framework: Framework,
    pub total: usize,
    pub implemented: usize,
    pub partial: usize,
    pub missing: usize,
    pub score_percent: u8,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ComplianceError {
    #[error("framework sin controles registrados: {0}")]
    NoControls(String),
}

pub fn controls_for(framework: Framework) -> Vec<&'static Control> {
    CONTROLS
        .iter()
        .filter(|c| c.framework == framework)
        .collect()
}

pub fn readiness(framework: Framework) -> Result<Readiness, ComplianceError> {
    let controls = controls_for(framework);
    if controls.is_empty() {
        return Err(ComplianceError::NoControls(framework.code().into()));
    }
    let implemented = controls
        .iter()
        .filter(|c| c.status == ControlStatus::Implemented)
        .count();
    let partial = controls
        .iter()
        .filter(|c| c.status == ControlStatus::Partial)
        .count();
    let missing = controls
        .iter()
        .filter(|c| c.status == ControlStatus::Missing)
        .count();
    let sum: u16 = controls.iter().map(|c| c.status.score() as u16).sum();
    let score = (sum / controls.len() as u16) as u8;
    Ok(Readiness {
        framework,
        total: controls.len(),
        implemented,
        partial,
        missing,
        score_percent: score,
    })
}

pub fn gaps(framework: Framework) -> Vec<&'static Control> {
    controls_for(framework)
        .into_iter()
        .filter(|c| c.status != ControlStatus::Implemented)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soc2_readiness_is_measurable() {
        let report = readiness(Framework::Soc2).expect("readiness");
        assert_eq!(report.framework, Framework::Soc2);
        assert_eq!(report.total, 5);
        assert_eq!(report.implemented, 4);
        assert!(report.score_percent >= 80);
    }

    #[test]
    fn gaps_highlight_pending_controls() {
        let gaps_iso = gaps(Framework::Iso27001);
        assert_eq!(gaps_iso.len(), 2);
        assert!(gaps_iso.iter().any(|c| c.id == "A.8.23"));
    }

    #[test]
    fn all_frameworks_have_controls() {
        for framework in [Framework::Soc2, Framework::Iso27001, Framework::Gdpr] {
            assert!(readiness(framework).is_ok());
        }
    }
}
