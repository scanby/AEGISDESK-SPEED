#![forbid(unsafe_code)]
//! Despliegue cloud multi-región, soberanía de datos y SLA (Fase 5).

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    EuCentral,
    EuWest,
    UsEast,
    ApSouthEast,
}

impl Region {
    pub fn code(&self) -> &'static str {
        match self {
            Self::EuCentral => "eu-central-1",
            Self::EuWest => "eu-west-1",
            Self::UsEast => "us-east-1",
            Self::ApSouthEast => "ap-southeast-1",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::EuCentral => "UE (centro)",
            Self::EuWest => "UE (oeste)",
            Self::UsEast => "EE. UU. (este)",
            Self::ApSouthEast => "APAC (sureste)",
        }
    }

    pub fn residency(&self) -> &'static str {
        match self {
            Self::EuCentral | Self::EuWest => "EU",
            Self::UsEast => "US",
            Self::ApSouthEast => "APAC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sla {
    /// Disponibilidad objetivo en partes por millón: 999_500 = 99,95 %.
    pub uptime_ppm: u32,
    pub response_minutes: u32,
    pub support_24x7: bool,
}

impl Default for Sla {
    fn default() -> Self {
        Self {
            uptime_ppm: 999_500,
            response_minutes: 15,
            support_24x7: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deployment {
    pub region: Region,
    pub sla: Sla,
    pub replicas: u8,
}

impl Deployment {
    pub fn new(region: Region) -> Self {
        Self {
            region,
            sla: Sla::default(),
            replicas: 3,
        }
    }

    pub fn meets_sla(&self, observed_ppm: u32) -> bool {
        observed_ppm >= self.sla.uptime_ppm
    }

    pub fn description(&self) -> String {
        format!(
            "{} ({}) — {:.2}% SLA, {} réplicas",
            self.region.label(),
            self.region.code(),
            self.sla.uptime_ppm as f64 / 10_000.0,
            self.replicas
        )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CloudError {
    #[error("residencia no soportada: {0}")]
    UnsupportedResidency(String),
}

/// Selecciona la región según el requisito de soberanía de datos.
pub fn recommend(residency: &str) -> Result<Region, CloudError> {
    match residency.to_uppercase().as_str() {
        "EU" | "GDPR" => Ok(Region::EuCentral),
        "US" => Ok(Region::UsEast),
        "APAC" => Ok(Region::ApSouthEast),
        other => Err(CloudError::UnsupportedResidency(other.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residency_selects_region() {
        assert_eq!(recommend("EU").expect("region"), Region::EuCentral);
        assert_eq!(recommend("us").expect("region"), Region::UsEast);
        assert!(recommend("MARTE").is_err());
    }

    #[test]
    fn sla_is_enforced() {
        let deployment = Deployment::new(Region::EuWest);
        assert!(deployment.meets_sla(999_900));
        assert!(!deployment.meets_sla(999_000));
        assert!(deployment.description().contains("99.95%"));
    }
}
