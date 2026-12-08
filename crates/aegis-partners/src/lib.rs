#![forbid(unsafe_code)]
//! Programa MSP/partner: niveles, revenue share y marca blanca (Fase 5).

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Silver,
    Gold,
    Platinum,
}

impl Tier {
    /// Comisión sobre MRR en puntos básicos (1000 = 10 %).
    pub fn revenue_share_bps(&self) -> u16 {
        match self {
            Self::Silver => 1_000,
            Self::Gold => 1_500,
            Self::Platinum => 2_000,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Silver => "Silver",
            Self::Gold => "Gold",
            Self::Platinum => "Platinum",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhiteLabel {
    pub brand_name: String,
    pub primary_color: String,
    pub support_domain: String,
}

impl WhiteLabel {
    pub fn new(brand_name: impl Into<String>) -> Self {
        let brand = brand_name.into();
        Self {
            support_domain: format!("soporte.{}", brand.to_lowercase().replace(' ', "-")),
            brand_name: brand,
            primary_color: "#c94138".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partner {
    pub id: String,
    pub name: String,
    pub tier: Tier,
    pub white_label: WhiteLabel,
}

impl Partner {
    pub fn new(id: impl Into<String>, name: impl Into<String>, tier: Tier) -> Self {
        let name = name.into();
        Self {
            id: id.into(),
            white_label: WhiteLabel::new(&name),
            name,
            tier,
        }
    }

    pub fn commission_cents(&self, mrr_cents: u64) -> u64 {
        mrr_cents.saturating_mul(self.tier.revenue_share_bps() as u64) / 10_000
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PartnerError {
    #[error("partner duplicado: {0}")]
    Duplicate(String),
    #[error("partner no encontrado: {0}")]
    NotFound(String),
}

#[derive(Debug, Default)]
pub struct PartnerProgram {
    partners: Vec<Partner>,
}

impl PartnerProgram {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, partner: Partner) -> Result<(), PartnerError> {
        if self.partners.iter().any(|p| p.id == partner.id) {
            return Err(PartnerError::Duplicate(partner.id));
        }
        self.partners.push(partner);
        Ok(())
    }

    pub fn find(&self, id: &str) -> Result<&Partner, PartnerError> {
        self.partners
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| PartnerError::NotFound(id.into()))
    }

    pub fn partner_count(&self) -> usize {
        self.partners.len()
    }

    pub fn total_commission_cents(&self, mrr_cents: u64) -> u64 {
        self.partners.iter().fold(0, |sum, p| {
            sum.saturating_add(p.commission_cents(mrr_cents))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_pay_more_at_higher_levels() {
        let silver = Partner::new("p1", "Soporte Norte", Tier::Silver);
        let gold = Partner::new("p2", "Soporte Sur", Tier::Gold);
        assert!(gold.commission_cents(100_000) > silver.commission_cents(100_000));
        assert_eq!(silver.commission_cents(100_000), 10_000);
    }

    #[test]
    fn white_label_domain_is_derived() {
        let partner = Partner::new("p1", "ACME Soporte", Tier::Silver);
        assert_eq!(partner.white_label.support_domain, "soporte.acme-soporte");
    }

    #[test]
    fn program_rejects_duplicates_and_lists_partners() {
        let mut program = PartnerProgram::new();
        program
            .register(Partner::new("p1", "Uno", Tier::Silver))
            .expect("register");
        assert!(program
            .register(Partner::new("p1", "Otro", Tier::Gold))
            .is_err());
        assert!(program.find("p1").is_ok());
        assert!(program.find("p9").is_err());
        assert_eq!(program.partner_count(), 1);
        assert_eq!(program.total_commission_cents(100_000), 10_000);
    }
}
