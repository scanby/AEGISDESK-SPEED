#![forbid(unsafe_code)]
//! Modelo de precios transparente y medición de uso (Fase 5).
//!
//! Diferencia frente a AnyDesk: **concurrencia ilimitada incluida** y facturación
//! mensual o anual sin recargos ocultos por añadir conexiones simultáneas.

use thiserror::Error;

pub const MINUTE_CENTS: u64 = 1;
pub const AI_CREDIT_CENTS: u64 = 2;
pub const RELAY_MB_CENTS: u64 = 1;
pub const RECORDING_MB_CENTS: u64 = 5;
pub const RESOLVED_TICKET_CENTS: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    Community,
    Personal,
    Technician,
    Business,
    Enterprise,
}

impl Plan {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Community => "Community (OSS)",
            Self::Personal => "Personal",
            Self::Technician => "Technician",
            Self::Business => "Business",
            Self::Enterprise => "Enterprise",
        }
    }

    /// Precio mensual en céntimos. Enterprise se cotiza aparte (0 = a medida).
    pub fn monthly_cents(&self) -> u64 {
        match self {
            Self::Community => 0,
            Self::Personal => 999,
            Self::Technician => 1990,
            Self::Business => 4990,
            Self::Enterprise => 0,
        }
    }

    /// Facturación anual: 10 meses (2 meses gratis ≈ 16,7 % de descuento).
    pub fn annual_cents(&self) -> u64 {
        self.monthly_cents() * 10
    }

    pub fn allowance(&self) -> Allowance {
        match self {
            Self::Community => Allowance::default(),
            Self::Personal => Allowance {
                sessions: 100,
                minutes: 600,
                ai_credits: 0,
                relay_mb: 500,
                recording_mb: 100,
            },
            Self::Technician => Allowance {
                sessions: u32::MAX,
                minutes: 5_000,
                ai_credits: 100,
                relay_mb: 5_000,
                recording_mb: 1_000,
            },
            Self::Business => Allowance {
                sessions: u32::MAX,
                minutes: 50_000,
                ai_credits: 2_000,
                relay_mb: 50_000,
                recording_mb: 10_000,
            },
            Self::Enterprise => Allowance {
                sessions: u32::MAX,
                minutes: u64::MAX,
                ai_credits: u32::MAX,
                relay_mb: u64::MAX,
                recording_mb: u64::MAX,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Allowance {
    pub sessions: u32,
    pub minutes: u64,
    pub ai_credits: u32,
    pub relay_mb: u64,
    pub recording_mb: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub sessions: u32,
    pub minutes: u64,
    pub ai_credits: u32,
    pub relay_mb: u64,
    pub recording_mb: u64,
    pub resolved_tickets: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineItem {
    pub description: String,
    pub amount_cents: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    pub plan: Plan,
    pub period: String,
    pub lines: Vec<LineItem>,
    pub total_cents: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BillingError {
    #[error("plan Enterprise requiere cotización; no se puede facturar automáticamente")]
    EnterpriseQuote,
}

fn overage_line(description: &str, used: u64, included: u64, rate: u64) -> Option<LineItem> {
    let extra = used.saturating_sub(included);
    if extra == 0 {
        return None;
    }
    Some(LineItem {
        description: format!("{} ({} incluidos)", description, included),
        amount_cents: extra.saturating_mul(rate),
    })
}

/// Calcula la factura. `outcome` activa el precio por ticket resuelto.
pub fn invoice_with_outcome(
    plan: Plan,
    usage: &Usage,
    annual: bool,
    outcome: bool,
) -> Result<Invoice, BillingError> {
    if plan == Plan::Enterprise {
        return Err(BillingError::EnterpriseQuote);
    }

    let allowance = plan.allowance();
    let base = if annual {
        plan.annual_cents()
    } else {
        plan.monthly_cents()
    };
    let mut lines = vec![LineItem {
        description: format!(
            "{} ({})",
            plan.label(),
            if annual { "anual" } else { "mensual" }
        ),
        amount_cents: base,
    }];

    let candidates = [
        overage_line("minutos", usage.minutes, allowance.minutes, MINUTE_CENTS),
        overage_line(
            "créditos IA",
            usage.ai_credits as u64,
            allowance.ai_credits as u64,
            AI_CREDIT_CENTS,
        ),
        overage_line(
            "relay MB",
            usage.relay_mb,
            allowance.relay_mb,
            RELAY_MB_CENTS,
        ),
        overage_line(
            "grabación MB",
            usage.recording_mb,
            allowance.recording_mb,
            RECORDING_MB_CENTS,
        ),
    ];
    for line in candidates.into_iter().flatten() {
        lines.push(line);
    }

    if outcome && usage.resolved_tickets > 0 {
        lines.push(LineItem {
            description: format!("tickets resueltos ({})", usage.resolved_tickets),
            amount_cents: (usage.resolved_tickets as u64).saturating_mul(RESOLVED_TICKET_CENTS),
        });
    }

    let total = lines
        .iter()
        .fold(0u64, |sum, line| sum.saturating_add(line.amount_cents));
    Ok(Invoice {
        plan,
        period: if annual { "anual" } else { "mensual" }.into(),
        lines,
        total_cents: total,
    })
}

pub fn invoice(plan: Plan, usage: &Usage, annual: bool) -> Result<Invoice, BillingError> {
    invoice_with_outcome(plan, usage, annual, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technician_includes_unlimited_concurrency() {
        let allowance = Plan::Technician.allowance();
        assert_eq!(allowance.sessions, u32::MAX);
        assert_eq!(Plan::Technician.monthly_cents(), 1990);
        assert_eq!(Plan::Technician.annual_cents(), 19900);
    }

    #[test]
    fn no_overage_within_allowance() {
        let usage = Usage {
            sessions: 50,
            minutes: 300,
            relay_mb: 100,
            ..Default::default()
        };
        let invoice = invoice(Plan::Technician, &usage, false).expect("invoice");
        assert_eq!(invoice.lines.len(), 1);
        assert_eq!(invoice.total_cents, 1990);
    }

    #[test]
    fn overages_are_metered() {
        let usage = Usage {
            minutes: 5_010,
            ai_credits: 105,
            relay_mb: 5_100,
            ..Default::default()
        };
        let invoice = invoice(Plan::Technician, &usage, false).expect("invoice");
        assert_eq!(invoice.total_cents, 1990 + 10 + 10 + 100);
    }

    #[test]
    fn outcome_pricing_and_enterprise_quote() {
        let usage = Usage {
            resolved_tickets: 5,
            ..Default::default()
        };
        let outcome = invoice_with_outcome(Plan::Business, &usage, false, true).expect("invoice");
        assert!(outcome.total_cents >= 5 * RESOLVED_TICKET_CENTS);
        assert!(invoice(Plan::Enterprise, &usage, false).is_err());
    }
}
