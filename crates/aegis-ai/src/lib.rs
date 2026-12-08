#![forbid(unsafe_code)]
//! Diferenciadores IA (Fase 4): copiloto con humano en el bucle y marketplace.

use thiserror::Error;

// ---------------------------------------------------------------------------
// Copiloto de sesión
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopilotEvent {
    Screen,
    File,
    Chat,
    Elevation,
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub events: usize,
    pub files: usize,
    pub elevated: bool,
    pub risk: Risk,
}

pub fn summarize(events: &[CopilotEvent]) -> Summary {
    let files = events.iter().filter(|e| **e == CopilotEvent::File).count();
    let elevated = events.contains(&CopilotEvent::Elevation);
    let commands = events
        .iter()
        .filter(|e| **e == CopilotEvent::Command)
        .count();
    let risk = if elevated || commands > 2 {
        Risk::High
    } else if files > 0 {
        Risk::Medium
    } else {
        Risk::Low
    };
    Summary {
        events: events.len(),
        files,
        elevated,
        risk,
    }
}

/// Sugerencia conservadora basada en reglas: nunca ejecuta nada por sí sola.
pub fn suggest(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    if lower.contains("no veo") || lower.contains("pantalla negra") {
        Some("Comprobar permiso VIEW_SCREEN y captura del host")
    } else if lower.contains("lento") || lower.contains("latencia") {
        Some("Forzar conexión directa y reducir resolución")
    } else if lower.contains("archivo") {
        Some("Verificar permisos FILE_READ/FILE_WRITE antes de transferir")
    } else {
        None
    }
}

/// Toda acción destructiva o privilegiada exige aprobación humana.
pub fn requires_approval(command: &str) -> bool {
    let lower = command.to_lowercase();
    [
        "rm ",
        "del ",
        "format",
        "sudo",
        "admin",
        "reg delete",
        "taskkill",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Enmascara correos y números de 8–12 dígitos para reducir fuga de datos.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' {
            let mut start = i;
            while start > 0 && (chars[start - 1].is_alphanumeric() || chars[start - 1] == '.') {
                start -= 1;
            }
            let mut end = i + 1;
            while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '.') {
                end += 1;
            }
            for _ in start..end {
                out.push('*');
            }
            i = end;
            continue;
        }
        if chars[i].is_ascii_digit() {
            let mut end = i;
            while end < chars.len() && chars[end].is_ascii_digit() {
                end += 1;
            }
            if end - i >= 8 {
                for _ in i..end {
                    out.push('#');
                }
            } else {
                for c in &chars[i..end] {
                    out.push(*c);
                }
            }
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Marketplace
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Integration {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
}

pub const CATALOG: [Integration; 10] = [
    Integration {
        id: "servicenow",
        name: "ServiceNow",
        category: "ITSM",
    },
    Integration {
        id: "jira",
        name: "Jira Service Management",
        category: "ITSM",
    },
    Integration {
        id: "slack",
        name: "Slack",
        category: "Colaboración",
    },
    Integration {
        id: "teams",
        name: "Microsoft Teams",
        category: "Colaboración",
    },
    Integration {
        id: "splunk",
        name: "Splunk",
        category: "SIEM",
    },
    Integration {
        id: "wazuh",
        name: "Wazuh",
        category: "SIEM",
    },
    Integration {
        id: "intune",
        name: "Microsoft Intune",
        category: "MDM",
    },
    Integration {
        id: "atera",
        name: "Atera",
        category: "RMM",
    },
    Integration {
        id: "ninja",
        name: "NinjaOne",
        category: "RMM",
    },
    Integration {
        id: "zendesk",
        name: "Zendesk",
        category: "Helpdesk",
    },
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MarketplaceError {
    #[error("integración no encontrada: {0}")]
    NotFound(String),
}

pub fn find(id: &str) -> Option<&'static Integration> {
    CATALOG.iter().find(|integration| integration.id == id)
}

pub fn install(id: &str) -> Result<&'static Integration, MarketplaceError> {
    find(id).ok_or_else(|| MarketplaceError::NotFound(id.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copilot_summarizes_risk() {
        let low = summarize(&[CopilotEvent::Screen, CopilotEvent::Chat]);
        assert_eq!(low.risk, Risk::Low);
        let high = summarize(&[CopilotEvent::File, CopilotEvent::Elevation]);
        assert_eq!(high.risk, Risk::High);
        assert!(high.elevated);
    }

    #[test]
    fn suggestions_are_conservative() {
        assert!(suggest("no veo la pantalla").is_some());
        assert!(suggest("todo bien").is_none());
        assert!(requires_approval("sudo rm -rf /tmp"));
        assert!(!requires_approval("ping 127.0.0.1"));
    }

    #[test]
    fn redacts_emails_and_long_digits() {
        let result = redact("contacto: ana@acme.com tel 1234567890");
        assert!(result.contains("************"));
        assert!(result.contains("##########"));
        assert!(!result.contains("acme.com"));
    }

    #[test]
    fn marketplace_catalog_is_complete() {
        assert_eq!(CATALOG.len(), 10);
        assert_eq!(
            install("jira").expect("install").name,
            "Jira Service Management"
        );
        assert!(install("desconocida").is_err());
    }
}
