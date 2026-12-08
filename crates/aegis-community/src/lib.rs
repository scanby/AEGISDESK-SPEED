#![forbid(unsafe_code)]
//! Documentación, tutoriales y contenidos anti-estafa (Fase 5).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tutorial,
    AntiFraud,
    CaseStudy,
    Faq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    pub kind: Kind,
    pub title: &'static str,
    pub path: &'static str,
}

pub const RESOURCES: [Resource; 10] = [
    Resource {
        kind: Kind::Tutorial,
        title: "Primeros pasos con el cliente web",
        path: "docs/tutorials/web-client.md",
    },
    Resource {
        kind: Kind::Tutorial,
        title: "Acceso desatendido seguro",
        path: "docs/tutorials/unattended.md",
    },
    Resource {
        kind: Kind::Tutorial,
        title: "Elevación JIT paso a paso",
        path: "docs/tutorials/jit-elevation.md",
    },
    Resource {
        kind: Kind::Tutorial,
        title: "Autoalojamiento del relay",
        path: "docs/tutorials/self-host.md",
    },
    Resource {
        kind: Kind::AntiFraud,
        title: "Cómo detectar una estafa de soporte técnico",
        path: "docs/anti-fraud/scam-guide.md",
    },
    Resource {
        kind: Kind::AntiFraud,
        title: "Aviso obligatorio para usuarios finales",
        path: "docs/anti-fraud/warning.md",
    },
    Resource {
        kind: Kind::AntiFraud,
        title: "Verificación de huella del técnico",
        path: "docs/anti-fraud/fingerprint.md",
    },
    Resource {
        kind: Kind::CaseStudy,
        title: "MSP reduce costes con concurrencia ilimitada",
        path: "docs/case-studies/msp.md",
    },
    Resource {
        kind: Kind::CaseStudy,
        title: "PYME regulada con soberanía de datos",
        path: "docs/case-studies/gdpr.md",
    },
    Resource {
        kind: Kind::Faq,
        title: "Preguntas frecuentes de facturación",
        path: "docs/faq/billing.md",
    },
];

pub fn by_kind(kind: Kind) -> Vec<&'static Resource> {
    RESOURCES.iter().filter(|r| r.kind == kind).collect()
}

pub fn markdown_index() -> String {
    let mut out = String::from("# Recursos de la comunidad AegisDesk\n\n");
    for resource in &RESOURCES {
        out.push_str(&format!("- [{}]({})\n", resource.title, resource.path));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_all_categories() {
        assert_eq!(RESOURCES.len(), 10);
        assert_eq!(by_kind(Kind::AntiFraud).len(), 3);
        assert_eq!(by_kind(Kind::Tutorial).len(), 4);
    }

    #[test]
    fn index_lists_resources() {
        let index = markdown_index();
        assert!(index.contains("Recursos de la comunidad"));
        assert!(index.contains("docs/anti-fraud/scam-guide.md"));
    }
}
