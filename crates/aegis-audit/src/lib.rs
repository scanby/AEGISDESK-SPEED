#![forbid(unsafe_code)]
//! Registro de auditoría inmutable: cadena de hashes, verificación de
//! manipulación y exportación JSON Lines / CEF. Corrige SEC-08.

use std::{fs, path::Path};
use thiserror::Error;

const SEP: char = '\t';
const ZERO: [u8; 32] = [0u8; 32];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditError {
    #[error("cadena rota en el evento {seq}: hash anterior {found} != {expected}")]
    BrokenChain {
        seq: u64,
        expected: String,
        found: String,
    },
    #[error("línea de auditoría malformada: {0}")]
    Malformed(String),
    #[error("número de secuencia incorrecto: esperado {expected}, encontrado {found}")]
    BadSequence { expected: u64, found: u64 },
    #[error("E/S: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl AuditEvent {
    pub fn new(
        timestamp_ms: u64,
        session_id: impl Into<String>,
        actor: impl Into<String>,
        action: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            seq: 0,
            timestamp_ms,
            session_id: session_id.into(),
            actor: actor.into(),
            action: action.into(),
            detail: detail.into(),
        }
    }

    /// Representación canónica estable: `seq|ts|sesión|actor|acción|detalle`.
    pub fn canonical(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.seq,
            self.timestamp_ms,
            escape(&self.session_id),
            escape(&self.actor),
            escape(&self.action),
            escape(&self.detail)
        )
    }

    fn to_json(&self, hash: [u8; 32], prev: [u8; 32]) -> String {
        format!(
            "{{\"seq\":{},\"ts\":{},\"session\":{},\"actor\":{},\"action\":{},\"detail\":{},\"prev\":\"{}\",\"hash\":\"{}\"}}",
            self.seq,
            self.timestamp_ms,
            json_escape(&self.session_id),
            json_escape(&self.actor),
            json_escape(&self.action),
            json_escape(&self.detail),
            hex::encode(prev),
            hex::encode(hash)
        )
    }
}

fn hash_of(prev: [u8; 32], canonical: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update(canonical.as_bytes());
    hasher.finalize().into()
}

/// Registro en memoria con cadena de hashes.
#[derive(Debug, Default)]
pub struct AuditLog {
    prev: [u8; 32],
    events: Vec<AuditEvent>,
    hashes: Vec<[u8; 32]>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, mut event: AuditEvent) -> Result<[u8; 32], AuditError> {
        let expected = self.events.len() as u64 + 1;
        if event.seq != 0 && event.seq != expected {
            return Err(AuditError::BadSequence {
                expected,
                found: event.seq,
            });
        }
        event.seq = expected;
        let hash = hash_of(self.prev, &event.canonical());
        self.events.push(event);
        self.hashes.push(hash);
        self.prev = hash;
        Ok(hash)
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut prev = ZERO;
        for (index, event) in self.events.iter().enumerate() {
            let expected_seq = index as u64 + 1;
            if event.seq != expected_seq {
                return Err(AuditError::BadSequence {
                    expected: expected_seq,
                    found: event.seq,
                });
            }
            let hash = hash_of(prev, &event.canonical());
            if self.hashes[index] != hash {
                return Err(AuditError::BrokenChain {
                    seq: event.seq,
                    expected: hex::encode(hash),
                    found: hex::encode(self.hashes[index]),
                });
            }
            prev = hash;
        }
        Ok(())
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn last_hash(&self) -> [u8; 32] {
        self.prev
    }

    pub fn export_jsonl(&self) -> Result<String, AuditError> {
        self.verify()?;
        let mut out = String::new();
        for (index, event) in self.events.iter().enumerate() {
            out.push_str(&event.to_json(
                self.hashes[index],
                if index == 0 {
                    ZERO
                } else {
                    self.hashes[index - 1]
                },
            ));
            out.push('\n');
        }
        Ok(out)
    }

    pub fn export_cef(&self) -> Result<String, AuditError> {
        self.verify()?;
        let mut out = String::new();
        for event in &self.events {
            out.push_str(&format!(
                "CEF:0|AegisDesk|Audit|1.0|{}|{}|3|seq={} session={} actor={} ts={}\n",
                event.action,
                event.detail.replace('\n', " "),
                event.seq,
                event.session_id,
                event.actor,
                event.timestamp_ms
            ));
        }
        Ok(out)
    }
}

fn parse_hash(value: &str) -> Result<[u8; 32], AuditError> {
    let bytes = hex::decode(value).map_err(|e| AuditError::Malformed(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| AuditError::Malformed("hash de 32 bytes esperado".into()))
}

fn line_of(prev: [u8; 32], hash: [u8; 32], canonical: &str) -> String {
    format!(
        "{}{}{}{}{}",
        hex::encode(prev),
        SEP,
        hex::encode(hash),
        SEP,
        canonical
    )
}

/// Añade una línea a un fichero WORM. Verifica la cola antes de escribir.
pub fn append_to_file(
    path: &Path,
    session_id: &str,
    actor: &str,
    action: &str,
    detail: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], AuditError> {
    let prev = last_hash(path)?;
    let mut event = AuditEvent::new(timestamp_ms, session_id, actor, action, detail);
    let mut log = AuditLog::new();
    log.prev = prev;
    let hash = log.append_with_seq(&mut event, prev)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| AuditError::Io(e.to_string()))?;
    use std::io::Write;
    writeln!(file, "{}", line_of(prev, hash, &event.canonical()))
        .map_err(|e| AuditError::Io(e.to_string()))?;
    Ok(hash)
}

impl AuditLog {
    fn append_with_seq(
        &mut self,
        event: &mut AuditEvent,
        prev: [u8; 32],
    ) -> Result<[u8; 32], AuditError> {
        let seq = self.events.len() as u64 + 1;
        if event.seq != 0 && event.seq != seq {
            return Err(AuditError::BadSequence {
                expected: seq,
                found: event.seq,
            });
        }
        event.seq = seq;
        let hash = hash_of(prev, &event.canonical());
        self.prev = hash;
        Ok(hash)
    }
}

/// Devuelve el hash de la última línea, o cero si el fichero no existe.
pub fn last_hash(path: &Path) -> Result<[u8; 32], AuditError> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ZERO),
        Err(e) => return Err(AuditError::Io(e.to_string())),
    };
    let line = content.lines().last().unwrap_or("");
    if line.is_empty() {
        return Ok(ZERO);
    }
    let mut parts = line.splitn(3, SEP);
    let _prev = parts
        .next()
        .ok_or_else(|| AuditError::Malformed(line.into()))?;
    let hash = parts
        .next()
        .ok_or_else(|| AuditError::Malformed(line.into()))?;
    parse_hash(hash)
}

/// Verifica todas las líneas del fichero. Devuelve el número de eventos.
pub fn verify_file(path: &Path) -> Result<usize, AuditError> {
    let content = fs::read_to_string(path).map_err(|e| AuditError::Io(e.to_string()))?;
    let mut prev = ZERO;
    let mut count = 0usize;
    for (index, line) in content.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, SEP);
        let prev_hex = parts
            .next()
            .ok_or_else(|| AuditError::Malformed(line.into()))?;
        let hash_hex = parts
            .next()
            .ok_or_else(|| AuditError::Malformed(line.into()))?;
        let canonical = parts
            .next()
            .ok_or_else(|| AuditError::Malformed(line.into()))?;
        let stored_prev = parse_hash(prev_hex)?;
        if stored_prev != prev {
            return Err(AuditError::BrokenChain {
                seq: index as u64 + 1,
                expected: hex::encode(prev),
                found: hex::encode(stored_prev),
            });
        }
        let computed = hash_of(prev, canonical);
        if computed != parse_hash(hash_hex)? {
            return Err(AuditError::BrokenChain {
                seq: index as u64 + 1,
                expected: hex::encode(computed),
                found: hash_hex.into(),
            });
        }
        prev = computed;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_appends_and_verifies() {
        let mut log = AuditLog::new();
        log.append(AuditEvent::new(1, "s1", "tech-1", "session.open", "inicio"))
            .expect("append");
        log.append(AuditEvent::new(
            2,
            "s1",
            "tech-1",
            "elevation.request",
            "driver",
        ))
        .expect("append");
        log.append(AuditEvent::new(3, "s1", "host", "elevation.grant", "30s"))
            .expect("append");
        assert_eq!(log.events().len(), 3);
        assert_eq!(log.events()[2].seq, 3);
        log.verify().expect("verify");
        assert!(log
            .export_jsonl()
            .expect("json")
            .contains("elevation.grant"));
        assert!(log.export_cef().expect("cef").contains("CEF:0|AegisDesk"));
    }

    #[test]
    fn detects_tampering_in_detail() {
        let mut log = AuditLog::new();
        log.append(AuditEvent::new(1, "s1", "tech", "file.read", "a.txt"))
            .expect("append");
        log.events_mut_for_test()[0].detail = "b.txt".into();
        assert!(log.verify().is_err());
    }

    #[test]
    fn detects_reordering() {
        let mut log = AuditLog::new();
        log.append(AuditEvent::new(1, "s", "a", "one", "x"))
            .expect("append");
        log.append(AuditEvent::new(2, "s", "a", "two", "y"))
            .expect("append");
        log.events_mut_for_test().swap(0, 1);
        assert!(log.verify().is_err());
    }

    #[test]
    fn file_chain_detects_modification() {
        let dir = std::env::temp_dir().join(format!("aegis-audit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("audit.log");
        let _ = fs::remove_file(&path);

        append_to_file(&path, "s1", "tech", "session.open", "inicio", 1).expect("append");
        append_to_file(&path, "s1", "tech", "chat", "hola", 2).expect("append");
        assert_eq!(verify_file(&path).expect("verify"), 2);

        let mut content = fs::read_to_string(&path).expect("read");
        content = content.replace("hola", "adios");
        fs::write(&path, content).expect("write");
        assert!(verify_file(&path).is_err());

        let _ = fs::remove_dir_all(dir);
    }

    impl AuditLog {
        #[cfg(test)]
        fn events_mut_for_test(&mut self) -> &mut Vec<AuditEvent> {
            &mut self.events
        }
    }
}
