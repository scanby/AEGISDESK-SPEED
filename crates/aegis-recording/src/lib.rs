#![forbid(unsafe_code)]
//! Grabación de sesión cifrada y encadenada: ni el servidor ni un atacante con
//! acceso al fichero pueden ver la pantalla sin la clave de sesión.

use std::{fs, path::Path};
use thiserror::Error;

use aegis_crypto::{
    decrypt_session, encrypt_session, generate_aead_nonce, AEAD_NONCE_LEN, AEAD_TAG_LEN,
};

const ZERO: [u8; 32] = [0u8; 32];
const SEP: char = '\t';
const TYPE_FRAME: u8 = 0x01;
const TYPE_INPUT: u8 = 0x02;
const TYPE_NOTE: u8 = 0x03;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecordingError {
    #[error("registro malformado: {0}")]
    Malformed(String),
    #[error("cadena de grabación rota en {index}")]
    BrokenChain { index: usize },
    #[error("descifrado falló en {index}: la clave no coincide o el dato fue manipulado")]
    DecryptFailed { index: usize },
    #[error("E/S: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordEvent {
    Frame {
        seq: u32,
        width: u16,
        height: u16,
        data: Vec<u8>,
    },
    Input {
        seq: u32,
        kind: u8,
        x: u16,
        y: u16,
        data: Vec<u8>,
    },
    Note {
        text: String,
    },
}

impl RecordEvent {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Frame {
                seq,
                width,
                height,
                data,
            } => {
                let mut out = Vec::with_capacity(9 + data.len());
                out.push(TYPE_FRAME);
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&height.to_le_bytes());
                out.extend_from_slice(data);
                out
            }
            Self::Input {
                seq,
                kind,
                x,
                y,
                data,
            } => {
                let mut out = Vec::with_capacity(10 + data.len());
                out.push(TYPE_INPUT);
                out.extend_from_slice(&seq.to_le_bytes());
                out.push(*kind);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(data);
                out
            }
            Self::Note { text } => {
                let bytes = text.as_bytes();
                let mut out = Vec::with_capacity(5 + bytes.len());
                out.push(TYPE_NOTE);
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
                out
            }
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, RecordingError> {
        let err = || RecordingError::Malformed("evento de grabación".into());
        let kind = *bytes.first().ok_or_else(err)?;
        let rest = &bytes[1..];
        match kind {
            TYPE_FRAME => {
                if rest.len() < 8 {
                    return Err(err());
                }
                Ok(Self::Frame {
                    seq: u32::from_le_bytes(rest[0..4].try_into().map_err(|_| err())?),
                    width: u16::from_le_bytes(rest[4..6].try_into().map_err(|_| err())?),
                    height: u16::from_le_bytes(rest[6..8].try_into().map_err(|_| err())?),
                    data: rest[8..].to_vec(),
                })
            }
            TYPE_INPUT => {
                if rest.len() < 9 {
                    return Err(err());
                }
                Ok(Self::Input {
                    seq: u32::from_le_bytes(rest[0..4].try_into().map_err(|_| err())?),
                    kind: rest[4],
                    x: u16::from_le_bytes(rest[5..7].try_into().map_err(|_| err())?),
                    y: u16::from_le_bytes(rest[7..9].try_into().map_err(|_| err())?),
                    data: rest[9..].to_vec(),
                })
            }
            TYPE_NOTE => {
                if rest.len() < 4 {
                    return Err(err());
                }
                let len = u32::from_le_bytes(rest[0..4].try_into().map_err(|_| err())?) as usize;
                let text = rest.get(4..4 + len).ok_or_else(err)?;
                Ok(Self::Note {
                    text: String::from_utf8(text.to_vec()).map_err(|_| err())?,
                })
            }
            other => Err(RecordingError::Malformed(format!(
                "tipo desconocido: {}",
                other
            ))),
        }
    }
}

#[derive(Debug, Clone)]
struct Record {
    prev: [u8; 32],
    hash: [u8; 32],
    nonce: [u8; AEAD_NONCE_LEN],
    ciphertext: Vec<u8>,
}

fn hash_record(prev: [u8; 32], nonce: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update(nonce);
    hasher.update(ciphertext);
    hasher.finalize().into()
}

/// Grabación en memoria; se puede guardar y verificar con `verify`.
#[derive(Debug, Default)]
pub struct Recording {
    session_id: String,
    records: Vec<Record>,
}

impl Recording {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            records: Vec::new(),
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn append(
        &mut self,
        key: &[u8; 32],
        event: &RecordEvent,
    ) -> Result<[u8; 32], RecordingError> {
        let plain = event.encode();
        let nonce = generate_aead_nonce();
        let ciphertext =
            encrypt_session(key, &plain, &nonce).map_err(|_| RecordingError::DecryptFailed {
                index: self.records.len(),
            })?;
        let prev = self.last_hash();
        let hash = hash_record(prev, &nonce, &ciphertext);
        self.records.push(Record {
            prev,
            hash,
            nonce,
            ciphertext,
        });
        Ok(hash)
    }

    fn last_hash(&self) -> [u8; 32] {
        self.records.last().map(|r| r.hash).unwrap_or(ZERO)
    }

    pub fn verify(&self) -> Result<(), RecordingError> {
        let mut prev = ZERO;
        for (index, record) in self.records.iter().enumerate() {
            if record.prev != prev {
                return Err(RecordingError::BrokenChain { index });
            }
            if hash_record(prev, &record.nonce, &record.ciphertext) != record.hash {
                return Err(RecordingError::BrokenChain { index });
            }
            prev = record.hash;
        }
        Ok(())
    }

    pub fn decrypt(&self, key: &[u8; 32]) -> Result<Vec<RecordEvent>, RecordingError> {
        self.verify()?;
        let mut out = Vec::with_capacity(self.records.len());
        for (index, record) in self.records.iter().enumerate() {
            let plain = decrypt_session(key, &record.ciphertext, &record.nonce)
                .map_err(|_| RecordingError::DecryptFailed { index })?;
            out.push(RecordEvent::decode(&plain)?);
        }
        Ok(out)
    }

    pub fn to_bytes(&self) -> String {
        let mut out = String::new();
        for record in &self.records {
            let mut blob = Vec::with_capacity(AEAD_NONCE_LEN + record.ciphertext.len());
            blob.extend_from_slice(&record.nonce);
            blob.extend_from_slice(&record.ciphertext);
            out.push_str(&format!(
                "{}{}{}{}{}\n",
                hex::encode(record.prev),
                SEP,
                hex::encode(record.hash),
                SEP,
                hex::encode(blob)
            ));
        }
        out
    }

    pub fn from_bytes(session_id: impl Into<String>, bytes: &str) -> Result<Self, RecordingError> {
        let mut recording = Self::new(session_id);
        for line in bytes.lines() {
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, SEP);
            let prev = parse_hash(
                parts
                    .next()
                    .ok_or_else(|| RecordingError::Malformed(line.into()))?,
            )?;
            let hash = parse_hash(
                parts
                    .next()
                    .ok_or_else(|| RecordingError::Malformed(line.into()))?,
            )?;
            let blob = hex::decode(
                parts
                    .next()
                    .ok_or_else(|| RecordingError::Malformed(line.into()))?,
            )
            .map_err(|e| RecordingError::Malformed(e.to_string()))?;
            if blob.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
                return Err(RecordingError::Malformed("blob demasiado corto".into()));
            }
            let nonce: [u8; AEAD_NONCE_LEN] = blob[..AEAD_NONCE_LEN]
                .try_into()
                .map_err(|_| RecordingError::Malformed("nonce".into()))?;
            recording.records.push(Record {
                prev,
                hash,
                nonce,
                ciphertext: blob[AEAD_NONCE_LEN..].to_vec(),
            });
        }
        Ok(recording)
    }

    pub fn save(&self, path: &Path) -> Result<(), RecordingError> {
        fs::write(path, self.to_bytes()).map_err(|e| RecordingError::Io(e.to_string()))
    }

    pub fn load(session_id: impl Into<String>, path: &Path) -> Result<Self, RecordingError> {
        let content = fs::read_to_string(path).map_err(|e| RecordingError::Io(e.to_string()))?;
        Self::from_bytes(session_id, &content)
    }
}

fn parse_hash(value: &str) -> Result<[u8; 32], RecordingError> {
    let bytes = hex::decode(value).map_err(|e| RecordingError::Malformed(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| RecordingError::Malformed("hash".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_events() -> Vec<RecordEvent> {
        vec![
            RecordEvent::Note {
                text: "inicio de sesión".into(),
            },
            RecordEvent::Frame {
                seq: 1,
                width: 4,
                height: 4,
                data: vec![1, 2, 3, 4],
            },
            RecordEvent::Input {
                seq: 2,
                kind: 1,
                x: 10,
                y: 20,
                data: vec![],
            },
        ]
    }

    #[test]
    fn record_decrypt_roundtrip() {
        let key = [9u8; 32];
        let mut rec = Recording::new("sesion-1");
        for event in &sample_events() {
            rec.append(&key, event).expect("append");
        }
        assert_eq!(rec.len(), 3);
        rec.verify().expect("verify");
        assert_eq!(rec.decrypt(&key).expect("decrypt"), sample_events());
    }

    #[test]
    fn serialization_roundtrip_and_wrong_key() {
        let key = [9u8; 32];
        let mut rec = Recording::new("sesion-1");
        for event in &sample_events() {
            rec.append(&key, event).expect("append");
        }
        let bytes = rec.to_bytes();
        let loaded = Recording::from_bytes("sesion-1", &bytes).expect("from_bytes");
        assert_eq!(loaded.decrypt(&key).expect("decrypt"), sample_events());
        assert!(loaded.decrypt(&[8u8; 32]).is_err());
    }

    #[test]
    fn detects_tampering_in_ciphertext() {
        let key = [9u8; 32];
        let mut rec = Recording::new("s");
        rec.append(&key, &sample_events()[1]).expect("append");
        let mut lines: Vec<String> = rec.to_bytes().lines().map(str::to_string).collect();
        let parts: Vec<&str> = lines[0].split(SEP).collect();
        let mut blob = parts[2].to_string();
        let replacement = if blob.starts_with('a') { 'b' } else { 'a' };
        blob.replace_range(0..1, &replacement.to_string());
        lines[0] = format!("{}{}{}{}{}", parts[0], SEP, parts[1], SEP, blob);
        let loaded = Recording::from_bytes("s", &lines.join("\n")).expect("from_bytes");
        assert!(loaded.verify().is_err() || loaded.decrypt(&key).is_err());
    }
}
