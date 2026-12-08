#![forbid(unsafe_code)]
//! Mensajes de la sesión E2E. Se transportan dentro de `RelayData` cifrado.

use crc32fast::Hasher;
use thiserror::Error;

pub const SESSION_VERSION: u8 = 1;
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub const MAX_TEXT: usize = 4096;
pub const MAX_REASON: usize = 256;
pub const MAX_FILENAME: usize = 255;
pub const HEADER_LEN: usize = 9; // tipo(1) + len(4) + crc(4)

pub const MSG_HELLO: u8 = 0x01;
pub const MSG_HELLO_ACK: u8 = 0x02;
pub const MSG_POLICY: u8 = 0x03;
pub const MSG_ELEVATION_REQUEST: u8 = 0x04;
pub const MSG_ELEVATION_DECISION: u8 = 0x05;
pub const MSG_SCREEN_FRAME: u8 = 0x06;
pub const MSG_INPUT_EVENT: u8 = 0x07;
pub const MSG_FILE_CHUNK: u8 = 0x08;
pub const MSG_CHAT: u8 = 0x09;
pub const MSG_FRAUD_ACK: u8 = 0x0a;
pub const MSG_KEEPALIVE: u8 = 0x0b;
pub const MSG_CLOSE: u8 = 0x0c;
pub const MSG_CLIPBOARD: u8 = 0x0d;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MessageError {
    #[error("mensaje demasiado corto")]
    TooShort,
    #[error("longitud declarada excede el límite")]
    TooLarge,
    #[error("longitud total incorrecta")]
    BadLength,
    #[error("checksum inválido")]
    BadChecksum,
    #[error("tipo desconocido: {0:#04x}")]
    UnknownType(u8),
    #[error("versión no soportada: {0}")]
    BadVersion(u8),
    #[error("texto inválido o demasiado largo")]
    BadText,
    #[error("payload malformado")]
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionMessage {
    Hello {
        version: u8,
        tech_id: [u8; 32],
        host_id: [u8; 32],
        timestamp_ms: u64,
        nonce: [u8; 32],
    },
    HelloAck {
        version: u8,
        permissions: u16,
    },
    Policy {
        permissions: u16,
        valid_for_ms: u32,
    },
    ElevationRequest {
        request_id: u64,
        reason: String,
    },
    ElevationDecision {
        request_id: u64,
        approved: bool,
        duration_ms: u32,
    },
    ScreenFrame {
        seq: u32,
        width: u16,
        height: u16,
        data: Vec<u8>,
    },
    InputEvent {
        seq: u32,
        kind: u8,
        x: u16,
        y: u16,
        data: Vec<u8>,
    },
    FileChunk {
        transfer_id: u64,
        offset: u64,
        total: u64,
        name: String,
        data: Vec<u8>,
        final_chunk: bool,
    },
    Chat {
        text: String,
    },
    FraudAck {
        text_hash: [u8; 32],
        accepted: bool,
    },
    KeepAlive {
        timestamp_ms: u64,
    },
    Close {
        reason: String,
    },
    /// Portapapeles: kind 0=texto UTF-8, 1=bytes; `data` acotado a MAX_TEXT.
    Clipboard {
        kind: u8,
        data: Vec<u8>,
    },
}

struct Reader<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], MessageError> {
        let end = self.offset.checked_add(n).ok_or(MessageError::Malformed)?;
        let slice = self
            .buf
            .get(self.offset..end)
            .ok_or(MessageError::Malformed)?;
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, MessageError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, MessageError> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| MessageError::Malformed)?,
        ))
    }

    fn u32(&mut self) -> Result<u32, MessageError> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| MessageError::Malformed)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, MessageError> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| MessageError::Malformed)?,
        ))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], MessageError> {
        self.take(N)?
            .try_into()
            .map_err(|_| MessageError::Malformed)
    }

    fn text(&mut self, max: usize) -> Result<String, MessageError> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(MessageError::BadText);
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| MessageError::BadText)
    }

    fn finish(self) -> Result<(), MessageError> {
        if self.offset == self.buf.len() {
            Ok(())
        } else {
            Err(MessageError::BadLength)
        }
    }
}

impl SessionMessage {
    pub fn type_code(&self) -> u8 {
        match self {
            Self::Hello { .. } => MSG_HELLO,
            Self::HelloAck { .. } => MSG_HELLO_ACK,
            Self::Policy { .. } => MSG_POLICY,
            Self::ElevationRequest { .. } => MSG_ELEVATION_REQUEST,
            Self::ElevationDecision { .. } => MSG_ELEVATION_DECISION,
            Self::ScreenFrame { .. } => MSG_SCREEN_FRAME,
            Self::InputEvent { .. } => MSG_INPUT_EVENT,
            Self::FileChunk { .. } => MSG_FILE_CHUNK,
            Self::Chat { .. } => MSG_CHAT,
            Self::FraudAck { .. } => MSG_FRAUD_ACK,
            Self::KeepAlive { .. } => MSG_KEEPALIVE,
            Self::Close { .. } => MSG_CLOSE,
            Self::Clipboard { .. } => MSG_CLIPBOARD,
        }
    }

    fn payload(&self) -> Vec<u8> {
        match self {
            Self::Hello {
                version,
                tech_id,
                host_id,
                timestamp_ms,
                nonce,
            } => {
                let mut p = Vec::with_capacity(73);
                p.push(*version);
                p.extend_from_slice(tech_id);
                p.extend_from_slice(host_id);
                p.extend_from_slice(&timestamp_ms.to_le_bytes());
                p.extend_from_slice(nonce);
                p
            }
            Self::HelloAck {
                version,
                permissions,
            } => {
                let mut p = Vec::with_capacity(3);
                p.push(*version);
                p.extend_from_slice(&permissions.to_le_bytes());
                p
            }
            Self::Policy {
                permissions,
                valid_for_ms,
            } => {
                let mut p = Vec::with_capacity(6);
                p.extend_from_slice(&permissions.to_le_bytes());
                p.extend_from_slice(&valid_for_ms.to_le_bytes());
                p
            }
            Self::ElevationRequest { request_id, reason } => {
                let mut p = Vec::with_capacity(10 + reason.len());
                p.extend_from_slice(&request_id.to_le_bytes());
                let bytes = reason.as_bytes();
                p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                p.extend_from_slice(bytes);
                p
            }
            Self::ElevationDecision {
                request_id,
                approved,
                duration_ms,
            } => {
                let mut p = Vec::with_capacity(13);
                p.extend_from_slice(&request_id.to_le_bytes());
                p.push(u8::from(*approved));
                p.extend_from_slice(&duration_ms.to_le_bytes());
                p
            }
            Self::ScreenFrame {
                seq,
                width,
                height,
                data,
            } => {
                let mut p = Vec::with_capacity(8 + data.len());
                p.extend_from_slice(&seq.to_le_bytes());
                p.extend_from_slice(&width.to_le_bytes());
                p.extend_from_slice(&height.to_le_bytes());
                p.extend_from_slice(data);
                p
            }
            Self::InputEvent {
                seq,
                kind,
                x,
                y,
                data,
            } => {
                let mut p = Vec::with_capacity(9 + data.len());
                p.extend_from_slice(&seq.to_le_bytes());
                p.push(*kind);
                p.extend_from_slice(&x.to_le_bytes());
                p.extend_from_slice(&y.to_le_bytes());
                p.extend_from_slice(data);
                p
            }
            Self::FileChunk {
                transfer_id,
                offset,
                total,
                name,
                data,
                final_chunk,
            } => {
                let name_bytes = name.as_bytes();
                let mut p = Vec::with_capacity(25 + name_bytes.len() + data.len());
                p.extend_from_slice(&transfer_id.to_le_bytes());
                p.extend_from_slice(&offset.to_le_bytes());
                p.extend_from_slice(&total.to_le_bytes());
                p.push(u8::from(*final_chunk));
                p.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                p.extend_from_slice(name_bytes);
                p.extend_from_slice(data);
                p
            }
            Self::Chat { text } => {
                let bytes = text.as_bytes();
                let mut p = Vec::with_capacity(2 + bytes.len());
                p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                p.extend_from_slice(bytes);
                p
            }
            Self::FraudAck {
                text_hash,
                accepted,
            } => {
                let mut p = Vec::with_capacity(33);
                p.extend_from_slice(text_hash);
                p.push(u8::from(*accepted));
                p
            }
            Self::KeepAlive { timestamp_ms } => timestamp_ms.to_le_bytes().to_vec(),
            Self::Close { reason } => {
                let bytes = reason.as_bytes();
                let mut p = Vec::with_capacity(2 + bytes.len());
                p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                p.extend_from_slice(bytes);
                p
            }
            Self::Clipboard { kind, data } => {
                let mut p = Vec::with_capacity(1 + data.len());
                p.push(*kind);
                p.extend_from_slice(data);
                p
            }
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let payload = self.payload();
        if payload.len() > MAX_MESSAGE {
            return Err(MessageError::TooLarge);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        out.push(self.type_code());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let mut hasher = Hasher::new();
        hasher.update(&out);
        hasher.update(&payload);
        out.extend_from_slice(&hasher.finalize().to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        if bytes.len() < HEADER_LEN {
            return Err(MessageError::TooShort);
        }
        let kind = bytes[0];
        let declared = u32::from_le_bytes(
            bytes[1..5]
                .try_into()
                .map_err(|_| MessageError::Malformed)?,
        ) as usize;
        if declared > MAX_MESSAGE {
            return Err(MessageError::TooLarge);
        }
        let total = HEADER_LEN
            .checked_add(declared)
            .ok_or(MessageError::TooLarge)?;
        if bytes.len() != total {
            return Err(MessageError::BadLength);
        }
        let payload = &bytes[HEADER_LEN..];
        let mut hasher = Hasher::new();
        hasher.update(&bytes[..5]);
        hasher.update(payload);
        let expected = hasher.finalize();
        let actual = u32::from_le_bytes(
            bytes[5..9]
                .try_into()
                .map_err(|_| MessageError::Malformed)?,
        );
        if expected != actual {
            return Err(MessageError::BadChecksum);
        }

        let mut r = Reader::new(payload);
        let msg = match kind {
            MSG_HELLO => {
                let version = r.u8()?;
                if version != SESSION_VERSION {
                    return Err(MessageError::BadVersion(version));
                }
                Self::Hello {
                    version,
                    tech_id: r.array::<32>()?,
                    host_id: r.array::<32>()?,
                    timestamp_ms: r.u64()?,
                    nonce: r.array::<32>()?,
                }
            }
            MSG_HELLO_ACK => {
                let version = r.u8()?;
                if version != SESSION_VERSION {
                    return Err(MessageError::BadVersion(version));
                }
                Self::HelloAck {
                    version,
                    permissions: r.u16()?,
                }
            }
            MSG_POLICY => Self::Policy {
                permissions: r.u16()?,
                valid_for_ms: r.u32()?,
            },
            MSG_ELEVATION_REQUEST => Self::ElevationRequest {
                request_id: r.u64()?,
                reason: r.text(MAX_REASON)?,
            },
            MSG_ELEVATION_DECISION => {
                // Orden idéntico a `payload()`: id(8) + aprobado(1) + duración(4).
                let request_id = r.u64()?;
                let approved = r.u8()?;
                if approved > 1 {
                    return Err(MessageError::Malformed);
                }
                Self::ElevationDecision {
                    request_id,
                    approved: approved == 1,
                    duration_ms: r.u32()?,
                }
            }
            MSG_SCREEN_FRAME => {
                let seq = r.u32()?;
                let width = r.u16()?;
                let height = r.u16()?;
                let remaining = payload.len() - r.offset;
                if remaining > MAX_MESSAGE || width == 0 || height == 0 {
                    return Err(MessageError::Malformed);
                }
                let data = r.take(remaining)?.to_vec();
                Self::ScreenFrame {
                    seq,
                    width,
                    height,
                    data,
                }
            }
            MSG_INPUT_EVENT => {
                let seq = r.u32()?;
                let kind = r.u8()?;
                let x = r.u16()?;
                let y = r.u16()?;
                let remaining = payload.len() - r.offset;
                let data = r.take(remaining.min(256))?.to_vec();
                Self::InputEvent {
                    seq,
                    kind,
                    x,
                    y,
                    data,
                }
            }
            MSG_FILE_CHUNK => {
                let transfer_id = r.u64()?;
                let offset = r.u64()?;
                let total = r.u64()?;
                let last = r.u8()?;
                if last > 1 {
                    return Err(MessageError::Malformed);
                }
                let name = r.text(MAX_FILENAME)?;
                if name.is_empty() || name.contains(['/', '\\']) || name.contains("..") {
                    return Err(MessageError::BadText);
                }
                let remaining = payload.len() - r.offset;
                let data = r.take(remaining)?.to_vec();
                Self::FileChunk {
                    transfer_id,
                    offset,
                    total,
                    name,
                    data,
                    final_chunk: last == 1,
                }
            }
            MSG_CHAT => Self::Chat {
                text: r.text(MAX_TEXT)?,
            },
            MSG_FRAUD_ACK => {
                // Orden de `payload()`: hash(32) + aceptado(1).
                let text_hash = r.array::<32>()?;
                let accepted = r.u8()?;
                if accepted > 1 {
                    return Err(MessageError::Malformed);
                }
                Self::FraudAck {
                    text_hash,
                    accepted: accepted == 1,
                }
            }
            MSG_KEEPALIVE => Self::KeepAlive {
                timestamp_ms: r.u64()?,
            },
            MSG_CLOSE => Self::Close {
                reason: r.text(MAX_REASON)?,
            },
            MSG_CLIPBOARD => {
                let kind = r.u8()?;
                if kind > 1 {
                    return Err(MessageError::Malformed);
                }
                let remaining = payload.len() - r.offset;
                if remaining > MAX_TEXT {
                    return Err(MessageError::BadText);
                }
                let data = r.take(remaining)?.to_vec();
                if kind == 0 && String::from_utf8(data.clone()).is_err() {
                    return Err(MessageError::BadText);
                }
                Self::Clipboard { kind, data }
            }
            other => return Err(MessageError::UnknownType(other)),
        };
        r.finish()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<SessionMessage> {
        vec![
            SessionMessage::Hello {
                version: SESSION_VERSION,
                tech_id: [1; 32],
                host_id: [2; 32],
                timestamp_ms: 1_700_000_000_000,
                nonce: [3; 32],
            },
            SessionMessage::HelloAck {
                version: SESSION_VERSION,
                permissions: 3,
            },
            SessionMessage::Policy {
                permissions: 7,
                valid_for_ms: 600_000,
            },
            SessionMessage::ElevationRequest {
                request_id: 9,
                reason: "instalar driver".into(),
            },
            SessionMessage::ElevationDecision {
                request_id: 9,
                approved: true,
                duration_ms: 120_000,
            },
            SessionMessage::ScreenFrame {
                seq: 4,
                width: 1920,
                height: 1080,
                data: vec![0xAB; 128],
            },
            SessionMessage::InputEvent {
                seq: 5,
                kind: 1,
                x: 100,
                y: 200,
                data: vec![0x20],
            },
            SessionMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                total: 10,
                name: "informe.txt".into(),
                data: vec![1, 2, 3],
                final_chunk: false,
            },
            SessionMessage::Chat {
                text: "¿ves la pantalla?".into(),
            },
            SessionMessage::FraudAck {
                text_hash: [8; 32],
                accepted: true,
            },
            SessionMessage::KeepAlive { timestamp_ms: 42 },
            SessionMessage::Close {
                reason: "fin".into(),
            },
            SessionMessage::Clipboard {
                kind: 0,
                data: b"texto copiado".to_vec(),
            },
        ]
    }

    #[test]
    fn all_messages_roundtrip() {
        for msg in samples() {
            let bytes = msg.encode().expect("encode");
            assert_eq!(SessionMessage::decode(&bytes).expect("decode"), msg);
        }
    }

    #[test]
    fn rejects_corruption_and_truncation() {
        let bytes = SessionMessage::Chat {
            text: "hola".into(),
        }
        .encode()
        .expect("encode");
        let mut bad = bytes.clone();
        bad[HEADER_LEN] ^= 1;
        assert_eq!(SessionMessage::decode(&bad), Err(MessageError::BadChecksum));
        assert_eq!(
            SessionMessage::decode(&bytes[..8]),
            Err(MessageError::TooShort)
        );
        let mut bad = bytes.clone();
        bad[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(SessionMessage::decode(&bad), Err(MessageError::TooLarge));
    }

    #[test]
    fn rejects_path_traversal_in_filename() {
        for name in ["../secreto", "a\\b", "..", ""] {
            let msg = SessionMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                total: 0,
                name: name.to_string(),
                data: vec![],
                final_chunk: true,
            };
            let bytes = msg.encode().expect("encode");
            assert!(
                SessionMessage::decode(&bytes).is_err(),
                "nombre aceptado: {}",
                name
            );
        }
    }
}
