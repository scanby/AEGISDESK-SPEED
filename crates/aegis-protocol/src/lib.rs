#![forbid(unsafe_code)]
//! Protocolo de wire v0.1. Especificación normativa en `docs/PROTOCOL_SPEC.md`.
//!
//! Toda longitud declarada por el par se valida **antes** de asignar memoria.

use crc32fast::Hasher;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use thiserror::Error;

pub const MAGIC: [u8; 4] = *b"AGDS";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 18;
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
pub const MAX_REASON: usize = 256;
pub const FRESHNESS_MS: u64 = 30_000;
pub const AEAD_OVERHEAD: usize = 12 + 16;

pub const MSG_HELLO: u8 = 0x01;
pub const MSG_HELLO_ACK: u8 = 0x02;
pub const MSG_REGISTER: u8 = 0x03;
pub const MSG_REGISTER_ACK: u8 = 0x04;
pub const MSG_RENDEZVOUS_REQUEST: u8 = 0x05;
pub const MSG_RENDEZVOUS_RESPONSE: u8 = 0x06;
pub const MSG_RELAY_DATA: u8 = 0x07;
pub const MSG_ERROR: u8 = 0x08;
pub const MSG_PING: u8 = 0x09;
pub const MSG_PONG: u8 = 0x0a;

pub const ERR_MALFORMED: u16 = 0x0001;
pub const ERR_UNSUPPORTED_VERSION: u16 = 0x0002;
pub const ERR_UNSUPPORTED_TYPE: u16 = 0x0003;
pub const ERR_UNSUPPORTED_FLAG: u16 = 0x0004;
pub const ERR_CHECKSUM: u16 = 0x0005;
pub const ERR_PAYLOAD_TOO_LARGE: u16 = 0x0006;
pub const ERR_STALE: u16 = 0x0007;
pub const ERR_INTERNAL: u16 = 0x0008;
pub const ERR_REPLAY: u16 = 0x0009;
pub const DEFAULT_REPLAY_TTL: Duration = Duration::from_secs(60);
pub const DEFAULT_REPLAY_CAPACITY: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("trama demasiado corta: {got} < {expected}")]
    TooShort { got: usize, expected: usize },
    #[error("magic inválido")]
    BadMagic,
    #[error("versión no soportada: {0}")]
    UnsupportedVersion(u8),
    #[error("tipo de mensaje no soportado: {0:#04x}")]
    UnsupportedType(u8),
    #[error("flags reservados no cero: {0:#06x}")]
    UnsupportedFlag(u16),
    #[error("payload demasiado grande: {0}")]
    PayloadTooLarge(u32),
    #[error("longitud total incorrecta: esperada {expected}, recibida {got}")]
    PayloadLength { expected: usize, got: usize },
    #[error("checksum inválido")]
    ChecksumMismatch,
    #[error("timestamp fuera de la ventana de freshness")]
    Stale,
    #[error("mensaje malformado")]
    Malformed,
    #[error("motivo de error demasiado largo")]
    ReasonTooLong,
    #[error("nonce repetido: posible replay")]
    Replay,
}

fn is_known_type(t: u8) -> bool {
    matches!(
        t,
        MSG_HELLO
            | MSG_HELLO_ACK
            | MSG_REGISTER
            | MSG_REGISTER_ACK
            | MSG_RENDEZVOUS_REQUEST
            | MSG_RENDEZVOUS_RESPONSE
            | MSG_RELAY_DATA
            | MSG_ERROR
            | MSG_PING
            | MSG_PONG
    )
}

/// Trama genérica. `payload` es opaco: el relay nunca lo interpreta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: u8,
    pub msg_type: u8,
    pub flags: u16,
    pub session_id: u16,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(msg_type: u8, session_id: u16, payload: Vec<u8>) -> Result<Self, ProtocolError> {
        if !is_known_type(msg_type) {
            return Err(ProtocolError::UnsupportedType(msg_type));
        }
        if payload.len() > MAX_PAYLOAD {
            return Err(ProtocolError::PayloadTooLarge(payload.len() as u32));
        }
        Ok(Self {
            version: VERSION,
            msg_type,
            flags: 0,
            session_id,
            payload,
        })
    }

    /// Serializa la trama. La cabecera mide 14 bytes y el checksum 4, total 18.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(self.version);
        out.push(self.msg_type);
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());

        let mut hasher = Hasher::new();
        hasher.update(&out);
        hasher.update(&self.payload);
        out.extend_from_slice(&hasher.finalize().to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parsea sin asignar memoria hasta haber validado todas las longitudes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::TooShort {
                got: bytes.len(),
                expected: HEADER_LEN,
            });
        }
        if bytes[..4] != MAGIC[..] {
            return Err(ProtocolError::BadMagic);
        }
        let version = bytes[4];
        if version != VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let msg_type = bytes[5];
        if !is_known_type(msg_type) {
            return Err(ProtocolError::UnsupportedType(msg_type));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(ProtocolError::UnsupportedFlag(flags));
        }
        let session_id = u16::from_le_bytes([bytes[8], bytes[9]]);
        let declared = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        if declared as usize > MAX_PAYLOAD {
            return Err(ProtocolError::PayloadTooLarge(declared));
        }
        let declared = declared as usize;
        let expected_total = HEADER_LEN.saturating_add(declared);
        if bytes.len() != expected_total {
            return Err(ProtocolError::PayloadLength {
                expected: expected_total,
                got: bytes.len(),
            });
        }

        let mut hasher = Hasher::new();
        hasher.update(&bytes[..14]);
        hasher.update(&bytes[HEADER_LEN..]);
        let expected_crc = hasher.finalize();
        let actual_crc = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        if expected_crc != actual_crc {
            return Err(ProtocolError::ChecksumMismatch);
        }

        Ok(Self {
            version,
            msg_type,
            flags,
            session_id,
            payload: bytes[HEADER_LEN..].to_vec(),
        })
    }
}

/// Mensajes tipados. La cabecera `session_id` se deriva del mensaje cuando aplica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello {
        device_id: [u8; 32],
        nonce: [u8; 32],
        timestamp_ms: u64,
    },
    HelloAck {
        timestamp_ms: u64,
        echo_nonce: [u8; 32],
    },
    Register {
        device_id: [u8; 32],
        public_key: [u8; 32],
    },
    RegisterAck {
        status: u8,
    },
    RendezvousRequest {
        target_id: [u8; 32],
        session_id: u16,
    },
    RendezvousResponse {
        session_id: u16,
        mode: u8,
    },
    RelayData {
        ciphertext: Vec<u8>,
    },
    Error {
        code: u16,
        reason: String,
    },
    Ping,
    Pong,
}

fn read_array<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], ProtocolError> {
    let slice = buf
        .get(offset..offset.saturating_add(N))
        .ok_or(ProtocolError::Malformed)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_u16(buf: &[u8], offset: usize) -> Result<u16, ProtocolError> {
    Ok(u16::from_le_bytes(read_array::<2>(buf, offset)?))
}

fn read_u64(buf: &[u8], offset: usize) -> Result<u64, ProtocolError> {
    Ok(u64::from_le_bytes(read_array::<8>(buf, offset)?))
}

fn check_fresh(timestamp_ms: u64, now_ms: u64) -> Result<(), ProtocolError> {
    if now_ms.abs_diff(timestamp_ms) > FRESHNESS_MS {
        Err(ProtocolError::Stale)
    } else {
        Ok(())
    }
}

impl Message {
    pub fn msg_type(&self) -> u8 {
        match self {
            Self::Hello { .. } => MSG_HELLO,
            Self::HelloAck { .. } => MSG_HELLO_ACK,
            Self::Register { .. } => MSG_REGISTER,
            Self::RegisterAck { .. } => MSG_REGISTER_ACK,
            Self::RendezvousRequest { .. } => MSG_RENDEZVOUS_REQUEST,
            Self::RendezvousResponse { .. } => MSG_RENDEZVOUS_RESPONSE,
            Self::RelayData { .. } => MSG_RELAY_DATA,
            Self::Error { .. } => MSG_ERROR,
            Self::Ping => MSG_PING,
            Self::Pong => MSG_PONG,
        }
    }

    pub fn session_id(&self) -> u16 {
        match self {
            Self::RendezvousRequest { session_id, .. }
            | Self::RendezvousResponse { session_id, .. } => *session_id,
            _ => 0,
        }
    }

    pub fn to_frame(&self) -> Result<Frame, ProtocolError> {
        let payload = match self {
            Self::Hello {
                device_id,
                nonce,
                timestamp_ms,
            } => {
                let mut p = Vec::with_capacity(73);
                p.push(VERSION);
                p.extend_from_slice(device_id);
                p.extend_from_slice(nonce);
                p.extend_from_slice(&timestamp_ms.to_le_bytes());
                p
            }
            Self::HelloAck {
                timestamp_ms,
                echo_nonce,
            } => {
                let mut p = Vec::with_capacity(40);
                p.extend_from_slice(&timestamp_ms.to_le_bytes());
                p.extend_from_slice(echo_nonce);
                p
            }
            Self::Register {
                device_id,
                public_key,
            } => {
                let mut p = Vec::with_capacity(64);
                p.extend_from_slice(device_id);
                p.extend_from_slice(public_key);
                p
            }
            Self::RegisterAck { status } => vec![*status],
            Self::RendezvousRequest {
                target_id,
                session_id: _,
            } => {
                let mut p = Vec::with_capacity(34);
                p.extend_from_slice(target_id);
                p.extend_from_slice(&self.session_id().to_le_bytes());
                p
            }
            Self::RendezvousResponse {
                session_id: _,
                mode,
            } => {
                let mut p = Vec::with_capacity(3);
                p.extend_from_slice(&self.session_id().to_le_bytes());
                p.push(*mode);
                p
            }
            Self::RelayData { ciphertext } => ciphertext.clone(),
            Self::Error { code, reason } => {
                let mut p = Vec::with_capacity(2 + reason.len());
                p.extend_from_slice(&code.to_le_bytes());
                p.extend_from_slice(reason.as_bytes());
                p
            }
            Self::Ping | Self::Pong => Vec::new(),
        };
        Frame::new(self.msg_type(), self.session_id(), payload)
    }

    pub fn from_frame(frame: &Frame, now_ms: u64) -> Result<Self, ProtocolError> {
        let p = &frame.payload;
        match frame.msg_type {
            MSG_HELLO => {
                if p.len() != 73 {
                    return Err(ProtocolError::Malformed);
                }
                if p[0] != VERSION {
                    return Err(ProtocolError::UnsupportedVersion(p[0]));
                }
                // 1 (versión) + 32 device_id + 32 nonce = 65
                let timestamp_ms = read_u64(p, 65)?;
                check_fresh(timestamp_ms, now_ms)?;
                Ok(Self::Hello {
                    device_id: read_array::<32>(p, 1)?,
                    nonce: read_array::<32>(p, 33)?,
                    timestamp_ms,
                })
            }
            MSG_HELLO_ACK => {
                if p.len() != 40 {
                    return Err(ProtocolError::Malformed);
                }
                let timestamp_ms = read_u64(p, 0)?;
                check_fresh(timestamp_ms, now_ms)?;
                Ok(Self::HelloAck {
                    timestamp_ms,
                    echo_nonce: read_array::<32>(p, 8)?,
                })
            }
            MSG_REGISTER => {
                if p.len() != 64 {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::Register {
                    device_id: read_array::<32>(p, 0)?,
                    public_key: read_array::<32>(p, 32)?,
                })
            }
            MSG_REGISTER_ACK => {
                if p.len() != 1 {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::RegisterAck { status: p[0] })
            }
            MSG_RENDEZVOUS_REQUEST => {
                if p.len() != 34 {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::RendezvousRequest {
                    target_id: read_array::<32>(p, 0)?,
                    session_id: read_u16(p, 32)?,
                })
            }
            MSG_RENDEZVOUS_RESPONSE => {
                if p.len() != 3 {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::RendezvousResponse {
                    session_id: read_u16(p, 0)?,
                    mode: p[2],
                })
            }
            MSG_RELAY_DATA => {
                if p.len() < AEAD_OVERHEAD {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::RelayData {
                    ciphertext: p.clone(),
                })
            }
            MSG_ERROR => {
                if p.len() < 2 {
                    return Err(ProtocolError::Malformed);
                }
                if p.len() - 2 > MAX_REASON {
                    return Err(ProtocolError::ReasonTooLong);
                }
                let reason =
                    String::from_utf8(p[2..].to_vec()).map_err(|_| ProtocolError::Malformed)?;
                Ok(Self::Error {
                    code: read_u16(p, 0)?,
                    reason,
                })
            }
            MSG_PING => {
                if !p.is_empty() {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::Ping)
            }
            MSG_PONG => {
                if !p.is_empty() {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::Pong)
            }
            other => Err(ProtocolError::UnsupportedType(other)),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.to_frame().map(|f| f.encode())
    }

    pub fn decode(bytes: &[u8], now_ms: u64) -> Result<Self, ProtocolError> {
        let frame = Frame::decode(bytes)?;
        Self::from_frame(&frame, now_ms)
    }
}

/// Caché acotada de nonces vistos con expiración TTL (anti-replay, SEC-07).
///
/// Sin `unsafe`. La capacidad evita que un atacante agote memoria enviando
/// nonces únicos; el TTL evita que la tabla crezca indefinidamente.
#[derive(Debug)]
pub struct ReplayGuard {
    seen: HashMap<[u8; 32], Instant>,
    ttl: Duration,
    max_entries: usize,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_TTL, DEFAULT_REPLAY_CAPACITY)
    }
}

impl ReplayGuard {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    pub fn check_and_insert(&mut self, nonce: &[u8; 32]) -> Result<(), ProtocolError> {
        self.check_and_insert_at(nonce, Instant::now())
    }

    /// Variante con reloj inyectado para tests deterministas.
    pub fn check_and_insert_at(
        &mut self,
        nonce: &[u8; 32],
        now: Instant,
    ) -> Result<(), ProtocolError> {
        self.prune(now);

        if self.seen.contains_key(nonce) {
            return Err(ProtocolError::Replay);
        }

        if self.seen.len() >= self.max_entries {
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, instant)| **instant)
                .map(|(nonce, _)| *nonce)
            {
                self.seen.remove(&oldest);
            }
        }

        self.seen.insert(*nonce, now);
        Ok(())
    }

    fn prune(&mut self, now: Instant) {
        self.seen
            .retain(|_, instant| now.saturating_duration_since(*instant) <= self.ttl);
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> u64 {
        1_700_000_000_000
    }

    fn samples() -> Vec<Message> {
        vec![
            Message::Hello {
                device_id: [7u8; 32],
                nonce: [9u8; 32],
                timestamp_ms: now(),
            },
            Message::HelloAck {
                timestamp_ms: now(),
                echo_nonce: [3u8; 32],
            },
            Message::Register {
                device_id: [1u8; 32],
                public_key: [2u8; 32],
            },
            Message::RegisterAck { status: 0 },
            Message::RendezvousRequest {
                target_id: [4u8; 32],
                session_id: 0x1234,
            },
            Message::RendezvousResponse {
                session_id: 0x1234,
                mode: 1,
            },
            Message::RelayData {
                ciphertext: vec![0xAB; 64],
            },
            Message::Error {
                code: ERR_STALE,
                reason: "timestamp fuera de ventana".to_string(),
            },
            Message::Ping,
            Message::Pong,
        ]
    }

    #[test]
    fn all_messages_roundtrip() {
        for msg in samples() {
            let bytes = msg.encode().expect("encode");
            let decoded = Message::decode(&bytes, now()).expect("decode");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn header_is_exact_length() {
        let bytes = Message::Ping.encode().expect("encode");
        assert_eq!(bytes.len() - 18, 0);
        assert_eq!(&bytes[..4], &MAGIC);
        assert_eq!(bytes[4], VERSION);
    }

    #[test]
    fn rejects_bad_magic_version_type_and_flags() {
        let good = Message::Ping.encode().expect("encode");

        let mut bad = good.clone();
        bad[0] = b'X';
        assert_eq!(Frame::decode(&bad), Err(ProtocolError::BadMagic));

        let mut bad = good.clone();
        bad[4] = 9;
        assert_eq!(
            Frame::decode(&bad),
            Err(ProtocolError::UnsupportedVersion(9))
        );

        let mut bad = good.clone();
        bad[5] = 0xff;
        assert_eq!(
            Frame::decode(&bad),
            Err(ProtocolError::UnsupportedType(0xff))
        );

        let mut bad = good.clone();
        bad[6] = 1;
        assert_eq!(Frame::decode(&bad), Err(ProtocolError::UnsupportedFlag(1)));
    }

    #[test]
    fn rejects_truncation_and_extra_bytes() {
        let good = Message::Register {
            device_id: [1u8; 32],
            public_key: [2u8; 32],
        }
        .encode()
        .expect("encode");
        assert!(matches!(
            Frame::decode(&good[..17]),
            Err(ProtocolError::TooShort { .. })
        ));
        let mut extra = good.clone();
        extra.push(0);
        assert!(matches!(
            Frame::decode(&extra),
            Err(ProtocolError::PayloadLength { .. })
        ));
    }

    #[test]
    fn rejects_checksum_mismatch() {
        let mut bad = Message::Ping.encode().expect("encode");
        bad[14] ^= 0x01;
        assert_eq!(Frame::decode(&bad), Err(ProtocolError::ChecksumMismatch));

        let mut bad = Message::RegisterAck { status: 1 }.encode().expect("encode");
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert_eq!(Frame::decode(&bad), Err(ProtocolError::ChecksumMismatch));
    }

    #[test]
    fn rejects_oversized_declared_length() {
        let mut bad = Message::Ping.encode().expect("encode");
        bad[10..14].copy_from_slice(&(MAX_PAYLOAD as u32 + 1).to_le_bytes());
        assert!(matches!(
            Frame::decode(&bad),
            Err(ProtocolError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn rejects_stale_handshake() {
        let msg = Message::Hello {
            device_id: [0u8; 32],
            nonce: [0u8; 32],
            timestamp_ms: 1,
        };
        let bytes = msg.encode().expect("encode");
        assert_eq!(
            Message::decode(&bytes, now()).unwrap_err(),
            ProtocolError::Stale
        );
    }

    #[test]
    fn rejects_malformed_typed_payloads() {
        let frame = Frame::new(MSG_REGISTER, 0, vec![0u8; 63]).expect("frame");
        assert_eq!(
            Message::from_frame(&frame, now()).unwrap_err(),
            ProtocolError::Malformed
        );
        let frame = Frame::new(MSG_RELAY_DATA, 0, vec![0u8; 27]).expect("frame");
        assert_eq!(
            Message::from_frame(&frame, now()).unwrap_err(),
            ProtocolError::Malformed
        );
        let mut reason = vec![0u8; MAX_REASON + 1];
        let mut p = vec![0u8, 0];
        p.append(&mut reason);
        let frame = Frame::new(MSG_ERROR, 0, p).expect("frame");
        assert_eq!(
            Message::from_frame(&frame, now()).unwrap_err(),
            ProtocolError::ReasonTooLong
        );
    }

    #[test]
    fn replay_guard_rejects_repeated_nonce() {
        let mut guard = ReplayGuard::new(Duration::from_secs(60), 16);
        let nonce = [7u8; 32];
        assert!(guard.check_and_insert(&nonce).is_ok());
        assert_eq!(guard.check_and_insert(&nonce), Err(ProtocolError::Replay));
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn replay_guard_expires_after_ttl() {
        let mut guard = ReplayGuard::new(Duration::from_secs(10), 16);
        let start = Instant::now();
        let nonce = [3u8; 32];
        guard
            .check_and_insert_at(&nonce, start)
            .expect("primera vez");
        assert_eq!(
            guard.check_and_insert_at(&nonce, start + Duration::from_secs(5)),
            Err(ProtocolError::Replay)
        );
        assert!(guard
            .check_and_insert_at(&nonce, start + Duration::from_secs(11))
            .is_ok());
    }

    #[test]
    fn replay_guard_is_bounded() {
        let mut guard = ReplayGuard::new(Duration::from_secs(600), 4);
        let start = Instant::now();
        for i in 0..20u8 {
            let nonce = [i; 32];
            guard
                .check_and_insert_at(&nonce, start + Duration::from_secs(i as u64))
                .unwrap();
        }
        assert!(guard.len() <= 4);
        assert!(guard.check_and_insert(&[0u8; 32]).is_ok());
    }

    #[test]
    fn mutation_fuzz_never_panics() {
        use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

        let mut rng = StdRng::seed_from_u64(0xA615_2026);
        let mut cases: Vec<Vec<u8>> = samples()
            .into_iter()
            .map(|m| m.encode().expect("encode"))
            .collect();
        cases.push(vec![]);
        let mut noise = vec![0u8; 64];
        rng.fill_bytes(&mut noise);
        cases.push(noise);

        for base in cases {
            for _ in 0..500 {
                let mut buf = base.clone();
                if !buf.is_empty() {
                    let edits = rng.gen_range(1..=4);
                    for _ in 0..edits {
                        let idx = rng.gen_range(0..buf.len());
                        buf[idx] = rng.gen();
                    }
                    if rng.gen_bool(0.3) {
                        buf.truncate(rng.gen_range(0..buf.len()));
                    }
                } else if rng.gen_bool(0.5) {
                    buf.push(rng.gen());
                }
                // El único criterio: no hacer panic. El resultado puede ser error o trama válida.
                let _ = Frame::decode(&buf);
                let _ = Message::decode(&buf, now());
            }
        }
    }
}
