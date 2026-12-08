#![forbid(unsafe_code)]
//! Sesión E2E: estado, autorización y cifrado de los mensajes de la Fase 2.

mod message;
mod policy;

pub use message::{MessageError, SessionMessage, SESSION_VERSION};
pub use policy::{
    Policy, ALL_BASE, CHAT, CLIPBOARD, ELEVATE, FILE_READ, FILE_WRITE, INJECT_INPUT, VIEW_SCREEN,
};

use std::time::{Duration, Instant};
use thiserror::Error;

use aegis_crypto::{
    decrypt_session, encrypt_session, generate_aead_nonce, AEAD_NONCE_LEN, AEAD_TAG_LEN,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Technician,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Handshaking,
    Active,
    Closing,
    Closed,
}

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("mensaje: {0}")]
    Message(#[from] MessageError),
    #[error("cripto: {0}")]
    Crypto(#[from] aegis_crypto::CryptoError),
    #[error("permiso denegado: {0}")]
    Denied(&'static str),
    #[error("estado inválido: {0:?}")]
    InvalidState(State),
    #[error("debe aceptarse el aviso anti-fraud antes de iniciar la sesión")]
    FraudNotAcknowledged,
    #[error("solicitud de elevación desconocida: {0}")]
    UnknownElevation(u64),
    #[error("rol incorrecto para esta operación")]
    WrongRole,
}

pub struct Session {
    role: Role,
    key: [u8; 32],
    local_id: [u8; 32],
    peer_id: Option<[u8; 32]>,
    seq: u32,
    policy: Policy,
    fraud_accepted: bool,
    fraud_hash: Option<[u8; 32]>,
    state: State,
    pending_elevation: Option<(u64, Instant)>,
}

impl Session {
    pub fn new(role: Role, key: [u8; 32], local_id: [u8; 32], policy: Policy) -> Self {
        Self {
            role,
            key,
            local_id,
            peer_id: None,
            seq: 0,
            policy,
            fraud_accepted: false,
            fraud_hash: None,
            state: State::Handshaking,
            pending_elevation: None,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Cifra un mensaje para enviarlo dentro de `RelayData`.
    pub fn seal(&self, msg: &SessionMessage) -> Result<Vec<u8>, SessionError> {
        let plain = msg.encode()?;
        let nonce = generate_aead_nonce();
        let mut out = Vec::with_capacity(AEAD_NONCE_LEN + plain.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&encrypt_session(&self.key, &plain, &nonce)?);
        Ok(out)
    }

    pub fn open(&self, bytes: &[u8]) -> Result<SessionMessage, SessionError> {
        if bytes.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
            return Err(MessageError::Malformed.into());
        }
        let nonce: [u8; AEAD_NONCE_LEN] = bytes[..AEAD_NONCE_LEN]
            .try_into()
            .map_err(|_| MessageError::Malformed)?;
        let plain = decrypt_session(&self.key, &bytes[AEAD_NONCE_LEN..], &nonce)?;
        Ok(SessionMessage::decode(&plain)?)
    }

    pub fn hello(&mut self, peer_id: [u8; 32], nonce: [u8; 32], now_ms: u64) -> SessionMessage {
        SessionMessage::Hello {
            version: SESSION_VERSION,
            tech_id: if self.role == Role::Technician {
                self.local_id
            } else {
                peer_id
            },
            host_id: if self.role == Role::Host {
                self.local_id
            } else {
                peer_id
            },
            timestamp_ms: now_ms,
            nonce,
        }
    }

    pub fn accept_fraud_warning(
        &mut self,
        text_hash: [u8; 32],
        accepted: bool,
    ) -> Result<(), SessionError> {
        if !accepted {
            return Err(SessionError::FraudNotAcknowledged);
        }
        self.fraud_hash = Some(text_hash);
        self.fraud_accepted = true;
        Ok(())
    }

    /// Hash del texto anti-fraude aceptado, para la auditoría de la sesión.
    pub fn fraud_hash(&self) -> Option<[u8; 32]> {
        self.fraud_hash
    }

    /// Valida y aplica un mensaje entrante. Devuelve error si viola la política.
    pub fn handle(&mut self, msg: &SessionMessage, now: Instant) -> Result<(), SessionError> {
        if self.state == State::Closed {
            return Err(SessionError::InvalidState(State::Closed));
        }

        match msg {
            SessionMessage::FraudAck { accepted, .. } => {
                if !accepted {
                    return Err(SessionError::FraudNotAcknowledged);
                }
                self.fraud_accepted = true;
            }
            SessionMessage::Hello {
                tech_id, host_id, ..
            } => {
                if !self.fraud_accepted {
                    return Err(SessionError::FraudNotAcknowledged);
                }
                let expected_peer = if self.role == Role::Technician {
                    *host_id
                } else {
                    *tech_id
                };
                self.peer_id = Some(expected_peer);
                self.state = State::Active;
            }
            SessionMessage::HelloAck { .. } => {
                if !self.fraud_accepted {
                    return Err(SessionError::FraudNotAcknowledged);
                }
                self.state = State::Active;
            }
            SessionMessage::Policy {
                permissions,
                valid_for_ms,
            } => {
                if self.role != Role::Technician {
                    return Err(SessionError::WrongRole);
                }
                self.policy = Policy::new(
                    *permissions,
                    Duration::from_millis(*valid_for_ms as u64),
                    now,
                );
            }
            SessionMessage::ElevationRequest { request_id, .. } => {
                if self.role != Role::Host {
                    return Err(SessionError::WrongRole);
                }
                self.pending_elevation = Some((*request_id, now));
            }
            SessionMessage::ElevationDecision { .. } => {
                // Solo el técnico aplica la decisión: caduca automáticamente.
                self.apply_elevation_decision(msg, now)?;
            }
            SessionMessage::ScreenFrame { .. } => {
                self.require_active()?;
                if !self.policy.can(VIEW_SCREEN, now) {
                    return Err(SessionError::Denied("ver pantalla"));
                }
            }
            SessionMessage::InputEvent { .. } => {
                self.require_active()?;
                if !self.policy.can(INJECT_INPUT, now) {
                    return Err(SessionError::Denied("inyectar entrada"));
                }
            }
            SessionMessage::FileChunk { .. } => {
                self.require_active()?;
                let needed = if self.role == Role::Technician {
                    FILE_WRITE
                } else {
                    FILE_READ
                };
                if !self.policy.can(needed, now) {
                    return Err(SessionError::Denied("transferencia de archivos"));
                }
            }
            SessionMessage::Chat { .. } => {
                if !self.policy.can(CHAT, now) {
                    return Err(SessionError::Denied("chat"));
                }
            }
            SessionMessage::Clipboard { .. } => {
                self.require_active()?;
                if !self.policy.can(CLIPBOARD, now) {
                    return Err(SessionError::Denied("portapapeles"));
                }
            }
            SessionMessage::KeepAlive { .. } => {}
            SessionMessage::Close { .. } => self.state = State::Closing,
        }
        Ok(())
    }

    fn require_active(&self) -> Result<(), SessionError> {
        if self.state == State::Active {
            Ok(())
        } else {
            Err(SessionError::InvalidState(self.state))
        }
    }

    /// El host envía la política inicial; el técnico no puede ampliarse a sí mismo.
    pub fn policy_message(&self, valid_for: Duration) -> SessionMessage {
        SessionMessage::Policy {
            permissions: self.policy.permissions(),
            valid_for_ms: valid_for.as_millis().min(u32::MAX as u128) as u32,
        }
    }

    pub fn request_elevation(&self, request_id: u64, reason: &str) -> SessionMessage {
        SessionMessage::ElevationRequest {
            request_id,
            reason: reason.to_string(),
        }
    }

    /// El host aprueba una solicitud pendiente. Caduca automáticamente.
    pub fn approve_elevation(
        &mut self,
        request_id: u64,
        duration: Duration,
        now: Instant,
    ) -> Result<SessionMessage, SessionError> {
        if self.role != Role::Host {
            return Err(SessionError::WrongRole);
        }
        match self.pending_elevation.take() {
            Some((id, _)) if id == request_id => {
                self.policy.grant_elevation(duration, now);
                Ok(SessionMessage::ElevationDecision {
                    request_id,
                    approved: true,
                    duration_ms: duration.as_millis().min(u32::MAX as u128) as u32,
                })
            }
            Some((id, _)) => Err(SessionError::UnknownElevation(id)),
            None => Err(SessionError::UnknownElevation(request_id)),
        }
    }

    /// Aplica la decisión recibida por el técnico.
    pub fn apply_elevation_decision(
        &mut self,
        msg: &SessionMessage,
        now: Instant,
    ) -> Result<(), SessionError> {
        match msg {
            SessionMessage::ElevationDecision {
                approved,
                duration_ms,
                ..
            } => {
                if self.role != Role::Technician {
                    return Err(SessionError::WrongRole);
                }
                if *approved {
                    self.policy
                        .grant_elevation(Duration::from_millis(*duration_ms as u64), now);
                }
                Ok(())
            }
            _ => Err(SessionError::WrongRole),
        }
    }

    pub fn close(&mut self) -> SessionMessage {
        self.state = State::Closed;
        SessionMessage::Close {
            reason: "fin de sesión".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use message::SessionMessage;

    fn setup(role: Role, permissions: u16) -> Session {
        let key = [7u8; 32];
        let id = [1u8; 32];
        let policy = Policy::new(permissions, Duration::from_secs(600), Instant::now());
        Session::new(role, key, id, policy)
    }

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let s = setup(Role::Host, VIEW_SCREEN);
        let msg = SessionMessage::Chat {
            text: "mensaje cifrado".into(),
        };
        let sealed = s.seal(&msg).expect("seal");
        assert_eq!(s.open(&sealed).expect("open"), msg);

        let mut bad = sealed.clone();
        bad[AEAD_NONCE_LEN] ^= 1;
        assert!(s.open(&bad).is_err());
    }

    #[test]
    fn fraud_warning_is_mandatory() {
        let mut s = setup(Role::Technician, VIEW_SCREEN);
        let hello = s.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        assert!(matches!(
            s.handle(&hello, Instant::now()),
            Err(SessionError::FraudNotAcknowledged)
        ));
        s.accept_fraud_warning([9u8; 32], true).expect("ack");
        assert!(s.handle(&hello, Instant::now()).is_ok());
        assert_eq!(s.state(), State::Active);
    }

    #[test]
    fn screen_requires_permission_and_active_state() {
        let mut s = setup(Role::Host, CHAT);
        s.accept_fraud_warning([9u8; 32], true).expect("ack");
        let hello = s.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        s.handle(&hello, Instant::now()).expect("hello");

        let frame = SessionMessage::ScreenFrame {
            seq: 1,
            width: 4,
            height: 4,
            data: vec![0; 48],
        };
        assert!(matches!(
            s.handle(&frame, Instant::now()),
            Err(SessionError::Denied(_))
        ));

        let mut s2 = setup(Role::Host, VIEW_SCREEN);
        s2.accept_fraud_warning([9u8; 32], true).expect("ack");
        let hello2 = s2.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        s2.handle(&hello2, Instant::now()).expect("hello");
        assert!(s2.handle(&frame, Instant::now()).is_ok());
    }

    #[test]
    fn jit_elevation_flow_with_expiry() {
        let now = Instant::now();
        let mut host = setup(Role::Host, VIEW_SCREEN | INJECT_INPUT);
        let mut tech = setup(Role::Technician, VIEW_SCREEN | INJECT_INPUT);

        assert!(!host.policy().can(ELEVATE, now));
        let request = tech.request_elevation(77, "instalar actualización");
        host.handle(&request, now).expect("host recibe solicitud");
        let decision = host
            .approve_elevation(77, Duration::from_secs(5), now)
            .expect("aprobación");
        tech.apply_elevation_decision(&decision, now)
            .expect("decisión");

        assert!(tech.policy().can(ELEVATE, now + Duration::from_secs(2)));
        assert!(!tech.policy().can(ELEVATE, now + Duration::from_secs(6)));
    }

    #[test]
    fn only_host_can_send_policy() {
        let mut host = setup(Role::Host, VIEW_SCREEN);
        let forged = SessionMessage::Policy {
            permissions: 0xffff,
            valid_for_ms: 1_000_000,
        };
        assert!(matches!(
            host.handle(&forged, Instant::now()),
            Err(SessionError::WrongRole)
        ));
    }

    #[test]
    fn file_chunk_permission_depends_on_direction() {
        let now = Instant::now();
        let mut host = setup(Role::Host, FILE_READ);
        host.accept_fraud_warning([9u8; 32], true).expect("ack");
        let hello = host.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        host.handle(&hello, now).expect("hello");
        let chunk = SessionMessage::FileChunk {
            transfer_id: 1,
            offset: 0,
            total: 3,
            name: "a.txt".into(),
            data: vec![1, 2, 3],
            final_chunk: true,
        };
        assert!(host.handle(&chunk, now).is_ok());

        let mut tech = setup(Role::Technician, FILE_READ);
        tech.accept_fraud_warning([9u8; 32], true).expect("ack");
        let hello = tech.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        tech.handle(&hello, now).expect("hello");
        assert!(matches!(
            tech.handle(&chunk, now),
            Err(SessionError::Denied(_))
        ));
    }

    #[test]
    fn clipboard_requires_permission() {
        let now = Instant::now();
        let msg = SessionMessage::Clipboard {
            kind: 0,
            data: b"texto".to_vec(),
        };
        let mut denied = setup(Role::Host, VIEW_SCREEN);
        denied.accept_fraud_warning([9u8; 32], true).expect("ack");
        let hello = denied.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        denied.handle(&hello, now).expect("hello");
        assert!(matches!(
            denied.handle(&msg, now),
            Err(SessionError::Denied(_))
        ));

        let mut allowed = setup(Role::Host, CLIPBOARD);
        allowed.accept_fraud_warning([9u8; 32], true).expect("ack");
        let hello = allowed.hello([2u8; 32], [3u8; 32], 1_700_000_000_000);
        allowed.handle(&hello, now).expect("hello");
        assert!(allowed.handle(&msg, now).is_ok());
    }
}
