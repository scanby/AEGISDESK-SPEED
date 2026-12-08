#![forbid(unsafe_code)]
//! Rendezvous + relay OSS. El servidor reenvía bytes cifrados y **nunca** posee claves.
//!
//! El límite de confianza está documentado en `docs/THREAT_MODEL.md` (SEC-04).

use std::collections::HashMap;
use thiserror::Error;

pub const MAX_PEERS: usize = 10_000;
pub const MAX_SESSIONS: usize = 5_000;
pub const MIN_CIPHERTEXT: usize = 28; // 12 nonce + 16 tag
pub const MAX_CIPHERTEXT: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RelayError {
    #[error("capacidad del servidor agotada")]
    Capacity,
    #[error("par no registrado")]
    UnknownPeer,
    #[error("dispositivo objetivo no encontrado")]
    UnknownTarget,
    #[error("sesión no encontrada: {0}")]
    UnknownSession(u16),
    #[error("el emisor no pertenece a la sesión {0}")]
    Forbidden(u16),
    #[error("carga cifrada de tamaño inválido: {0}")]
    InvalidPayload(usize),
    #[error("el dispositivo ya está registrado")]
    DuplicateDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub handle: u64,
    pub device_id: [u8; 32],
    pub public_key: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RendezvousInfo {
    pub initiator: u64,
    pub responder: u64,
    pub responder_public_key: [u8; 32],
}

#[derive(Debug, Default)]
pub struct RelayServer {
    peers: HashMap<u64, Peer>,
    by_device: HashMap<[u8; 32], u64>,
    sessions: HashMap<u16, (u64, u64)>,
    next_handle: u64,
}

impl RelayServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra un dispositivo. La clave pública no es secreta; la privada nunca llega aquí.
    pub fn connect(
        &mut self,
        device_id: [u8; 32],
        public_key: [u8; 32],
    ) -> Result<u64, RelayError> {
        if self.peers.len() >= MAX_PEERS {
            return Err(RelayError::Capacity);
        }
        if self.by_device.contains_key(&device_id) {
            return Err(RelayError::DuplicateDevice);
        }
        self.next_handle = self.next_handle.wrapping_add(1);
        let handle = self.next_handle;
        self.peers.insert(
            handle,
            Peer {
                handle,
                device_id,
                public_key,
            },
        );
        self.by_device.insert(device_id, handle);
        Ok(handle)
    }

    pub fn disconnect(&mut self, handle: u64) -> Result<(), RelayError> {
        let peer = self.peers.remove(&handle).ok_or(RelayError::UnknownPeer)?;
        self.by_device.remove(&peer.device_id);
        self.sessions
            .retain(|_, (a, b)| *a != handle && *b != handle);
        Ok(())
    }

    pub fn peer(&self, handle: u64) -> Result<Peer, RelayError> {
        self.peers
            .get(&handle)
            .copied()
            .ok_or(RelayError::UnknownPeer)
    }

    /// Crea una sesión lógica hacia el dispositivo objetivo.
    pub fn rendezvous(
        &mut self,
        initiator: u64,
        target_id: [u8; 32],
        session_id: u16,
    ) -> Result<RendezvousInfo, RelayError> {
        self.peer(initiator)?;
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(RelayError::Capacity);
        }
        if self.sessions.contains_key(&session_id) {
            return Err(RelayError::Capacity);
        }
        let responder = *self
            .by_device
            .get(&target_id)
            .ok_or(RelayError::UnknownTarget)?;
        let responder_public_key = self.peer(responder)?.public_key;
        self.sessions.insert(session_id, (initiator, responder));
        Ok(RendezvousInfo {
            initiator,
            responder,
            responder_public_key,
        })
    }

    /// Reenvía el ciphertext sin inspeccionarlo ni descifrarlo.
    pub fn forward(
        &self,
        session_id: u16,
        from: u64,
        ciphertext: &[u8],
    ) -> Result<u64, RelayError> {
        if ciphertext.len() < MIN_CIPHERTEXT || ciphertext.len() > MAX_CIPHERTEXT {
            return Err(RelayError::InvalidPayload(ciphertext.len()));
        }
        let (a, b) = self
            .sessions
            .get(&session_id)
            .ok_or(RelayError::UnknownSession(session_id))?;
        if from == *a {
            Ok(*b)
        } else if from == *b {
            Ok(*a)
        } else {
            Err(RelayError::Forbidden(session_id))
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_crypto::{
        decrypt_session, derive_session_key, encrypt_session, generate_aead_nonce, DeviceKeypair,
    };

    #[test]
    fn rendezvous_and_forward_are_opaque() {
        let initiator_keys = DeviceKeypair::generate();
        let responder_keys = DeviceKeypair::generate();

        let mut server = RelayServer::new();
        let a = server
            .connect(initiator_keys.device_id(), initiator_keys.public_key())
            .unwrap();
        let b = server
            .connect(responder_keys.device_id(), responder_keys.public_key())
            .unwrap();

        let info = server
            .rendezvous(a, responder_keys.device_id(), 42)
            .unwrap();
        assert_eq!(info.responder, b);
        assert_eq!(info.responder_public_key, responder_keys.public_key());

        // El iniciador deriva la clave con la pública del respondedor.
        let key_a = derive_session_key(&initiator_keys.diffie_hellman(&info.responder_public_key));
        // El respondedor deriva la misma clave con la pública del iniciador.
        let key_b =
            derive_session_key(&responder_keys.diffie_hellman(&initiator_keys.public_key()));
        assert_eq!(key_a, key_b);

        let nonce = generate_aead_nonce();
        let plaintext = b"coordenadas del raton";
        let ciphertext = encrypt_session(&key_a, plaintext, &nonce).unwrap();
        let original = ciphertext.clone();

        let destination = server.forward(42, a, &ciphertext).unwrap();
        assert_eq!(destination, b);
        assert_eq!(ciphertext, original, "el relay no transforma el payload");
        assert_eq!(
            decrypt_session(&key_b, &ciphertext, &nonce).unwrap(),
            plaintext
        );

        let back =
            encrypt_session(&key_b, b"confirmacion recibida", &generate_aead_nonce()).unwrap();
        assert_eq!(server.forward(42, b, &back).unwrap(), a);
    }

    #[test]
    fn rejects_unknown_target_and_session() {
        let mut server = RelayServer::new();
        let a = server.connect([1u8; 32], [2u8; 32]).unwrap();
        assert_eq!(
            server.rendezvous(a, [9u8; 32], 1),
            Err(RelayError::UnknownTarget)
        );
        assert_eq!(
            server.forward(999, a, &[0u8; 28]),
            Err(RelayError::UnknownSession(999))
        );
    }

    #[test]
    fn rejects_foreign_sender_and_bad_payload_sizes() {
        let mut server = RelayServer::new();
        let a = server.connect([1u8; 32], [10u8; 32]).unwrap();
        let _b = server.connect([2u8; 32], [20u8; 32]).unwrap();
        let c = server.connect([3u8; 32], [30u8; 32]).unwrap();
        server.rendezvous(a, [2u8; 32], 7).unwrap();

        assert_eq!(
            server.forward(7, c, &[0u8; 28]),
            Err(RelayError::Forbidden(7))
        );
        assert!(matches!(
            server.forward(7, a, &[0u8; 27]),
            Err(RelayError::InvalidPayload(27))
        ));
        assert!(matches!(
            server.forward(7, a, &[0u8; MAX_CIPHERTEXT + 1]),
            Err(RelayError::InvalidPayload(_))
        ));
    }

    #[test]
    fn disconnect_removes_peer_and_its_sessions() {
        let mut server = RelayServer::new();
        let a = server.connect([1u8; 32], [10u8; 32]).unwrap();
        let b = server.connect([2u8; 32], [20u8; 32]).unwrap();
        server.rendezvous(a, [2u8; 32], 3).unwrap();
        assert_eq!(server.session_count(), 1);

        server.disconnect(b).unwrap();
        assert_eq!(server.peer_count(), 1);
        assert_eq!(server.session_count(), 0);
        assert_eq!(server.disconnect(b), Err(RelayError::UnknownPeer));
    }

    #[test]
    fn duplicate_device_is_rejected() {
        let mut server = RelayServer::new();
        server.connect([1u8; 32], [2u8; 32]).unwrap();
        assert_eq!(
            server.connect([1u8; 32], [3u8; 32]),
            Err(RelayError::DuplicateDevice)
        );
    }
}
