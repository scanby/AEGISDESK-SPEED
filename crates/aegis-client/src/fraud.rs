#![forbid(unsafe_code)]
//! Aviso anti-estafa obligatorio: ninguna sesión comienza sin aceptarlo.

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::ClientError;

pub const WARNING_TEXT: &str = "⚠️ ATENCIÓN: Nunca concedas acceso a tu equipo a alguien que te ha llamado por teléfono sin que lo hayas solicitado. Un técnico legítimo jamás te pedirá que instales esta app por una llamada inesperada. Si tiene dudas, cuelga y contacta con la empresa por un canal oficial.";

pub fn warning_hash() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WARNING_TEXT.as_bytes());
    hasher.finalize().into()
}

#[derive(Debug, Error)]
pub enum FraudError {
    #[error("el hash del aviso no coincide; se ha modificado el texto")]
    HashMismatch,
}

/// Puerta de aceptación. El hash evita que un cliente manipulado "acepte" otro texto.
#[derive(Debug, Default)]
pub struct FraudGate {
    accepted: bool,
}

impl FraudGate {
    pub fn acknowledge(&mut self, hash: [u8; 32]) -> Result<(), ClientError> {
        if hash != warning_hash() {
            return Err(ClientError::FraudWarning);
        }
        self.accepted = true;
        Ok(())
    }

    pub fn is_accepted(&self) -> bool {
        self.accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_and_gate_requires_exact_text() {
        assert_eq!(warning_hash(), warning_hash());
        let mut gate = FraudGate::default();
        assert!(!gate.is_accepted());
        assert!(gate.acknowledge([0u8; 32]).is_err());
        gate.acknowledge(warning_hash()).expect("ack");
        assert!(gate.is_accepted());
    }
}
