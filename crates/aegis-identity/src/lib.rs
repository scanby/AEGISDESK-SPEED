#![forbid(unsafe_code)]
//! Identidad firmada del técnico: desafío-respuesta Ed25519.
//!
//! El host genera un desafío aleatorio; el técnico lo firma con su clave
//! privada; el host verifica con la clave pública declarada. Así un estafador
//! que solo conoce el ID no puede suplantar al técnico verificado.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("clave pública inválida")]
    InvalidKey,
    #[error("firma inválida")]
    InvalidSignature,
    #[error("identidad no verificada")]
    NotVerified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TechnicianIdentity {
    /// Huella SHA-256 de la clave pública; se muestra al usuario para verificación fuera de banda.
    pub id: [u8; 32],
    pub name: String,
    pub organization: String,
    pub public_key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProof {
    pub challenge: [u8; 32],
    pub signature: [u8; 64],
}

fn new_challenge() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn derive_id(public_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"aegisdesk-tech-identity-v1");
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Crea una identidad y devuelve también la clave privada (que debe guardarse
/// en el keystore del SO, nunca en disco en claro).
pub fn generate(
    name: impl Into<String>,
    organization: impl Into<String>,
) -> (TechnicianIdentity, [u8; 32]) {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing = SigningKey::from_bytes(&seed);
    let public_key = signing.verifying_key().to_bytes();
    let identity = TechnicianIdentity {
        id: derive_id(&public_key),
        name: name.into(),
        organization: organization.into(),
        public_key,
    };
    (identity, seed)
}

impl TechnicianIdentity {
    pub fn from_public_key(
        name: impl Into<String>,
        organization: impl Into<String>,
        public_key: [u8; 32],
    ) -> Self {
        Self {
            id: derive_id(&public_key),
            name: name.into(),
            organization: organization.into(),
            public_key,
        }
    }

    pub fn fingerprint(&self) -> String {
        hex::encode(&self.id[..8])
    }

    pub fn canonical(&self) -> String {
        format!(
            "{}|{}|{}",
            hex::encode(self.id),
            self.name,
            self.organization
        )
    }

    /// Firma un desafío del host. Normalmente se llama en el proceso del técnico.
    pub fn sign(&self, signing_seed: &[u8; 32], challenge: &[u8; 32]) -> IdentityProof {
        let signing = SigningKey::from_bytes(signing_seed);
        let signature = signing.sign(challenge).to_bytes();
        IdentityProof {
            challenge: *challenge,
            signature,
        }
    }

    /// Verifica la prueba. El host usa solo la identidad declarada (clave pública).
    pub fn verify(&self, proof: &IdentityProof) -> Result<(), IdentityError> {
        let verifying_key =
            VerifyingKey::from_bytes(&self.public_key).map_err(|_| IdentityError::InvalidKey)?;
        let signature = Signature::from_bytes(&proof.signature);
        verifying_key
            .verify(&proof.challenge, &signature)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

/// Helper para el host: genera desafío y comprueba la respuesta en un paso.
pub fn challenge_and_verify<F>(
    identity: &TechnicianIdentity,
    signer: F,
) -> Result<(), IdentityError>
where
    F: FnOnce(&[u8; 32]) -> IdentityProof,
{
    let challenge = new_challenge();
    let proof = signer(&challenge);
    if proof.challenge != challenge {
        return Err(IdentityError::NotVerified);
    }
    identity.verify(&proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_stable_fingerprint_and_verifies_proof() {
        let (identity, seed) = generate("María", "ACME Soporte");
        assert_eq!(identity.fingerprint().len(), 16);
        assert_eq!(
            identity,
            TechnicianIdentity::from_public_key("María", "ACME Soporte", identity.public_key)
        );

        let challenge = [7u8; 32];
        let proof = identity.sign(&seed, &challenge);
        identity.verify(&proof).expect("verify");
    }

    #[test]
    fn rejects_wrong_challenge_and_signature() {
        let (identity, seed) = generate("Juan", "ACME");
        let proof = identity.sign(&seed, &[1u8; 32]);
        let mut bad = proof.clone();
        bad.challenge = [2u8; 32];
        assert_eq!(identity.verify(&bad), Err(IdentityError::InvalidSignature));

        let mut bad = proof.clone();
        bad.signature[0] ^= 1;
        assert_eq!(identity.verify(&bad), Err(IdentityError::InvalidSignature));
    }

    #[test]
    fn host_challenge_flow_rejects_replay() {
        let (identity, seed) = generate("Ana", "ACME");
        let captured = identity.sign(&seed, &[3u8; 32]);
        let result = challenge_and_verify(&identity, |_challenge| captured.clone());
        assert_eq!(result, Err(IdentityError::NotVerified));

        let result = challenge_and_verify(&identity, |challenge| identity.sign(&seed, challenge));
        assert!(result.is_ok());
    }
}
