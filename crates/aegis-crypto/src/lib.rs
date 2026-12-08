#![forbid(unsafe_code)]
//! Primitivas criptográficas de AegisDesk.
//!
//! Sustituye deliberadamente las decisiones débiles detectadas en AnyDesk 9.7.0:
//! hash SHA-256 de una ronda y secretos en texto plano.

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const SALT_LEN: usize = 16;
pub const PASSWORD_HASH_LEN: usize = 32;
pub const DEVICE_ID_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;

/// m=19 MiB, t=2, p=1 — equilibrio para equipos modestes sin caer en una sola ronda.
const ARGON2_PARAMS: Params = match Params::new(19 * 1024, 2, 1, Some(PASSWORD_HASH_LEN)) {
    Ok(p) => p,
    Err(_) => panic!("parámetros Argon2 inválidos (error de compilación)"),
};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("fallo al generar aleatoriedad: {0}")]
    Random(String),
    #[error("error Argon2: {0}")]
    Argon2(String),
    #[error("error AEAD: {0}")]
    Aead(String),
    #[error("longitud inválida: esperada {expected}, recibida {got}")]
    InvalidLength { expected: usize, got: usize },
}

fn check_len(got: usize, expected: usize) -> Result<(), CryptoError> {
    if got == expected {
        Ok(())
    } else {
        Err(CryptoError::InvalidLength { expected, got })
    }
}

/// Sal criptográficamente aleatoria de 16 bytes.
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Nonce de 96 bits para ChaCha20-Poly1305. Nunca reutilizar con la misma clave.
pub fn generate_aead_nonce() -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Argon2id con parámetros explícitos. Devuelve la cadena PHC (incluye parámetros y sal).
pub fn hash_password(password: &str, salt: &[u8]) -> Result<String, CryptoError> {
    check_len(salt.len(), SALT_LEN)?;
    let salt_string =
        SaltString::encode_b64(salt).map_err(|e| CryptoError::Argon2(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, ARGON2_PARAMS);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt_string)
        .map_err(|e| CryptoError::Argon2(e.to_string()))?;
    Ok(hash.to_string())
}

/// Verificación en tiempo constante Delegada a `password-hash`.
pub fn verify_password(password: &str, encoded: &str) -> Result<bool, CryptoError> {
    let parsed = PasswordHash::new(encoded).map_err(|e| CryptoError::Argon2(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, ARGON2_PARAMS);
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}

/// Derivación de clave de sesión con separación de dominio.
pub fn derive_session_key(shared_secret: &[u8; PUBLIC_KEY_LEN]) -> [u8; PASSWORD_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"aegisdesk-v1-session");
    hasher.update(shared_secret);
    hasher.finalize().into()
}

/// Identidad de dispositivo. La clave privada se sobrescribe al liberar.
pub struct DeviceKeypair {
    secret: StaticSecret,
}

impl DeviceKeypair {
    pub fn generate() -> Self {
        // Semilla de 32 bytes del RNG del SO; evita depender de la versión de
        // rand_core que use x25519-dalek (0.10 en la v3).
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self {
            secret: StaticSecret::from(seed),
        }
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// ID estable de 32 bytes derivado de la clave pública (no secreta).
    pub fn device_id(&self) -> [u8; DEVICE_ID_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(b"aegisdesk-device-id-v1");
        hasher.update(self.public_key());
        hasher.finalize().into()
    }

    /// Huella legible (16 hexadecimales) para verificación fuera de banda.
    pub fn fingerprint(&self) -> String {
        let id = self.device_id();
        hex::encode(&id[..8])
    }

    pub fn diffie_hellman(&self, peer_public: &[u8; PUBLIC_KEY_LEN]) -> [u8; PUBLIC_KEY_LEN] {
        self.secret
            .diffie_hellman(&PublicKey::from(*peer_public))
            .to_bytes()
    }
}

impl Drop for DeviceKeypair {
    fn drop(&mut self) {
        self.secret = StaticSecret::from([0u8; 32]);
    }
}

/// Cifrado autenticado de la carga útil de una sesión.
pub fn encrypt_session(
    key: &[u8; PASSWORD_HASH_LEN],
    plaintext: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    cipher
        .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext)
        .map_err(|e| CryptoError::Aead(e.to_string()))
}

pub fn decrypt_session(
    key: &[u8; PASSWORD_HASH_LEN],
    ciphertext: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    cipher
        .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
        .map_err(|e| CryptoError::Aead(e.to_string()))
}

/// Comparación en tiempo constante para tokens/huellas cortos.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salts_and_nonces_are_unique() {
        assert_ne!(generate_salt(), generate_salt());
        assert_ne!(generate_aead_nonce(), generate_aead_nonce());
    }

    #[test]
    fn argon2id_roundtrip_and_wrong_password() {
        let salt = generate_salt();
        let encoded = hash_password("correcta", &salt).expect("hash");
        assert!(encoded.starts_with("$argon2id$"));
        assert!(verify_password("correcta", &encoded).expect("verify"));
        assert!(!verify_password("incorrecta", &encoded).expect("verify"));
    }

    #[test]
    fn salt_changes_hash() {
        let a = hash_password("misma", &generate_salt()).expect("hash");
        let b = hash_password("misma", &generate_salt()).expect("hash");
        assert_ne!(a, b);
    }

    #[test]
    fn invalid_salt_length_is_rejected() {
        assert!(hash_password("x", &[0u8; 8]).is_err());
    }

    #[test]
    fn device_identity_is_stable_and_fingerprint_readable() {
        let keypair = DeviceKeypair::generate();
        let pubkey = keypair.public_key();
        assert_eq!(pubkey.len(), PUBLIC_KEY_LEN);
        assert_eq!(keypair.fingerprint().len(), 16);
        assert!(keypair.fingerprint().chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(DeviceKeypair::generate().fingerprint().len(), 16);
    }

    #[test]
    fn diffie_hellman_is_symmetric() {
        let alice = DeviceKeypair::generate();
        let bob = DeviceKeypair::generate();
        let shared_a = alice.diffie_hellman(&bob.public_key());
        let shared_b = bob.diffie_hellman(&alice.public_key());
        assert_eq!(shared_a, shared_b);
        assert_ne!(derive_session_key(&shared_a), [0u8; 32]);
    }

    #[test]
    fn aead_roundtrip_and_tamper_detection() {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        let key = derive_session_key(&a.diffie_hellman(&b.public_key()));
        let nonce = generate_aead_nonce();
        let plaintext = b"pantalla cifrada de extremo a extremo";
        let ciphertext = encrypt_session(&key, plaintext, &nonce).expect("encrypt");
        assert_eq!(ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);
        assert_eq!(
            decrypt_session(&key, &ciphertext, &nonce).expect("decrypt"),
            plaintext
        );

        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0x01;
        assert!(decrypt_session(&key, &tampered, &nonce).is_err());

        let other = derive_session_key(&a.diffie_hellman(&a.public_key()));
        assert!(decrypt_session(&other, &ciphertext, &nonce).is_err());
    }

    #[test]
    fn constant_time_eq_handles_different_lengths() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
