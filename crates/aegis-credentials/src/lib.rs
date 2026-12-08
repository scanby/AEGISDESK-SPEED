//! Almacenamiento de secretos.
//!
//! Corrige directamente el fallo de AnyDesk 9.7.0: contraseña y clave privada RSA
//! en texto plano en `service.conf`. Aquí el único `unsafe` del workspace está
//! confinado al wrapper de DPAPI de Windows, con comentarios SAFETY.

use std::{
    collections::HashMap,
    ffi::c_void,
    path::PathBuf,
    ptr,
    sync::{Arc, Mutex},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("clave inválida: solo [A-Za-z0-9_-], 1..=64 caracteres")]
    InvalidKey,
    #[error("secreto no encontrado: {0}")]
    NotFound(String),
    #[error("error de E/S: {0}")]
    Io(String),
    #[error("fallo DPAPI: {0}")]
    Dpapi(String),
    #[error("backend no disponible en esta plataforma")]
    UnsupportedPlatform,
}

/// Interfaz mínima: nunca devuelve ni persiste secretos en claro.
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CredentialError>;
    fn set(&self, key: &str, secret: &[u8]) -> Result<(), CredentialError>;
    fn delete(&self, key: &str) -> Result<(), CredentialError>;
}

fn validate_key(key: &str) -> Result<(), CredentialError> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Err(CredentialError::InvalidKey)
    } else {
        Ok(())
    }
}

/// Backend en memoria para tests y para secretos de sesiónefímeros.
#[derive(Clone, Default)]
pub struct MemoryStore {
    entries: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemoryStore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CredentialError> {
        validate_key(key)?;
        Ok(self.entries.lock().unwrap().get(key).cloned())
    }

    fn set(&self, key: &str, secret: &[u8]) -> Result<(), CredentialError> {
        validate_key(key)?;
        self.entries
            .lock()
            .unwrap()
            .insert(key.to_string(), secret.to_vec());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), CredentialError> {
        validate_key(key)?;
        self.entries.lock().unwrap().remove(key);
        Ok(())
    }
}

#[cfg(windows)]
mod dpapi {
    use super::*;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    fn protect(data: &[u8]) -> Result<Vec<u8>, CredentialError> {
        let input = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        // SAFETY: `input` apunta a `data`, que vive durante la llamada; `output`
        // es una estructura válida que la API rellena. Sin entropy fijo (a diferencia
        // de AnyDesk) y con UI prohibida. El búfer devuelto se libera con LocalFree.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pb_data.is_null() {
            return Err(CredentialError::Dpapi("CryptProtectData falló".into()));
        }
        // SAFETY: CryptProtectData garantiza `cb_data` bytes legibles en `pb_data`.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
        // SAFETY: `pb_data` fue asignado por CryptProtectData y debe liberarse con LocalFree.
        unsafe {
            LocalFree(output.pb_data as *mut c_void);
        }
        Ok(bytes)
    }

    fn unprotect(blob: &[u8]) -> Result<Vec<u8>, CredentialError> {
        let input = DataBlob {
            cb_data: blob.len() as u32,
            pb_data: blob.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        // SAFETY: análogo a `protect`; el descriptor se ignora y la salida se libera abajo.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pb_data.is_null() {
            return Err(CredentialError::Dpapi("CryptUnprotectData falló".into()));
        }
        // SAFETY: CryptUnprotectData garantiza `cb_data` bytes legibles en `pb_data`.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
        // SAFETY: ver arriba.
        unsafe {
            LocalFree(output.pb_data as *mut c_void);
        }
        Ok(bytes)
    }

    /// Almacén en disco donde cada fichero contiene ONLY un blob cifrado por DPAPI.
    pub struct WindowsStore {
        root: PathBuf,
    }

    impl WindowsStore {
        pub fn new(root: impl Into<PathBuf>) -> Result<Self, CredentialError> {
            let root = root.into();
            std::fs::create_dir_all(&root).map_err(|e| CredentialError::Io(e.to_string()))?;
            Ok(Self { root })
        }

        fn path_for(&self, key: &str) -> PathBuf {
            self.root.join(format!("{}.dpapi", key))
        }
    }

    impl SecretStore for WindowsStore {
        fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CredentialError> {
            validate_key(key)?;
            let path = self.path_for(key);
            match std::fs::read(&path) {
                Ok(blob) => unprotect(&blob).map(Some),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(CredentialError::Io(e.to_string())),
            }
        }

        fn set(&self, key: &str, secret: &[u8]) -> Result<(), CredentialError> {
            validate_key(key)?;
            let blob = protect(secret)?;
            let path = self.path_for(key);
            std::fs::write(path, blob).map_err(|e| CredentialError::Io(e.to_string()))
        }

        fn delete(&self, key: &str) -> Result<(), CredentialError> {
            validate_key(key)?;
            let path = self.path_for(key);
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(CredentialError::Io(e.to_string())),
            }
        }
    }
}

#[cfg(windows)]
pub use dpapi::WindowsStore;

#[cfg(not(windows))]
pub struct WindowsStore;

#[cfg(not(windows))]
impl WindowsStore {
    pub fn new(_root: impl Into<PathBuf>) -> Result<Self, CredentialError> {
        Err(CredentialError::UnsupportedPlatform)
    }
}

#[cfg(not(windows))]
impl SecretStore for WindowsStore {
    fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, CredentialError> {
        Err(CredentialError::UnsupportedPlatform)
    }
    fn set(&self, _key: &str, _secret: &[u8]) -> Result<(), CredentialError> {
        Err(CredentialError::UnsupportedPlatform)
    }
    fn delete(&self, _key: &str) -> Result<(), CredentialError> {
        Err(CredentialError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_roundtrip_and_overwrite() {
        let store = MemoryStore::new();
        assert_eq!(store.get("device_key").unwrap(), None);
        store.set("device_key", b"secreto").unwrap();
        assert_eq!(store.get("device_key").unwrap(), Some(b"secreto".to_vec()));
        store.set("device_key", b"nuevo").unwrap();
        assert_eq!(store.get("device_key").unwrap(), Some(b"nuevo".to_vec()));
        store.delete("device_key").unwrap();
        assert_eq!(store.get("device_key").unwrap(), None);
        store.delete("device_key").unwrap();
    }

    #[test]
    fn keys_are_sanitized() {
        let store = MemoryStore::new();
        assert!(matches!(
            store.get("../secreto"),
            Err(CredentialError::InvalidKey)
        ));
        assert!(matches!(store.get(""), Err(CredentialError::InvalidKey)));
        assert!(matches!(
            store.get(&"a".repeat(65)),
            Err(CredentialError::InvalidKey)
        ));
        assert!(store.get("device-key_1").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_store_never_writes_plaintext() {
        use rand::{rngs::OsRng, RngCore};

        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let dir = std::env::temp_dir().join(format!("aegis-dpapi-test-{}", hex::encode(salt)));
        let store = WindowsStore::new(&dir).expect("store");
        let secret = b"clave-privada-de-prueba";
        store.set("device_key", secret).expect("set");

        let on_disk = std::fs::read(dir.join("device_key.dpapi")).expect("blob");
        assert!(!on_disk.windows(secret.len()).any(|w| w == secret));

        assert_eq!(store.get("device_key").expect("get"), Some(secret.to_vec()));
        store.delete("device_key").expect("delete");
        assert_eq!(store.get("device_key").expect("get"), None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
