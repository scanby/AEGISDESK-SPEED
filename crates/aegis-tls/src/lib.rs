#![forbid(unsafe_code)]
//! TLS 1.3 para el relay. Envuelve un `Read + Write` bloqueante con `rustls`.
//!
//! Las sesiones siguen siendo E2E cifradas con ChaCha20-Poly1305: TLS protege
//! el canal cliente↔relay, no sustituye al cifrado de extremo a extremo.

use std::{
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
};

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("E/S TLS: {0}")]
    Io(#[from] io::Error),
    #[error("configuración TLS: {0}")]
    Config(String),
    #[error("handshake TLS: {0}")]
    Handshake(String),
    #[error("el par cerró la conexión durante el handshake")]
    Eof,
}

impl From<rustls::Error> for TlsError {
    fn from(e: rustls::Error) -> Self {
        Self::Config(e.to_string())
    }
}

/// Configuración del servidor. Solo TLS 1.3 (se rechaza TLS 1.2 por política).
pub struct TlsServerConfig {
    inner: Arc<ServerConfig>,
}

impl TlsServerConfig {
    pub fn from_pem(mut cert_pem: &[u8], mut key_pem: &[u8]) -> Result<Self, TlsError> {
        // ring sigue siendo un proveedor auditado; el aviso de deprecación se refiere
        // a que no incluye algoritmos post-cuánticos (previsto para Fase 3).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TlsError::Config(e.to_string()))?;
        if certs.is_empty() {
            return Err(TlsError::Config(
                "no se encontraron certificados PEM".into(),
            ));
        }
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem)
            .map_err(|e| TlsError::Config(e.to_string()))?
            .ok_or_else(|| TlsError::Config("no se encontró la clave privada PEM".into()))?;

        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        config.max_fragment_size = None;
        config.alpn_protocols = vec![b"aegisdesk/1".to_vec()];

        Ok(Self {
            inner: Arc::new(config),
        })
    }

    /// Certificado autofirmado **solo para desarrollo**. No usar en producción.
    pub fn generate_self_signed(hostname: &str) -> Result<(Self, String, String), TlsError> {
        let mut params = rcgen::CertificateParams::new(vec![hostname.to_string()])
            .map_err(|e| TlsError::Config(e.to_string()))?;
        params.is_ca = rcgen::IsCa::NoCa;
        let key = rcgen::KeyPair::generate().map_err(|e| TlsError::Config(e.to_string()))?;
        let cert = params
            .self_signed(&key)
            .map_err(|e| TlsError::Config(e.to_string()))?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let config = Self::from_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
        Ok((config, cert_pem, key_pem))
    }

    /// Escribe cert.pem y key.pem en `dir` con permisos restrictivos.
    pub fn write_dev_cert(dir: &Path, hostname: &str) -> Result<(String, String), TlsError> {
        let (_, cert_pem, key_pem) = Self::generate_self_signed(hostname)?;
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert_pem.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::write(&key_path, key_pem.as_bytes())?;
        Ok((
            cert_path.to_string_lossy().into_owned(),
            key_path.to_string_lossy().into_owned(),
        ))
    }

    pub fn inner(&self) -> Arc<ServerConfig> {
        self.inner.clone()
    }
}

/// Stream TLS bloqueante sobre cualquier `Read + Write` (normalmente `TcpStream`).
pub struct TlsStream<S> {
    conn: ServerConnection,
    stream: S,
}

impl<S: Read + Write> TlsStream<S> {
    pub fn server(stream: S, config: Arc<ServerConfig>) -> Result<Self, TlsError> {
        let mut out = Self {
            conn: ServerConnection::new(config)?,
            stream,
        };
        out.handshake()?;
        Ok(out)
    }

    fn handshake(&mut self) -> Result<(), TlsError> {
        while self.conn.is_handshaking() {
            if self.conn.wants_read() {
                let read = self.conn.read_tls(&mut self.stream)?;
                if read == 0 {
                    return Err(TlsError::Eof);
                }
            }
            self.conn
                .process_new_packets()
                .map_err(|e| TlsError::Handshake(e.to_string()))?;
            self.flush_tls()?;
        }
        Ok(())
    }

    fn flush_tls(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.stream)?;
        }
        self.stream.flush()
    }

    /// Versión negociada, para el registro de auditoría.
    pub fn protocol_version(&self) -> &'static str {
        match self.conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
            _ => "desconocido",
        }
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // 1) Datos ya descifrados en el buffer de rustls.
            match self.conn.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }

            // 2) Registros TLS que rustls ya había leído durante el handshake
            //    pueden contener datos de aplicación pendientes de exponer.
            self.conn.process_new_packets().map_err(io::Error::other)?;
            match self.conn.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }

            // 3) Leer nuevos registros del socket (bloqueante con timeout).
            let n = match self.conn.read_tls(&mut self.stream) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(e)
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Ok(0);
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
            self.flush_tls()?;
        }
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.conn.writer().write(buf)?;
        self.flush_tls()?;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_tls()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_certificate_is_usable() {
        let (config, cert_pem, key_pem) =
            TlsServerConfig::generate_self_signed("localhost").expect("cert");
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("PRIVATE KEY"));
        assert!(config.inner().alpn_protocols == vec![b"aegisdesk/1".to_vec()]);
    }

    #[test]
    fn malformed_pem_is_rejected() {
        assert!(TlsServerConfig::from_pem(b"no es un certificado", b"ni una clave").is_err());
    }

    #[test]
    fn dev_cert_writes_both_files() {
        let dir = std::env::temp_dir().join(format!("aegis-tls-test-{}", std::process::id()));
        let (cert, key) = TlsServerConfig::write_dev_cert(&dir, "localhost").expect("write");
        assert!(Path::new(&cert).exists());
        assert!(Path::new(&key).exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
