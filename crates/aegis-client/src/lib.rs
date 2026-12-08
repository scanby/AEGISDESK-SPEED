//! Backends de cliente para la Fase 2. El código de producto es seguro; los
//! wrappers FFI de Windows están aislados en módulos con `#[allow(unsafe_code)]`.

pub mod capture;
pub mod fraud;
pub mod input;
pub mod transfer;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("backend no disponible: {0}")]
    Unsupported(&'static str),
    #[error("captura falló: {0}")]
    Capture(String),
    #[error("entrada falló: {0}")]
    Input(String),
    #[error("archivo inválido: {0}")]
    InvalidFile(String),
    #[error("transferencia inconsistente: {0}")]
    Transfer(String),
    #[error("aviso anti-fraude no aceptado")]
    FraudWarning,
    #[error("sesión: {0}")]
    Session(#[from] aegis_session::SessionError),
}

/// Marco RGB capturado (8 bits por canal, empaquetado R,G,B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedFrame {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl CapturedFrame {
    pub fn byte_len(&self) -> usize {
        self.rgba.len()
    }
}

/// Fuente de pantalla. Implementaciones: `MockScreenSource` y, en Windows,
/// `WindowsScreenSource` (GDI).
pub trait ScreenSource {
    fn capture(&mut self) -> Result<CapturedFrame, ClientError>;
}

/// Evento de entrada already normalizado, independiente del SO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEventData {
    pub kind: u8,
    pub x: u16,
    pub y: u16,
    pub data: Vec<u8>,
}

pub trait InputSink {
    fn send(&mut self, event: &InputEventData) -> Result<(), ClientError>;
}
