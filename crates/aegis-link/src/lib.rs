#![forbid(unsafe_code)]
//! Enlace de sesión entre iguales.
//!
//! - El **servidor de soporte** escucha conexiones de muchos clientes.
//! - El **cliente** puede pedir soporte o conectarse 1 a 1 con otro cliente.
//! - Todas las tramas van cifradas con AEAD; la clave se deriva del código de
//!   emparejamiento. El servidor de relevo nunca ve el contenido en claro.
//!
//! Las reglas de autorización viven en la interfaz: el modo 1 a 1 exige
//! aprobación manual; el servidor de soporte conecta sin pedirla y avisa.

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        mpsc::{self, Receiver, Sender, TryRecvError},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use aegis_crypto::{decrypt_session, derive_session_key, encrypt_session, generate_aead_nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const MAX_FRAME: usize = 32 * 1024 * 1024;
const READ_CHUNK: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum LinkError {
    #[error("E/S de red: {0}")]
    Io(#[from] io::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cripto: {0}")]
    Crypto(#[from] aegis_crypto::CryptoError),
    #[error("dirección inválida: {0}")]
    Address(String),
    #[error("par no conectado: {0}")]
    UnknownPeer(String),
    #[error("trama demasiado grande")]
    TooLarge,
    #[error("enlace cerrado")]
    Closed,
}

/// Rol declarado por cada extremo al registrarse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Equipo que pide o recibe soporte.
    Client,
    /// Consola del técnico.
    Support,
}

/// Mensajes del protocolo de enlace. `to` identifica al destinatario lógico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkMessage {
    Hello {
        id: String,
        name: String,
        role: Role,
    },
    HelloAck {
        id: String,
    },
    Request {
        request_id: u64,
        from_id: String,
        from_name: String,
        to: String,
        note: String,
    },
    Accept {
        request_id: u64,
        from_id: String,
        to: String,
    },
    Deny {
        request_id: u64,
        from_id: String,
        to: String,
    },
    Notify {
        to: String,
        text: String,
    },
    Frame {
        to: String,
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    Input {
        to: String,
        kind: u8,
        x: u16,
        y: u16,
        data: Vec<u8>,
    },
    FileStart {
        to: String,
        transfer_id: u64,
        name: String,
        size: u64,
    },
    FileChunk {
        to: String,
        transfer_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
    FileEnd {
        to: String,
        transfer_id: u64,
    },
    /// Pide al equipo remoto una instantánea de hardware y procesos.
    SnapshotRequest {
        from_id: String,
        to: String,
    },
    /// Respuesta con la instantánea serializada (JSON de `SystemSnapshot`).
    Snapshot {
        from_id: String,
        to: String,
        json: String,
    },
    /// Orden de terminar un proceso en el equipo remoto.
    KillProcess {
        from_id: String,
        to: String,
        pid: u32,
    },
    /// Resultado de la orden anterior.
    ProcessResult {
        from_id: String,
        to: String,
        ok: bool,
        message: String,
    },
    Goodbye {
        from_id: String,
    },
    Ping,
    Pong,
}

/// Eventos que la interfaz debe presentar al usuario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    Connected {
        id: String,
        name: String,
        role: Role,
    },
    Disconnected {
        id: String,
    },
    Request {
        request_id: u64,
        from_id: String,
        from_name: String,
        note: String,
    },
    Accepted {
        request_id: u64,
    },
    Denied {
        request_id: u64,
    },
    Notify {
        text: String,
    },
    Frame {
        from_id: String,
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    Input {
        kind: u8,
        x: u16,
        y: u16,
        data: Vec<u8>,
    },
    FileStart {
        from_id: String,
        transfer_id: u64,
        name: String,
        size: u64,
    },
    FileChunk {
        transfer_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
    FileEnd {
        transfer_id: u64,
    },
    SnapshotRequest {
        from_id: String,
    },
    Snapshot {
        json: String,
    },
    KillProcess {
        from_id: String,
        pid: u32,
    },
    ProcessResult {
        ok: bool,
        message: String,
    },
    Error(String),
}

/// Deriva la clave de cifrado del enlace a partir de un código compartido.
pub fn key_from_code(code: &str) -> [u8; 32] {
    let digest = Sha256::digest(format!("aegisdesk-link:v1:{code}").as_bytes());
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&digest[..32]);
    derive_session_key(&secret)
}

/// Identificador legible y corto derivado de bytes (estilo AnyDesk).
pub fn short_id(bytes: &[u8; 32]) -> String {
    let mut value = 0u64;
    for byte in bytes.iter().take(8) {
        value = value.wrapping_mul(251).wrapping_add(*byte as u64);
    }
    format!("{:010}", value % 10_000_000_000)
}

/// Trama con longitud, nonce y contenido cifrado.
struct Framed<S> {
    stream: S,
    buffer: Vec<u8>,
}

impl<S: Read + Write> Framed<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::with_capacity(READ_CHUNK),
        }
    }

    fn write(&mut self, message: &LinkMessage, key: &[u8; 32]) -> Result<(), LinkError> {
        let plain = serde_json::to_vec(message)?;
        let nonce = generate_aead_nonce();
        let cipher = encrypt_session(key, &plain, &nonce)?;
        let len = nonce.len() + cipher.len();
        let mut out = Vec::with_capacity(4 + len);
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&cipher);
        self.stream.write_all(&out)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Lee una trama disponible sin bloquear. `None` = sin datos completos aún.
    fn poll(&mut self, key: &[u8; 32]) -> Result<Option<LinkMessage>, LinkError> {
        for _ in 0..128 {
            if let Some(message) = Self::parse(&mut self.buffer, key)? {
                return Ok(Some(message));
            }
            let mut chunk = [0u8; READ_CHUNK];
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    return if self.buffer.is_empty() {
                        Err(LinkError::Closed)
                    } else {
                        Ok(None)
                    }
                }
                Ok(count) => self.buffer.extend_from_slice(&chunk[..count]),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted =>
                {
                    return Ok(None)
                }
                Err(error) => return Err(LinkError::Io(error)),
            }
        }
        Ok(None)
    }

    fn parse(buffer: &mut Vec<u8>, key: &[u8; 32]) -> Result<Option<LinkMessage>, LinkError> {
        if buffer.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes(buffer[..4].try_into().unwrap()) as usize;
        if len > MAX_FRAME {
            return Err(LinkError::TooLarge);
        }
        if buffer.len() < 4 + len {
            return Ok(None);
        }
        let frame: Vec<u8> = buffer.drain(..4 + len).collect();
        if len < 28 {
            return Err(LinkError::TooLarge);
        }
        let nonce: [u8; 12] = frame[4..16].try_into().map_err(|_| LinkError::TooLarge)?;
        let plain = decrypt_session(key, &frame[16..], &nonce)?;
        Ok(Some(serde_json::from_slice(&plain)?))
    }
}

#[derive(Default)]
struct SharedState {
    /// Cola de mensajes entrantes de cada par, indexada por id lógico.
    inbound: HashMap<String, Sender<LinkMessage>>,
    /// Solicitudes pendientes: id -> (origen, destino).
    pending: HashMap<u64, (String, String)>,
}

impl SharedState {
    fn take_request(&mut self, id: u64) -> Option<(String, String)> {
        self.pending.remove(&id)
    }
}

/// Servidor de enlace. Reenvía mensajes cifrados entre pares registrados.
pub struct LinkServer {
    addr: SocketAddr,
    state: Arc<Mutex<SharedState>>,
    stop: Arc<Mutex<bool>>,
}

impl LinkServer {
    /// Arranca un servidor de enlace en segundo plano.
    pub fn start(listen: &str, code: &str) -> Result<(Self, Receiver<LinkEvent>), LinkError> {
        let address = listen
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| LinkError::Address(listen.into()))?;
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let actual = listener.local_addr()?;
        let key = Arc::new(key_from_code(code));
        let state = Arc::new(Mutex::new(SharedState::default()));
        let (event_tx, event_rx) = mpsc::channel();
        let stop = Arc::new(Mutex::new(false));

        {
            let state = state.clone();
            let key = key.clone();
            let event_tx = event_tx.clone();
            let stop = stop.clone();
            thread::Builder::new()
                .name("aegis-link-listener".into())
                .spawn(move || {
                    while !*stop.lock().unwrap() {
                        match listener.accept() {
                            Ok((stream, _peer)) => {
                                let state = state.clone();
                                let key = key.clone();
                                let events = event_tx.clone();
                                let _ = thread::Builder::new()
                                    .name("aegis-link-peer".into())
                                    .spawn(move || {
                                        serve_peer(stream, state, key, events);
                                    });
                            }
                            Err(error)
                                if error.kind() == io::ErrorKind::WouldBlock
                                    || error.kind() == io::ErrorKind::Interrupted =>
                            {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => {
                                let _ = event_tx.send(LinkEvent::Error(error.to_string()));
                                break;
                            }
                        }
                    }
                })
                .map_err(LinkError::Io)?;
        }

        Ok((
            Self {
                addr: actual,
                state,
                stop,
            },
            event_rx,
        ))
    }

    /// Dirección real en la que quedó escuchando (útil con puerto 0).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Envía un mensaje al par identificado por su campo `to`.
    pub fn send(&self, message: LinkMessage) -> Result<(), LinkError> {
        let destination = match &message {
            LinkMessage::Hello { id, .. }
            | LinkMessage::HelloAck { id }
            | LinkMessage::Notify { to: id, .. }
            | LinkMessage::Frame { to: id, .. }
            | LinkMessage::Input { to: id, .. }
            | LinkMessage::FileStart { to: id, .. }
            | LinkMessage::FileChunk { to: id, .. }
            | LinkMessage::FileEnd { to: id, .. }
            | LinkMessage::Request { to: id, .. }
            | LinkMessage::Accept { to: id, .. }
            | LinkMessage::Deny { to: id, .. }
            | LinkMessage::SnapshotRequest { to: id, .. }
            | LinkMessage::Snapshot { to: id, .. }
            | LinkMessage::KillProcess { to: id, .. }
            | LinkMessage::ProcessResult { to: id, .. }
            | LinkMessage::Goodbye { from_id: id } => id.clone(),
            LinkMessage::Ping | LinkMessage::Pong => return Ok(()),
        };
        let sender = self
            .state
            .lock()
            .unwrap()
            .inbound
            .get(&destination)
            .cloned()
            .ok_or(LinkError::UnknownPeer(destination))?;
        sender.send(message).map_err(|_| LinkError::Closed)
    }

    /// Número de pares conectados en este instante.
    pub fn peer_count(&self) -> usize {
        self.state.lock().unwrap().inbound.len()
    }
}

impl Drop for LinkServer {
    fn drop(&mut self) {
        *self.stop.lock().unwrap() = true;
    }
}

fn serve_peer(
    stream: TcpStream,
    state: Arc<Mutex<SharedState>>,
    key: Arc<[u8; 32]>,
    events: Sender<LinkEvent>,
) {
    let _ = stream.set_nonblocking(true);
    let (inbound_tx, inbound_rx) = mpsc::channel::<LinkMessage>();
    let mut framed = Framed::new(stream);
    let mut own_id: Option<String> = None;

    loop {
        let incoming = match framed.poll(&key) {
            Ok(message) => message,
            Err(LinkError::Closed) => break,
            Err(error) => {
                let _ = events.send(LinkEvent::Error(error.to_string()));
                break;
            }
        };

        if let Some(message) = incoming {
            if let LinkMessage::Hello { id, .. } = &message {
                own_id = Some(id.clone());
            }
            handle_peer_message(message, &own_id, &state, &events, &inbound_tx);
        }

        match inbound_rx.try_recv() {
            Ok(outgoing) => {
                if let Err(error) = framed.write(&outgoing, &key) {
                    let _ = events.send(LinkEvent::Error(error.to_string()));
                    break;
                }
            }
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => thread::sleep(Duration::from_millis(2)),
        }
    }

    if let Some(id) = own_id {
        state.lock().unwrap().inbound.remove(&id);
        let _ = events.send(LinkEvent::Disconnected { id });
    }
}

/// Procesa un mensaje entrante y lo entrega o reenvía al destinatario.
fn handle_peer_message(
    message: LinkMessage,
    own_id: &Option<String>,
    state: &Arc<Mutex<SharedState>>,
    events: &Sender<LinkEvent>,
    inbound: &Sender<LinkMessage>,
) {
    match message {
        LinkMessage::Hello { id, name, role } => {
            let mut guard = state.lock().unwrap();
            guard.inbound.insert(id.clone(), inbound.clone());
            drop(guard);
            let _ = inbound.send(LinkMessage::HelloAck { id: id.clone() });
            let _ = events.send(LinkEvent::Connected { id, name, role });
        }
        LinkMessage::Ping => {
            let _ = inbound.send(LinkMessage::Pong);
        }
        LinkMessage::Request {
            request_id,
            from_id,
            from_name,
            to,
            note,
        } => {
            state
                .lock()
                .unwrap()
                .pending
                .insert(request_id, (from_id.clone(), to.clone()));
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Request {
                    request_id,
                    from_id,
                    from_name,
                    note,
                });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::Request {
                        request_id,
                        from_id,
                        from_name,
                        to,
                        note,
                    },
                );
            }
        }
        LinkMessage::Accept {
            request_id,
            from_id,
            to,
        } => {
            state.lock().unwrap().take_request(request_id);
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Accepted { request_id });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::Accept {
                        request_id,
                        from_id,
                        to,
                    },
                );
            }
        }
        LinkMessage::Deny {
            request_id,
            from_id,
            to,
        } => {
            state.lock().unwrap().take_request(request_id);
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Denied { request_id });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::Deny {
                        request_id,
                        from_id,
                        to,
                    },
                );
            }
        }
        LinkMessage::Notify { to, text } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Notify { text });
            } else {
                forward(state, to.clone(), LinkMessage::Notify { to, text });
            }
        }
        LinkMessage::Frame {
            to,
            width,
            height,
            rgba,
        } => {
            let from_id = own_id.clone().unwrap_or_default();
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Frame {
                    from_id,
                    width,
                    height,
                    rgba,
                });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::Frame {
                        to,
                        width,
                        height,
                        rgba,
                    },
                );
            }
        }
        LinkMessage::Input {
            to,
            kind,
            x,
            y,
            data,
        } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Input { kind, x, y, data });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::Input {
                        to,
                        kind,
                        x,
                        y,
                        data,
                    },
                );
            }
        }
        LinkMessage::FileStart {
            to,
            transfer_id,
            name,
            size,
        } => {
            let from_id = own_id.clone().unwrap_or_default();
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::FileStart {
                    from_id,
                    transfer_id,
                    name,
                    size,
                });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::FileStart {
                        to,
                        transfer_id,
                        name,
                        size,
                    },
                );
            }
        }
        LinkMessage::FileChunk {
            to,
            transfer_id,
            offset,
            data,
        } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::FileChunk {
                    transfer_id,
                    offset,
                    data,
                });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::FileChunk {
                        to,
                        transfer_id,
                        offset,
                        data,
                    },
                );
            }
        }
        LinkMessage::FileEnd { to, transfer_id } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::FileEnd { transfer_id });
            } else {
                forward(state, to.clone(), LinkMessage::FileEnd { to, transfer_id });
            }
        }
        LinkMessage::SnapshotRequest { from_id, to } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::SnapshotRequest { from_id });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::SnapshotRequest { from_id, to },
                );
            }
        }
        LinkMessage::Snapshot { from_id, to, json } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::Snapshot { json });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::Snapshot { from_id, to, json },
                );
            }
        }
        LinkMessage::KillProcess { from_id, to, pid } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::KillProcess { from_id, pid });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::KillProcess { from_id, to, pid },
                );
            }
        }
        LinkMessage::ProcessResult {
            from_id,
            to,
            ok,
            message,
        } => {
            if Some(&to) == own_id.as_ref() {
                let _ = events.send(LinkEvent::ProcessResult { ok, message });
            } else {
                forward(
                    state,
                    to.clone(),
                    LinkMessage::ProcessResult {
                        from_id,
                        to,
                        ok,
                        message,
                    },
                );
            }
        }
        LinkMessage::Goodbye { from_id } => {
            state.lock().unwrap().inbound.remove(&from_id);
            let _ = events.send(LinkEvent::Disconnected { id: from_id });
        }
        LinkMessage::HelloAck { .. } | LinkMessage::Pong => {}
    }
}

fn forward(state: &Arc<Mutex<SharedState>>, to: String, message: LinkMessage) {
    let sender = state.lock().unwrap().inbound.get(&to).cloned();
    if let Some(sender) = sender {
        let _ = sender.send(message);
    }
}

/// Cliente del enlace. Mantiene un hilo de red y expone un canal de eventos.
pub struct LinkClient {
    outbound: Sender<LinkMessage>,
}

impl LinkClient {
    pub fn connect(
        address: &str,
        id: String,
        name: String,
        role: Role,
        code: &str,
    ) -> Result<(Self, Receiver<LinkEvent>), LinkError> {
        let address = address
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| LinkError::Address(address.into()))?;
        let stream = TcpStream::connect(address)?;
        let _ = stream.set_nonblocking(true);
        let key = Arc::new(key_from_code(code));
        let (outbound, outbound_rx) = mpsc::channel::<LinkMessage>();
        let (event_tx, event_rx) = mpsc::channel();

        // El primer mensaje debe ser el saludo con nuestra identidad.
        outbound
            .send(LinkMessage::Hello {
                id: id.clone(),
                name,
                role,
            })
            .map_err(|_| LinkError::Closed)?;

        thread::Builder::new()
            .name("aegis-link-client".into())
            .spawn(move || {
                let mut framed = Framed::new(stream);
                loop {
                    match outbound_rx.try_recv() {
                        Ok(message) => {
                            if let Err(error) = framed.write(&message, &key) {
                                let _ = event_tx.send(LinkEvent::Error(error.to_string()));
                                break;
                            }
                        }
                        Err(TryRecvError::Disconnected) => break,
                        Err(TryRecvError::Empty) => {}
                    }
                    match framed.poll(&key) {
                        Ok(Some(message)) => {
                            let _ = event_tx.send(event_from_message(message, &id));
                        }
                        Ok(None) => thread::sleep(Duration::from_millis(2)),
                        Err(LinkError::Closed) => break,
                        Err(error) => {
                            let _ = event_tx.send(LinkEvent::Error(error.to_string()));
                            break;
                        }
                    }
                }
            })
            .map_err(LinkError::Io)?;

        Ok((Self { outbound }, event_rx))
    }

    pub fn send(&self, message: LinkMessage) -> Result<(), LinkError> {
        self.outbound.send(message).map_err(|_| LinkError::Closed)
    }
}

fn event_from_message(message: LinkMessage, _local_id: &str) -> LinkEvent {
    match message {
        LinkMessage::HelloAck { id } => LinkEvent::Connected {
            id,
            name: String::new(),
            role: Role::Client,
        },
        LinkMessage::Request {
            request_id,
            from_id,
            from_name,
            note,
            ..
        } => LinkEvent::Request {
            request_id,
            from_id,
            from_name,
            note,
        },
        LinkMessage::Accept { request_id, .. } => LinkEvent::Accepted { request_id },
        LinkMessage::Deny { request_id, .. } => LinkEvent::Denied { request_id },
        LinkMessage::Notify { text, .. } => LinkEvent::Notify { text },
        LinkMessage::Frame {
            width,
            height,
            rgba,
            ..
        } => LinkEvent::Frame {
            from_id: String::new(),
            width,
            height,
            rgba,
        },
        LinkMessage::Input {
            kind, x, y, data, ..
        } => LinkEvent::Input { kind, x, y, data },
        LinkMessage::FileStart {
            transfer_id,
            name,
            size,
            ..
        } => LinkEvent::FileStart {
            from_id: String::new(),
            transfer_id,
            name,
            size,
        },
        LinkMessage::FileChunk {
            transfer_id,
            offset,
            data,
            ..
        } => LinkEvent::FileChunk {
            transfer_id,
            offset,
            data,
        },
        LinkMessage::FileEnd { transfer_id, .. } => LinkEvent::FileEnd { transfer_id },
        LinkMessage::Goodbye { from_id } => LinkEvent::Disconnected { id: from_id },
        LinkMessage::SnapshotRequest { from_id, .. } => LinkEvent::SnapshotRequest { from_id },
        LinkMessage::Snapshot { json, .. } => LinkEvent::Snapshot { json },
        LinkMessage::KillProcess { from_id, pid, .. } => LinkEvent::KillProcess { from_id, pid },
        LinkMessage::ProcessResult { ok, message, .. } => LinkEvent::ProcessResult { ok, message },
        LinkMessage::Ping => LinkEvent::Error("ping inesperado".into()),
        LinkMessage::Pong => LinkEvent::Error("pong inesperado".into()),
        LinkMessage::Hello { id, name, role } => LinkEvent::Connected { id, name, role },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_deterministic_and_code_sensitive() {
        let a = key_from_code("123456");
        let b = key_from_code("123456");
        let c = key_from_code("654321");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn short_id_is_ten_digits() {
        let id = short_id(&[9u8; 32]);
        assert_eq!(id.len(), 10);
        assert!(id.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn framed_roundtrip_in_memory() {
        let key = key_from_code("prueba");
        let mut left = Framed::new(io::Cursor::new(Vec::new()));
        let message = LinkMessage::Notify {
            to: "PC-01".into(),
            text: "Tu equipo está siendo controlado".into(),
        };
        left.write(&message, &key).expect("write");
        let bytes = left.stream.into_inner();
        let mut right = Framed::new(io::Cursor::new(bytes));
        let decoded = right.poll(&key).expect("poll").expect("message");
        assert_eq!(decoded, message);
    }

    #[test]
    fn server_accepts_multiple_clients() {
        let (server, events) = LinkServer::start("127.0.0.1:0", "clave").expect("start");
        let addr = format!("127.0.0.1:{}", server.addr().port());
        let (a, _) =
            LinkClient::connect(&addr, "A".into(), "Equipo A".into(), Role::Client, "clave")
                .expect("cliente A");
        let (b, _) =
            LinkClient::connect(&addr, "B".into(), "Equipo B".into(), Role::Client, "clave")
                .expect("cliente B");
        thread::sleep(Duration::from_millis(150));
        assert!(server.peer_count() >= 2);
        let connected = events
            .try_iter()
            .filter(|event| matches!(event, LinkEvent::Connected { .. }))
            .count();
        assert!(connected >= 2);
        let _ = (a, b);
    }
}
