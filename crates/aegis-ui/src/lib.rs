#![forbid(unsafe_code)]
//! Interfaces gráficas de AEGISDESK SPEED.
//!
//! - **Cliente**: pedir soporte o conectarse 1 a 1 con otro equipo. Guarda
//!   ningún contacto y exige autorización en cada conexión entrante.
//! - **Servidor de soporte**: atiende muchos clientes, guarda equipos como
//!   contactos, registra conexiones y bitácora, y muestra herramientas.

mod client;
mod server;
mod session;
mod widgets;

use std::{
    collections::HashMap,
    env, fs,
    path::PathBuf,
    sync::mpsc::Receiver,
    time::{Duration, Instant},
};

#[cfg(not(windows))]
use aegis_client::{capture::MockScreenSource, input::LoggingInputSink};
#[cfg(windows)]
use aegis_client::{capture::WindowsScreenSource, input::WindowsInputSink};
use aegis_client::{CapturedFrame, InputEventData, InputSink, ScreenSource};
use aegis_link::{LinkClient, LinkError, LinkEvent, LinkMessage, LinkServer, Role};
use aegis_support::{system::SystemSnapshot, SupportDesk};
use aegis_theme as theme;
use aegis_update::{Flavor, UpdateConfig};
use egui::{ColorImage, Context, TextureHandle, Vec2};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMode {
    /// Equipo que da o recibe soporte: 1 a 1, sin registro.
    Client,
    /// Centro de soporte: muchos clientes, agenda e historial.
    Support,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Contacts,
    Requests,
    Monitors,
    Processes,
    Files,
    Log,
    Settings,
    Session,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    pub name: String,
    pub code: String,
    pub listen: String,
    pub relay: String,
    pub device_id: String,
    pub update: UpdateConfig,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            name: "Mi equipo".into(),
            code: "AEGIS-2026".into(),
            listen: "0.0.0.0:7070".into(),
            relay: "127.0.0.1:7070".into(),
            device_id: String::new(),
            update: UpdateConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub role: Role,
}

#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub request_id: u64,
    pub from_id: String,
    pub from_name: String,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub peer_id: String,
    pub peer_name: String,
    pub since: Instant,
    /// `true` cuando la sesión usa un enlace directo cliente a cliente.
    pub remote: bool,
    /// `true` si este extremo aprobó la conexión manualmente.
    pub approved_here: bool,
}

#[derive(Debug, Clone)]
pub struct IncomingFile {
    name: String,
    size: u64,
    data: Vec<u8>,
}

pub struct AegisApp {
    pub mode: AppMode,
    pub page: Page,
    pub config: UiConfig,
    pub config_path: PathBuf,
    pub my_id: String,
    pub my_name: String,
    pub peers: Vec<Peer>,
    pub desk: SupportDesk,
    pub desk_path: PathBuf,
    pub requests: Vec<PendingRequest>,
    pub authorization: Option<PendingRequest>,
    pub outgoing: Option<(u64, String)>,
    pub active: Option<ActiveSession>,
    pub controlled_by: String,
    pub controlled_until: Option<Instant>,
    pub target_address: String,
    pub target_id: String,
    pub peer_code: String,
    pub link: Option<LinkClient>,
    pub peer_link: Option<LinkClient>,
    pub server: Option<LinkServer>,
    pub events: Option<Receiver<LinkEvent>>,
    pub peer_events: Option<Receiver<LinkEvent>>,
    pub capture_rx: Option<Receiver<CapturedFrame>>,
    pub texture: Option<TextureHandle>,
    pub texture_size: Vec2,
    pub snapshot: Option<SystemSnapshot>,
    pub process_filter: String,
    pub process_result: String,
    pub contact_filter: String,
    pub new_contact_id: String,
    pub new_contact_name: String,
    pub selected_contact: Option<String>,
    pub note_text: String,
    pub rename_text: String,
    pub file_path: String,
    pub file_target: String,
    pub incoming_files: HashMap<u64, IncomingFile>,
    pub transfers: Vec<String>,
    pub log: Vec<String>,
    pub fraud_accepted: bool,
    pub update_status: String,
    pub update_available: Option<aegis_update::Release>,
    pub init_error: Option<String>,
    pub next_request: u64,
    pub last_update_check: Option<Instant>,
}

impl AegisApp {
    fn new(
        mode: AppMode,
        listen: Option<String>,
        connect: Option<String>,
        name: Option<String>,
    ) -> Self {
        let dir = app_dir();
        let _ = fs::create_dir_all(&dir);
        let config_path = dir.join(match mode {
            AppMode::Client => "client-ui.json",
            AppMode::Support => "server-ui.json",
        });
        let mut config = UiConfig::load(&config_path);
        config.listen = listen.unwrap_or_else(|| config.listen.clone());
        config.relay = connect.unwrap_or_else(|| config.relay.clone());
        if let Some(name) = name {
            config.name = name;
        }
        if config.device_id.is_empty() {
            let seed = Sha256::digest(
                format!(
                    "{}-{}-{}",
                    config.name,
                    chrono::Local::now(),
                    std::process::id()
                )
                .as_bytes(),
            );
            config.device_id = hex::encode(&seed[..32]);
        }
        if mode == AppMode::Client && config.listen == "0.0.0.0:7070" {
            config.listen = "0.0.0.0:7071".into();
            config.relay = "127.0.0.1:7071".into();
        }
        let device_bytes = hex::decode(&config.device_id).unwrap_or_else(|_| vec![7u8; 32]);
        let mut id_bytes = [7u8; 32];
        let len = id_bytes.len().min(device_bytes.len());
        id_bytes[..len].copy_from_slice(&device_bytes[..len]);
        let my_id = aegis_link::short_id(&id_bytes);
        let desk_path = dir.join("support-desk.json");
        let desk = SupportDesk::load(&desk_path).unwrap_or_default();

        let mut app = Self {
            mode,
            page: Page::Home,
            config,
            config_path,
            my_id,
            my_name: String::new(),
            peers: Vec::new(),
            desk,
            desk_path,
            requests: Vec::new(),
            authorization: None,
            outgoing: None,
            active: None,
            controlled_by: String::new(),
            controlled_until: None,
            target_address: String::new(),
            target_id: String::new(),
            peer_code: String::new(),
            link: None,
            peer_link: None,
            server: None,
            events: None,
            peer_events: None,
            capture_rx: None,
            texture: None,
            texture_size: Vec2::new(480.0, 300.0),
            snapshot: None,
            process_filter: String::new(),
            process_result: String::new(),
            contact_filter: String::new(),
            new_contact_id: String::new(),
            new_contact_name: String::new(),
            selected_contact: None,
            note_text: String::new(),
            rename_text: String::new(),
            file_path: String::new(),
            file_target: String::new(),
            incoming_files: HashMap::new(),
            transfers: Vec::new(),
            log: Vec::new(),
            fraud_accepted: false,
            update_status: "Actualizaciones activadas".into(),
            update_available: None,
            init_error: None,
            next_request: 1,
            last_update_check: None,
        };
        app.my_name = app.config.name.clone();
        app.file_target = "SERVIDOR".into();
        app.start_network();
        app.save_config();
        app.add_log(match mode {
            AppMode::Client => "Cliente listo. Sin registro de conexiones 1 a 1.".to_string(),
            AppMode::Support => "Servidor de soporte iniciado.".to_string(),
        });
        app
    }

    fn start_network(&mut self) {
        let listen = self.config.listen.clone();
        let code = self.config.code.clone();
        match LinkServer::start(&listen, &code) {
            Ok((server, events)) => {
                self.add_log(format!("Escuchando en {}", server.addr()));
                self.server = Some(server);
                self.events = Some(events);
            }
            Err(error) => {
                self.init_error = Some(format!("No se pudo abrir el puerto: {error}"));
                self.add_log(self.init_error.clone().unwrap());
                return;
            }
        }

        let relay = self.config.relay.clone();
        let own_id = match self.mode {
            AppMode::Support => "SERVIDOR".to_string(),
            AppMode::Client => self.my_id.clone(),
        };
        let role = match self.mode {
            AppMode::Support => Role::Support,
            AppMode::Client => Role::Client,
        };
        match LinkClient::connect(&relay, own_id, self.my_name.clone(), role, &code) {
            Ok((link, events)) => {
                self.link = Some(link);
                self.events = Some(events);
            }
            Err(error) => self.add_log(format!("Enlace local: {error}")),
        }
    }

    /// Abre un enlace directo a otro equipo para conexión 1 a 1.
    pub fn connect_peer(&mut self) {
        if self.mode != AppMode::Client {
            return;
        }
        let address = self.target_address.trim();
        let target = self.target_id.trim();
        if address.is_empty() || target.is_empty() {
            self.add_log("Escribe la dirección y el ID del otro equipo.");
            return;
        }
        let code = if self.peer_code.trim().is_empty() {
            self.config.code.clone()
        } else {
            self.peer_code.trim().to_string()
        };
        match LinkClient::connect(
            address,
            self.my_id.clone(),
            self.my_name.clone(),
            Role::Client,
            &code,
        ) {
            Ok((link, events)) => {
                self.peer_link = Some(link);
                self.peer_events = Some(events);
                let request_id = self.next_request;
                self.next_request += 1;
                self.outgoing = Some((request_id, target.to_string()));
                self.send_to_peer(LinkMessage::Request {
                    request_id,
                    from_id: self.my_id.clone(),
                    from_name: self.my_name.clone(),
                    to: target.to_string(),
                    note: "Conexión 1 a 1 (sin registro)".into(),
                });
                self.add_log(format!(
                    "Solicitud enviada a {target}; esperando autorización."
                ));
            }
            Err(error) => self.add_log(format!("No se pudo conectar: {error}")),
        }
    }

    /// Envía un mensaje por el enlace activo de la sesión.
    pub fn send(&self, message: LinkMessage) {
        if self.active.as_ref().map(|s| s.remote).unwrap_or(false) {
            self.send_to_peer(message);
        } else if let Some(server) = &self.server {
            let _ = server.send(message);
        } else if let Some(link) = &self.link {
            let _ = link.send(message);
        }
    }

    pub fn send_to_peer(&self, message: LinkMessage) {
        if let Some(link) = &self.peer_link {
            let _ = link.send(message);
        }
    }

    pub fn add_log(&mut self, message: impl Into<String>) {
        self.log.push(format!(
            "{} · {}",
            chrono::Local::now().format("%H:%M:%S"),
            message.into()
        ));
        if self.log.len() > 120 {
            self.log.remove(0);
        }
    }

    pub fn save_config(&mut self) {
        self.config.name = self.my_name.clone();
        let _ = self.config.save(&self.config_path);
    }

    pub fn save_desk(&mut self) {
        let _ = self.desk.save(&self.desk_path);
    }

    fn drain_events(&mut self, ctx: &Context) {
        let mut batch = Vec::new();
        if let Some(rx) = &self.events {
            for event in rx.try_iter() {
                batch.push(event);
            }
        }
        if let Some(rx) = &self.peer_events {
            for event in rx.try_iter() {
                batch.push(event);
            }
        }
        for event in batch {
            match event {
                LinkEvent::Connected { id, name, role } => {
                    if !self.peers.iter().any(|peer| peer.id == id) {
                        self.peers.push(Peer { id, name, role });
                    }
                }
                LinkEvent::Disconnected { id } => {
                    self.peers.retain(|peer| peer.id != id);
                }
                LinkEvent::Request {
                    request_id,
                    from_id,
                    from_name,
                    note,
                } => {
                    let request = PendingRequest {
                        request_id,
                        from_id: from_id.clone(),
                        from_name: from_name.clone(),
                        note,
                    };
                    self.add_log(format!("Solicitud de {from_name} ({from_id})"));
                    match self.mode {
                        AppMode::Support => self.requests.push(request),
                        AppMode::Client => self.authorization = Some(request),
                    }
                }
                LinkEvent::Accepted { request_id } => {
                    if let Some((_, peer_id)) = self.outgoing.take() {
                        self.active = Some(ActiveSession {
                            peer_id: peer_id.clone(),
                            peer_name: peer_id,
                            since: Instant::now(),
                            remote: true,
                            approved_here: false,
                        });
                        self.page = Page::Session;
                        self.start_capture();
                    }
                    self.add_log(format!("Solicitud #{request_id} aceptada"));
                }
                LinkEvent::Denied { request_id } => {
                    self.outgoing = None;
                    self.add_log(format!("Solicitud #{request_id} rechazada"));
                }
                LinkEvent::Notify { text } => {
                    self.controlled_by = text;
                    self.controlled_until = Some(Instant::now() + Duration::from_secs(20));
                    self.add_log("Aviso: este equipo está siendo controlado");
                }
                LinkEvent::Frame {
                    from_id,
                    width,
                    height,
                    rgba,
                } => {
                    self.update_screen(ctx, width, height, &rgba);
                    self.controlled_by = from_id;
                    self.controlled_until = Some(Instant::now() + Duration::from_secs(5));
                }
                LinkEvent::Input { kind, x, y, data } => {
                    self.apply_input(kind, x, y, &data);
                }
                LinkEvent::FileStart {
                    from_id: _,
                    transfer_id,
                    name,
                    size,
                } => {
                    self.incoming_files.insert(
                        transfer_id,
                        IncomingFile {
                            name,
                            size,
                            data: Vec::new(),
                        },
                    );
                }
                LinkEvent::FileChunk {
                    transfer_id,
                    offset,
                    data,
                } => {
                    if let Some(file) = self.incoming_files.get_mut(&transfer_id) {
                        let start = offset as usize;
                        if file.data.len() < start {
                            file.data.resize(start, 0);
                        }
                        let end = start + data.len();
                        if file.data.len() < end {
                            file.data.resize(end, 0);
                        }
                        file.data[start..end].copy_from_slice(&data);
                    }
                }
                LinkEvent::FileEnd { transfer_id } => {
                    if let Some(file) = self.incoming_files.remove(&transfer_id) {
                        let downloads = downloads_dir();
                        let _ = fs::create_dir_all(&downloads);
                        let path = downloads.join(&file.name);
                        match fs::write(&path, &file.data) {
                            Ok(_) => {
                                self.add_log(format!(
                                    "Archivo recibido: {} ({} bytes)",
                                    path.display(),
                                    file.size
                                ));
                                self.transfers.push(format!("Recibido: {}", file.name));
                            }
                            Err(error) => {
                                self.add_log(format!("Error al guardar archivo: {error}"))
                            }
                        }
                    }
                }
                LinkEvent::SnapshotRequest { from_id } => {
                    let snapshot = aegis_support::system::snapshot();
                    if let Ok(json) = serde_json::to_string(&snapshot) {
                        self.send(LinkMessage::Snapshot {
                            from_id: self.my_id.clone(),
                            to: from_id,
                            json,
                        });
                    }
                }
                LinkEvent::Snapshot { json } => {
                    if let Ok(snapshot) = serde_json::from_str::<SystemSnapshot>(&json) {
                        self.snapshot = Some(snapshot);
                    }
                }
                LinkEvent::KillProcess { from_id, pid } => {
                    let result = aegis_support::system::terminate(pid);
                    let (ok, message) = match result {
                        Ok(_) => (true, format!("Proceso {pid} terminado")),
                        Err(error) => (false, error.to_string()),
                    };
                    self.add_log(&message);
                    self.send(LinkMessage::ProcessResult {
                        from_id: self.my_id.clone(),
                        to: from_id,
                        ok,
                        message,
                    });
                }
                LinkEvent::ProcessResult { ok, message } => {
                    self.process_result =
                        format!("{}: {}", if ok { "OK" } else { "Error" }, message);
                    self.add_log(format!("Proceso remoto: {message}"));
                }
                LinkEvent::Error(error) => self.add_log(format!("Enlace: {error}")),
            }
        }

        // Envía hasta tres fotogramas por repintado para no saturar la red.
        let frames: Vec<CapturedFrame> = self
            .capture_rx
            .as_ref()
            .map(|rx| rx.try_iter().take(3).collect())
            .unwrap_or_default();
        if let Some(session) = &self.active {
            let peer = session.peer_id.clone();
            for frame in frames {
                self.send(LinkMessage::Frame {
                    to: peer.clone(),
                    width: frame.width,
                    height: frame.height,
                    rgba: frame.rgba,
                });
            }
        }
    }

    fn update_screen(&mut self, ctx: &Context, width: u16, height: u16, rgba: &[u8]) {
        let width = width as usize;
        let height = height as usize;
        if width == 0 || height == 0 || rgba.len() < width * height * 3 {
            return;
        }
        let mut pixels = Vec::with_capacity(width * height);
        for rgb in rgba.chunks_exact(3) {
            pixels.push(egui::Color32::from_rgb(rgb[0], rgb[1], rgb[2]));
        }
        let image = ColorImage {
            size: [width, height],
            pixels,
        };
        self.texture = Some(ctx.load_texture("remote-screen", image, egui::TextureOptions::LINEAR));
        self.texture_size = Vec2::new(width as f32, height as f32);
    }

    /// Inicia la captura del escritorio local para enviarla al otro extremo.
    /// Solo el equipo controlado captura; la consola del técnico no.
    pub fn start_capture(&mut self) {
        if self.mode != AppMode::Client || self.capture_rx.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel::<CapturedFrame>();
        std::thread::Builder::new()
            .name("aegis-screen-capture".into())
            .spawn(move || {
                #[cfg(windows)]
                let mut source = WindowsScreenSource;
                #[cfg(not(windows))]
                let mut source = MockScreenSource::new(960, 540);
                loop {
                    if let Ok(frame) = source.capture() {
                        let step = if frame.width > 960 {
                            (frame.width / 960) as usize
                        } else {
                            1
                        };
                        let width = frame.width as usize / step;
                        let height = frame.height as usize / step;
                        let mut rgba = Vec::with_capacity(width * height * 3);
                        for y in (0..frame.height as usize).step_by(step) {
                            for x in (0..frame.width as usize).step_by(step) {
                                let index = (y * frame.width as usize + x) * 3;
                                if index + 2 < frame.rgba.len() {
                                    rgba.extend_from_slice(&frame.rgba[index..index + 3]);
                                }
                            }
                        }
                        if tx
                            .send(CapturedFrame {
                                width: width as u16,
                                height: height as u16,
                                rgba,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(140));
                }
            })
            .expect("hilo de captura");
        self.capture_rx = Some(rx);
        self.add_log("Captura de pantalla iniciada");
    }

    pub fn stop_capture(&mut self) {
        self.capture_rx = None;
    }

    /// Aplica en el equipo local los eventos de teclado/ratón del técnico.
    fn apply_input(&mut self, kind: u8, x: u16, y: u16, data: &[u8]) {
        if self.mode != AppMode::Client || self.active.is_none() {
            return;
        }
        #[cfg(windows)]
        let mut sink = WindowsInputSink;
        #[cfg(not(windows))]
        let mut sink = LoggingInputSink::default();

        let events: Vec<InputEventData> = match kind {
            1 => vec![InputEventData {
                kind: 1,
                x,
                y,
                data: Vec::new(),
            }],
            2 => vec![InputEventData {
                kind: 2,
                x: 0,
                y: 0,
                data: Vec::new(),
            }],
            3 => vec![InputEventData {
                kind: 3,
                x: 0,
                y: 0,
                data: Vec::new(),
            }],
            4 => data
                .iter()
                .filter_map(|byte| {
                    let upper = byte.to_ascii_uppercase();
                    let vk = if upper.is_ascii_alphanumeric() || upper == b' ' {
                        upper
                    } else if *byte == b'\n' || *byte == b'\r' {
                        0x0D
                    } else {
                        return None;
                    };
                    Some(InputEventData {
                        kind: 4,
                        x: 0,
                        y: 0,
                        data: vec![vk],
                    })
                })
                .collect(),
            _ => Vec::new(),
        };
        for event in &events {
            let _ = sink.send(event);
        }
        if kind == 4 {
            for event in &events {
                let _ = sink.send(&InputEventData {
                    kind: 5,
                    x: 0,
                    y: 0,
                    data: event.data.clone(),
                });
            }
        }
    }

    pub fn request_snapshot(&mut self) {
        if let Some(session) = &self.active {
            let to = session.peer_id.clone();
            self.send(LinkMessage::SnapshotRequest {
                from_id: self.my_id.clone(),
                to,
            });
            self.page = Page::Monitors;
        } else {
            self.snapshot = Some(aegis_support::system::snapshot());
            self.page = Page::Monitors;
        }
    }

    pub fn terminate_process(&mut self, pid: u32) {
        if let Some(session) = &self.active {
            let to = session.peer_id.clone();
            self.send(LinkMessage::KillProcess {
                from_id: self.my_id.clone(),
                to,
                pid,
            });
            self.process_result = format!("Orden enviada para terminar {pid}");
        } else {
            match aegis_support::system::terminate(pid) {
                Ok(_) => self.process_result = format!("Proceso {pid} terminado"),
                Err(error) => self.process_result = error.to_string(),
            }
        }
    }

    pub fn send_file(&mut self) {
        let path = PathBuf::from(self.file_path.trim());
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(error) => {
                self.add_log(format!("No se pudo leer el archivo: {error}"));
                return;
            }
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archivo.bin".into());
        if name.contains('/') || name.contains('\\') || name.is_empty() {
            self.add_log("Nombre de archivo no válido");
            return;
        }
        let to = if self.file_target.trim().is_empty() {
            self.active
                .as_ref()
                .map(|s| s.peer_id.clone())
                .unwrap_or_else(|| "SERVIDOR".into())
        } else {
            self.file_target.trim().to_string()
        };
        let transfer_id = self.next_request;
        self.next_request += 1;
        self.send(LinkMessage::FileStart {
            to: to.clone(),
            transfer_id,
            name: name.clone(),
            size: data.len() as u64,
        });
        for (index, chunk) in data.chunks(16 * 1024).enumerate() {
            self.send(LinkMessage::FileChunk {
                to: to.clone(),
                transfer_id,
                offset: (index * 16 * 1024) as u64,
                data: chunk.to_vec(),
            });
        }
        self.send(LinkMessage::FileEnd { to, transfer_id });
        self.transfers
            .push(format!("Enviado: {name} ({} bytes)", data.len()));
        self.add_log(format!("Archivo enviado: {name}"));
    }

    pub fn accept_request(&mut self, index: usize) {
        if let Some(request) = self.requests.get(index).cloned() {
            self.send(LinkMessage::Accept {
                request_id: request.request_id,
                from_id: self.my_id.clone(),
                to: request.from_id.clone(),
            });
            self.send(LinkMessage::Notify {
                to: request.from_id.clone(),
                text: format!("Controlado por {}", self.my_name),
            });
            self.active = Some(ActiveSession {
                peer_id: request.from_id.clone(),
                peer_name: request.from_name.clone(),
                since: Instant::now(),
                remote: false,
                approved_here: true,
            });
            self.page = Page::Session;
            self.start_capture();
            self.requests.remove(index);
            self.add_log(format!("Sesión iniciada con {}", request.from_name));
        }
    }

    pub fn deny_request(&mut self, index: usize) {
        if let Some(request) = self.requests.get(index).cloned() {
            self.send(LinkMessage::Deny {
                request_id: request.request_id,
                from_id: self.my_id.clone(),
                to: request.from_id.clone(),
            });
            self.requests.remove(index);
            self.add_log(format!("Solicitud de {} rechazada", request.from_name));
        }
    }

    pub fn authorize(&mut self, allowed: bool) {
        if let Some(request) = self.authorization.take() {
            let message = if allowed {
                LinkMessage::Accept {
                    request_id: request.request_id,
                    from_id: self.my_id.clone(),
                    to: request.from_id.clone(),
                }
            } else {
                LinkMessage::Deny {
                    request_id: request.request_id,
                    from_id: self.my_id.clone(),
                    to: request.from_id.clone(),
                }
            };
            self.send_to_peer(message);
            if allowed {
                self.active = Some(ActiveSession {
                    peer_id: request.from_id.clone(),
                    peer_name: request.from_name.clone(),
                    since: Instant::now(),
                    remote: true,
                    approved_here: true,
                });
                self.page = Page::Session;
                self.start_capture();
            }
            self.add_log(format!(
                "Autorización {} a {}",
                if allowed { "concedida" } else { "rechazada" },
                request.from_name
            ));
        }
    }

    pub fn end_session(&mut self) {
        if let Some(session) = self.active.take() {
            let to = session.peer_id.clone();
            self.send(LinkMessage::Notify {
                to,
                text: "La sesión de soporte ha finalizado".into(),
            });
            self.add_log("Sesión finalizada");
        }
        self.controlled_until = None;
        self.stop_capture();
        self.page = Page::Home;
    }

    pub fn check_updates(&mut self) {
        let flavor = match self.mode {
            AppMode::Client => Flavor::Client,
            AppMode::Support => Flavor::Server,
        };
        self.update_status = "Buscando actualizaciones…".into();
        match aegis_update::check(flavor) {
            Ok(Some(release)) => {
                self.update_status = format!("Versión {} disponible", release.version);
                let destination = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(PathBuf::from))
                    .unwrap_or_else(app_dir);
                match aegis_update::stage(&release, &destination) {
                    Ok(script) => {
                        if self.config.update.auto_install {
                            if let Err(error) = aegis_update::install(&script) {
                                self.update_status = format!("No se pudo actualizar: {error}");
                            } else {
                                self.update_status = "Actualización instalada al salir".into();
                            }
                        } else {
                            self.update_status =
                                "Actualización descargada; instalar desde Ajustes".into();
                        }
                        self.update_available = Some(release);
                    }
                    Err(error) => self.update_status = format!("Error de descarga: {error}"),
                }
            }
            Ok(None) => self.update_status = "Estás al día (v%s)".replace("%s", VERSION),
            Err(error) => self.update_status = format!("Sin comprobación: {error}"),
        }
        self.config.update.last_check = chrono::Local::now().timestamp() as u64;
        self.last_update_check = Some(Instant::now());
        self.save_config();
    }
}

impl UiConfig {
    fn load(path: &PathBuf) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &PathBuf) -> Result<(), aegis_update::UpdateError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(aegis_update::UpdateError::Io)?;
        }
        fs::write(
            path,
            serde_json::to_string_pretty(self).map_err(aegis_update::UpdateError::Json)?,
        )
        .map_err(aegis_update::UpdateError::Io)
    }
}

fn app_dir() -> PathBuf {
    env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("AegisDesk")
}

fn downloads_dir() -> PathBuf {
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    home.join("Downloads").join("AegisDesk")
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if !self.fraud_accepted {
            theme::install(ctx);
        }
        self.drain_events(ctx);

        if self.config.update.enabled
            && self.last_update_check.is_none()
            && self.config.update.due(6)
        {
            self.update_status = "Comprobando actualizaciones…".into();
            self.check_updates();
        }

        let idle = if self.active.is_some() {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(150)
        };
        ctx.request_repaint_after(idle);

        widgets::top_bar(ctx, self);
        match self.mode {
            AppMode::Client => client::side_panel(ctx, self),
            AppMode::Support => server::side_panel(ctx, self),
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            match self.page {
                Page::Home => match self.mode {
                    AppMode::Client => client::home(ui, self),
                    AppMode::Support => server::home(ui, self),
                },
                Page::Contacts if self.mode == AppMode::Support => server::contacts(ui, self),
                Page::Requests if self.mode == AppMode::Support => server::requests(ui, self),
                Page::Log if self.mode == AppMode::Support => server::log(ui, self),
                Page::Settings => server::settings(ui, self),
                Page::Monitors => session::monitors(ui, self),
                Page::Processes => session::processes(ui, self),
                Page::Files => session::files(ui, self),
                Page::Session => session::view(ui, self),
                _ => client::home(ui, self),
            }
            widgets::controlled_banner(ui, self);
            widgets::authorization_dialog(ctx, self);
        });
    }
}

/// Lanza la ventana nativa correspondiente al rol seleccionado.
pub fn run() -> Result<(), eframe::Error> {
    let args: Vec<String> = env::args().skip(1).collect();
    let value = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let mode = if args.iter().any(|a| a == "--server" || a == "server") {
        AppMode::Support
    } else {
        AppMode::Client
    };
    let listen = value("--listen");
    let connect = value("--connect");
    let name = value("--name");

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(match mode {
                AppMode::Client => "AEGISDESK SPEED · Cliente",
                AppMode::Support => "AEGISDESK SPEED · Servidor de soporte",
            })
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        match mode {
            AppMode::Client => "AegisDesk Client",
            AppMode::Support => "AegisDesk Server",
        },
        options,
        Box::new(move |_cc| {
            Ok(Box::new(AegisApp::new(
                mode,
                listen.clone(),
                connect.clone(),
                name.clone(),
            )))
        }),
    )
}

/// Errores de enlace para mostrar en la interfaz.
pub fn link_error_text(error: &LinkError) -> String {
    error.to_string()
}
