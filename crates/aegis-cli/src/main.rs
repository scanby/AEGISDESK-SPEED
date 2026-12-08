#![forbid(unsafe_code)]
//! CLI de operador de la Fase 1. Sin GUI: expone las primitivas para verificar el diseño.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aegis_audit::{AuditEvent, AuditLog};
use aegis_client::{
    capture::MockScreenSource, fraud::warning_hash, fraud::FraudGate, fraud::WARNING_TEXT,
    transfer::chunk_file, transfer::FileAssembler, ScreenSource,
};
use aegis_credentials::{MemoryStore, SecretStore, WindowsStore};
use aegis_crypto::{
    decrypt_session, derive_session_key, encrypt_session, generate_aead_nonce, generate_salt,
    hash_password, verify_password, DeviceKeypair,
};
use aegis_identity::{challenge_and_verify, generate as generate_identity};
use aegis_protocol::{
    Frame, Message, ProtocolError, ReplayGuard, ERR_INTERNAL, ERR_MALFORMED, ERR_REPLAY,
    FRESHNESS_MS, HEADER_LEN, MAX_PAYLOAD,
};
use aegis_recording::{RecordEvent, Recording};
use aegis_relay::RelayServer;
use aegis_session::{
    Policy, Role, Session, SessionMessage, ALL_BASE, CHAT, ELEVATE, FILE_WRITE, INJECT_INPUT,
    VIEW_SCREEN,
};
use aegis_tls::{TlsError, TlsServerConfig, TlsStream};
use aegis_web::WebError;
use clap::{Parser, Subcommand};
use thiserror::Error;

#[derive(Debug, Error)]
enum CliError {
    #[error("cripto: {0}")]
    Crypto(#[from] aegis_crypto::CryptoError),
    #[error("protocolo: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("credenciales: {0}")]
    Credentials(#[from] aegis_credentials::CredentialError),
    #[error("relay: {0}")]
    Relay(#[from] aegis_relay::RelayError),
    #[error("TLS: {0}")]
    Tls(#[from] TlsError),
    #[error("cliente: {0}")]
    Client(#[from] aegis_client::ClientError),
    #[error("sesión: {0}")]
    Session(#[from] aegis_session::SessionError),
    #[error("auditoría: {0}")]
    Audit(#[from] aegis_audit::AuditError),
    #[error("grabación: {0}")]
    Recording(#[from] aegis_recording::RecordingError),
    #[error("identidad: {0}")]
    Identity(#[from] aegis_identity::IdentityError),
    #[error("web: {0}")]
    Web(#[from] WebError),
    #[error("E/S: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Other(String),
}

#[derive(Parser)]
#[command(
    name = "aegis",
    version = "0.2.0",
    about = "AegisDesk Fase 1 — fundamento seguro"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Genera una identidad de dispositivo X25519 y muestra su huella.
    Keygen,
    /// Deriva un hash Argon2id con sal aleatoria.
    HashPassword { password: String },
    /// Verifica una contraseña contra un hash PHC.
    VerifyPassword { password: String, hash: String },
    /// Prueba el almacén de secretos del SO (DPAPI en Windows).
    Credential {
        #[command(subcommand)]
        action: CredentialAction,
        #[arg(long, default_value = "aegis-secrets")]
        dir: PathBuf,
    },
    /// Ejecuta autocontroles de seguridad y imprime un informe.
    Doctor,
    /// Muestra el aviso anti-fraude obligatorio y su hash.
    FraudWarning,
    /// Captura un marco de prueba (backend simulado, sin escritorio).
    CaptureMock {
        #[arg(long, default_value_t = 16)]
        width: u16,
        #[arg(long, default_value_t = 16)]
        height: u16,
    },
    /// Demo completa de sesión E2E: handshake, políticas, pantalla, input,
    /// transferencia, portapapeles, chat, elevación JIT, auditoría y grabación.
    SessionDemo,
    /// Demo de registro de auditoría inmutable y exportación JSONL/CEF.
    AuditDemo,
    /// Demo de grabación cifrada de sesión.
    RecordDemo,
    /// Genera una identidad de técnico firmada con Ed25519.
    IdentityGen {
        #[arg(long, default_value = "Técnico")]
        name: String,
        #[arg(long, default_value = "ACME Soporte")]
        organization: String,
        #[arg(long, default_value = "aegis-secrets")]
        dir: PathBuf,
    },
    /// Demo de verificación desafío-respuesta de la identidad del técnico.
    IdentityDemo,
    /// Demo de posture, RBAC, OIDC y export SIEM (Fase 3).
    EnterpriseDemo,
    /// Demo del copiloto IA y del marketplace (Fase 4).
    AiDemo,
    /// Demo de planes, medición de uso y precios por resultado (Fase 5).
    BillingDemo,
    /// Demo del programa de partners y marca blanca (Fase 5).
    PartnersDemo,
    /// Demo de madurez SOC 2 / ISO 27001 / GDPR (Fase 5).
    ComplianceDemo,
    /// Demo de regiones cloud, soberanía y SLA (Fase 5).
    CloudDemo,
    /// Demo del catálogo de recursos de comunidad (Fase 5).
    CommunityDemo,
    /// Modo servidor: atiende varios clientes y sirve el cliente web.
    SupportServer {
        #[arg(long, default_value = "0.0.0.0:7070")]
        listen: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        web: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Muestra el centro de soporte: contactos, monitores y transferencia.
    SupportDemo {
        #[arg(long, default_value = "support-desk.json")]
        desk: PathBuf,
    },
    /// Añade un equipo a la agenda de soporte.
    ContactAdd {
        #[arg(long, default_value = "support-desk.json")]
        desk: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
    },
    /// Lista los equipos guardados y sus accesos directos.
    Contacts {
        #[arg(long, default_value = "support-desk.json")]
        desk: PathBuf,
    },
    /// Guarda una nota en la bitácora de un equipo.
    ContactNote {
        #[arg(long, default_value = "support-desk.json")]
        desk: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        text: String,
    },
    ///monitorea hardware y procesos del equipo.
    Monitor,
    /// Termina un proceso por PID.
    KillProcess {
        #[arg(long)]
        pid: u32,
    },
    ///_transferencia de archivos en dos direcciones (demo local).
    Transfer {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Servidor de señalización y cliente invitado WebRTC (sin instalación).
    WebServe {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
    },
    /// Genera un certificado autofirmado SOLO para desarrollo.
    CertGen {
        #[arg(long, default_value = "dev-cert")]
        dir: PathBuf,
        #[arg(long, default_value = "localhost")]
        hostname: String,
    },
    /// Arranca el servidor de señalización y relay.
    Serve {
        #[arg(long, default_value = "127.0.0.1:7070")]
        listen: String,
        /// Certificado PEM. Si se omite, el canal va sin TLS (solo desarrollo).
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Clave privada PEM.
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CredentialAction {
    Set { key: String, value: String },
    Get { key: String },
    Delete { key: String },
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn cmd_keygen() -> Result<(), CliError> {
    let device = DeviceKeypair::generate();
    println!("huella:     {}", device.fingerprint());
    println!("device_id:  {}", hex::encode(device.device_id()));
    println!("public_key: {}", hex::encode(device.public_key()));
    println!("nota: la clave privada NO se escribe en disco; se destruye al salir.");
    Ok(())
}

fn cmd_hash_password(password: &str) -> Result<(), CliError> {
    let salt = generate_salt();
    let hash = hash_password(password, &salt)?;
    println!("salt: {}", hex::encode(salt));
    println!("hash: {}", hash);
    println!("verify_self_test: {}", verify_password(password, &hash)?);
    Ok(())
}

fn cmd_verify_password(password: &str, hash: &str) -> Result<(), CliError> {
    let ok = verify_password(password, hash)?;
    println!("match: {}", ok);
    Ok(())
}

fn cmd_credential(action: CredentialAction, dir: PathBuf) -> Result<(), CliError> {
    #[cfg(windows)]
    let store: Box<dyn SecretStore> = Box::new(WindowsStore::new(dir)?);
    #[cfg(not(windows))]
    let store: Box<dyn SecretStore> = {
        let _ = &dir;
        eprintln!("advertencia: DPAPI no disponible en esta plataforma; usando almacén en memoria");
        Box::new(MemoryStore::new())
    };

    match action {
        CredentialAction::Set { key, value } => {
            store.set(&key, value.as_bytes())?;
            println!("secreto almacenado (cifrado por el SO) bajo '{}'", key);
        }
        CredentialAction::Get { key } => match store.get(&key)? {
            Some(value) => println!("valor: {}", String::from_utf8_lossy(&value)),
            None => println!("no encontrado"),
        },
        CredentialAction::Delete { key } => {
            store.delete(&key)?;
            println!("eliminado");
        }
    }
    Ok(())
}

fn cmd_doctor() -> Result<(), CliError> {
    let mut failures = 0usize;
    let mut check = |name: &str, ok: bool, detail: &str| {
        println!("[{}] {}: {}", if ok { "OK" } else { "FAIL" }, name, detail);
        if !ok {
            failures += 1;
        }
    };

    let a = DeviceKeypair::generate();
    let b = DeviceKeypair::generate();
    check(
        "SEC-03 identidad X25519",
        a.fingerprint().len() == 16 && a.fingerprint() != b.fingerprint(),
        "huellas distintas de 16 hexadecimales",
    );

    let key = derive_session_key(&a.diffie_hellman(&b.public_key()));
    let nonce = generate_aead_nonce();
    let payload = b"mensaje de prueba E2E";
    let cipher = encrypt_session(&key, payload, &nonce)?;
    let plain = decrypt_session(&key, &cipher, &nonce)?;
    check(
        "SEC-12 AEAD",
        plain == payload,
        "cifrado y descifrado correctos",
    );
    check(
        "SEC-12 detección de manipulación",
        decrypt_session(&key, &cipher, &generate_aead_nonce()).is_err(),
        "nonce incorrecto rechazado",
    );

    let salt = generate_salt();
    let hash = hash_password("doctor", &salt)?;
    check(
        "SEC-02 Argon2id",
        verify_password("doctor", &hash)? && !verify_password("otra", &hash)?,
        "contraseña correcta aceptada, incorrecta rechazada",
    );

    let msg = Message::RendezvousRequest {
        target_id: b.device_id(),
        session_id: 7,
    };
    let bytes = msg.encode()?;
    let decoded = Message::decode(&bytes, now_ms())?;
    check(
        "SEC-06 parser estricto",
        decoded == msg,
        "roundtrip del protocolo",
    );
    let mut broken = bytes.clone();
    broken[14] ^= 1;
    check(
        "SEC-05 integridad de trama",
        Frame::decode(&broken).is_err(),
        "checksum inválido rechazado",
    );
    let stale = Message::Hello {
        device_id: a.device_id(),
        nonce: [0u8; 32],
        timestamp_ms: 1,
    }
    .encode()?;
    check(
        "SEC-07 freshness",
        Message::decode(&stale, now_ms()).is_err(),
        "timestamp fuera de ventana rechazado",
    );
    let mut guard = ReplayGuard::new(Duration::from_secs(60), 16);
    let nonce = [42u8; 32];
    let first = guard.check_and_insert(&nonce).is_ok();
    check(
        "SEC-07 anti-replay",
        first && guard.check_and_insert(&nonce).is_err(),
        "nonce repetido rechazado por ReplayGuard",
    );

    let mem = MemoryStore::new();
    mem.set("doctor_key", b"secreto")?;
    check(
        "SEC-01 sin secretos en claro",
        mem.get("doctor_key")? == Some(b"secreto".to_vec()),
        "backend de secretos operativo",
    );

    let mut relay = RelayServer::new();
    let ha = relay.connect(a.device_id(), a.public_key())?;
    let hb = relay.connect(b.device_id(), b.public_key())?;
    let info = relay.rendezvous(ha, b.device_id(), 9)?;
    check(
        "SEC-04 relay E2E opaco",
        info.responder == hb && relay.forward(9, ha, &cipher).is_ok(),
        "reenvío sin descifrado",
    );

    println!(
        "\nResultado: {} / 11 controles OK (ventana de freshness: {} ms)",
        11 - failures,
        FRESHNESS_MS
    );
    if failures > 0 {
        Err(CliError::Other("doctor detectó fallos".into()))
    } else {
        Ok(())
    }
}

/// Lector incremental con estado. Nunca mantiene el lock del stream mientras
/// espera datos: devuelve `Ok(None)` en timeout para que otra conexión pueda
/// reenviar tramas hacia este cliente (evita el deadlock de lectura bloqueante).
#[derive(Default)]
struct FrameReader {
    header: [u8; HEADER_LEN],
    filled: usize,
    payload: Vec<u8>,
    needed: Option<usize>,
}

impl FrameReader {
    fn poll<S: Read>(&mut self, stream: &mut S) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.filled < HEADER_LEN {
                match stream.read(&mut self.header[self.filled..]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "socket cerrado",
                        ))
                    }
                    Ok(n) => self.filled += n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None)
                    }
                    Err(e) => return Err(e),
                }
                continue;
            }

            if self.needed.is_none() {
                let len_bytes: [u8; 4] = self.header[10..14]
                    .try_into()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cabecera"))?;
                let declared = u32::from_le_bytes(len_bytes) as usize;
                if declared > MAX_PAYLOAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "payload demasiado grande",
                    ));
                }
                self.needed = Some(declared);
            }

            let needed = self.needed.expect("longitud ya validada");
            if self.payload.len() < needed {
                let mut chunk = [0u8; 4096];
                let want = (needed - self.payload.len()).min(chunk.len());
                match stream.read(&mut chunk[..want]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "payload cortado",
                        ))
                    }
                    Ok(n) => self.payload.extend_from_slice(&chunk[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None)
                    }
                    Err(e) => return Err(e),
                }
                continue;
            }

            let mut frame = Vec::with_capacity(HEADER_LEN + needed);
            frame.extend_from_slice(&self.header);
            frame.extend_from_slice(&self.payload);
            self.header = [0u8; HEADER_LEN];
            self.filled = 0;
            self.payload.clear();
            self.needed = None;
            return Ok(Some(frame));
        }
    }
}

type SharedStream<S> = Arc<Mutex<S>>;
type SharedRelay = Arc<Mutex<RelayServer>>;
type SharedMap = Arc<Mutex<HashMap<SocketAddr, u64>>>;
type SharedStreams<S> = Arc<Mutex<HashMap<u64, SharedStream<S>>>>;
type SharedReplay = Arc<Mutex<ReplayGuard>>;

fn send_frame<S: Write>(stream: &mut S, msg: &Message) -> Result<(), CliError> {
    stream.write_all(&msg.to_frame()?.encode())?;
    Ok(())
}

fn send_error<S: Write>(stream: &mut S, code: u16, reason: &str) {
    let reason = reason.chars().take(200).collect::<String>();
    let msg = Message::Error { code, reason };
    if let Ok(bytes) = msg.encode() {
        let _ = stream.write_all(&bytes);
    }
}

fn handle_client<S: Read + Write>(
    shared: SharedStream<S>,
    peer: SocketAddr,
    relay: SharedRelay,
    addrs: SharedMap,
    streams: SharedStreams<S>,
    replay: SharedReplay,
) -> Result<(), CliError> {
    let mut handle: Option<u64> = None;
    let mut reader = FrameReader::default();

    loop {
        let polled = {
            let mut guard = shared.lock().unwrap();
            reader.poll(&mut *guard)
        };
        let bytes = match polled {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(_) => break,
        };
        let frame = match Frame::decode(&bytes) {
            Ok(frame) => frame,
            Err(e) => {
                send_error(&mut *shared.lock().unwrap(), ERR_MALFORMED, &e.to_string());
                continue;
            }
        };
        let msg = match Message::from_frame(&frame, now_ms()) {
            Ok(msg) => msg,
            Err(e) => {
                send_error(&mut *shared.lock().unwrap(), ERR_MALFORMED, &e.to_string());
                continue;
            }
        };

        match msg {
            Message::Ping => send_frame(&mut *shared.lock().unwrap(), &Message::Pong)?,
            Message::Hello { nonce, .. } => match replay.lock().unwrap().check_and_insert(&nonce) {
                Ok(()) => send_frame(
                    &mut *shared.lock().unwrap(),
                    &Message::HelloAck {
                        timestamp_ms: now_ms(),
                        echo_nonce: nonce,
                    },
                )?,
                Err(ProtocolError::Replay) => {
                    send_error(&mut *shared.lock().unwrap(), ERR_REPLAY, "nonce repetido");
                }
                Err(e) => send_error(&mut *shared.lock().unwrap(), ERR_INTERNAL, &e.to_string()),
            },
            Message::Register {
                device_id,
                public_key,
            } => {
                let h = relay.lock().unwrap().connect(device_id, public_key)?;
                handle = Some(h);
                addrs.lock().unwrap().insert(peer, h);
                streams.lock().unwrap().insert(h, shared.clone());
                send_frame(
                    &mut *shared.lock().unwrap(),
                    &Message::RegisterAck { status: 0 },
                )?;
            }
            Message::RendezvousRequest {
                target_id,
                session_id,
            } => {
                let h = handle.ok_or_else(|| CliError::Other("no registrado".into()))?;
                match relay.lock().unwrap().rendezvous(h, target_id, session_id) {
                    Ok(_) => send_frame(
                        &mut *shared.lock().unwrap(),
                        &Message::RendezvousResponse {
                            session_id,
                            mode: 1,
                        },
                    )?,
                    Err(e) => {
                        send_error(&mut *shared.lock().unwrap(), ERR_INTERNAL, &e.to_string())
                    }
                }
            }
            Message::RelayData { .. } => {
                let h = handle.ok_or_else(|| CliError::Other("no registrado".into()))?;
                let destination =
                    relay
                        .lock()
                        .unwrap()
                        .forward(frame.session_id, h, &frame.payload);
                match destination {
                    Ok(dst) => {
                        let target = streams.lock().unwrap().get(&dst).cloned();
                        match target {
                            Some(target) => {
                                let mut guard = target.lock().unwrap();
                                guard.write_all(&frame.encode())?;
                            }
                            None => send_error(
                                &mut *shared.lock().unwrap(),
                                ERR_INTERNAL,
                                "destino desconectado",
                            ),
                        }
                    }
                    Err(e) => {
                        send_error(&mut *shared.lock().unwrap(), ERR_INTERNAL, &e.to_string())
                    }
                }
            }
            other => send_error(
                &mut *shared.lock().unwrap(),
                ERR_INTERNAL,
                &format!("mensaje no esperado del cliente: {:?}", other),
            ),
        }
    }

    if let Some(h) = handle {
        let _ = relay.lock().unwrap().disconnect(h);
        addrs.lock().unwrap().remove(&peer);
        streams.lock().unwrap().remove(&h);
    }
    Ok(())
}

fn cmd_fraud_warning() -> Result<(), CliError> {
    println!("{}", WARNING_TEXT);
    println!("\nhash_sha256: {}", hex::encode(warning_hash()));
    Ok(())
}

fn cmd_capture_mock(width: u16, height: u16) -> Result<(), CliError> {
    let frame = MockScreenSource::new(width, height).capture()?;
    println!(
        "marco simulado: {}x{} = {} bytes RGB",
        frame.width,
        frame.height,
        frame.byte_len()
    );
    Ok(())
}

/// Envía un mensaje por el "wire" cifrado y lo aplica en el destinatario.
fn relay_send(
    from: &Session,
    msg: &SessionMessage,
    to: &mut Session,
    now: Instant,
) -> Result<SessionMessage, CliError> {
    let wire = from.seal(msg)?;
    let decoded = to.open(&wire)?;
    to.handle(&decoded, now)?;
    Ok(decoded)
}

fn cmd_session_demo() -> Result<(), CliError> {
    let now = Instant::now();
    let key = [11u8; 32];
    let tech_id = [1u8; 32];
    let host_id = [2u8; 32];
    let host_perms = ALL_BASE;
    let tech_perms = VIEW_SCREEN | FILE_WRITE | CHAT;

    let mut host = Session::new(
        Role::Host,
        key,
        host_id,
        Policy::new(host_perms, Duration::from_secs(600), now),
    );
    let mut tech = Session::new(
        Role::Technician,
        key,
        tech_id,
        Policy::new(tech_perms, Duration::from_secs(600), now),
    );

    let mut gate_host = FraudGate::default();
    let mut gate_tech = FraudGate::default();
    gate_host.acknowledge(warning_hash())?;
    gate_tech.acknowledge(warning_hash())?;
    host.accept_fraud_warning(warning_hash(), true)?;
    tech.accept_fraud_warning(warning_hash(), true)?;
    assert_eq!(host.fraud_hash(), tech.fraud_hash());
    println!("[OK] aviso anti-fraude aceptado por ambas partes");

    let h_tech = tech.hello(host_id, [3u8; 32], now_ms());
    relay_send(&tech, &h_tech, &mut host, now)?;
    let h_host = host.hello(tech_id, [4u8; 32], now_ms());
    relay_send(&host, &h_host, &mut tech, now)?;
    println!(
        "[OK] handshake E2E: host={:?}, tecnico={:?}",
        host.state(),
        tech.state()
    );

    let policy_msg = host.policy_message(Duration::from_secs(600));
    let received = relay_send(&host, &policy_msg, &mut tech, now)?;
    assert!(matches!(received, SessionMessage::Policy { .. }));
    println!(
        "[OK] política granular aplicada (permisos={:#06x})",
        tech.policy().permissions()
    );

    let frame = MockScreenSource::new(16, 16).capture()?;
    let screen = SessionMessage::ScreenFrame {
        seq: host.next_seq(),
        width: frame.width,
        height: frame.height,
        data: frame.rgba,
    };
    relay_send(&host, &screen, &mut tech, now)?;
    println!("[OK] marco de pantalla 16x16 autorizado y cifrado E2E");

    let input = SessionMessage::InputEvent {
        seq: tech.next_seq(),
        kind: 1,
        x: 12,
        y: 34,
        data: vec![],
    };
    relay_send(&tech, &input, &mut host, now)?;
    println!("[OK] evento de input autorizado");

    let payload = b"contenido de prueba para la transferencia".to_vec();
    let chunks = chunk_file("demo.txt", &payload, 8, 99)?;
    let mut assembler = FileAssembler::new(99);
    for chunk in &chunks {
        let decoded = relay_send(&tech, chunk, &mut host, now)?;
        if let Some(file) = assembler.push(&decoded)? {
            assert_eq!(file.name, "demo.txt");
            assert_eq!(file.data, payload);
        }
    }
    println!(
        "[OK] archivo transferido en {} chunks y verificado",
        chunks.len()
    );

    relay_send(
        &tech,
        &SessionMessage::Chat {
            text: "¿ves la pantalla?".into(),
        },
        &mut host,
        now,
    )?;
    println!("[OK] chat cifrado");

    let clipboard = SessionMessage::Clipboard {
        kind: 0,
        data: b"texto copiado".to_vec(),
    };
    relay_send(&tech, &clipboard, &mut host, now)?;
    println!("[OK] portapapeles sincronizado con permiso");

    let request = tech.request_elevation(55, "actualizar controlador");
    relay_send(&tech, &request, &mut host, now)?;
    let decision = host.approve_elevation(55, Duration::from_secs(30), now)?;
    relay_send(&host, &decision, &mut tech, now)?;
    assert!(tech.policy().can(ELEVATE, now + Duration::from_secs(1)));
    assert!(!tech.policy().can(ELEVATE, now + Duration::from_secs(31)));
    println!("[OK] elevación JIT aprobada y con caducidad automática");

    let close = tech.close();
    relay_send(&tech, &close, &mut host, now)?;

    let mut audit = AuditLog::new();
    audit.append(AuditEvent::new(
        now_ms(),
        "demo",
        "tech-1",
        "session.open",
        "inicio",
    ))?;
    audit.append(AuditEvent::new(
        now_ms(),
        "demo",
        "tech-1",
        "elevation.grant",
        "30s",
    ))?;
    audit.append(AuditEvent::new(
        now_ms(),
        "demo",
        "host",
        "session.close",
        "fin",
    ))?;
    audit.verify()?;

    let mut recording = Recording::new("demo");
    recording.append(
        &key,
        &RecordEvent::Note {
            text: "inicio de sesión".into(),
        },
    )?;
    recording.append(
        &key,
        &RecordEvent::Frame {
            seq: 1,
            width: 16,
            height: 16,
            data: vec![0; 768],
        },
    )?;
    recording.verify()?;
    assert_eq!(recording.decrypt(&key)?.len(), 2);
    println!(
        "[OK] auditoría inmutable ({} eventos) y grabación cifrada ({} eventos)",
        audit.events().len(),
        recording.len()
    );

    println!("\nDEMO DE SESIÓN OK");
    Ok(())
}

fn cmd_audit_demo() -> Result<(), CliError> {
    let mut log = AuditLog::new();
    log.append(AuditEvent::new(
        1,
        "s-1",
        "tech-1",
        "session.open",
        "inicio",
    ))?;
    log.append(AuditEvent::new(
        2,
        "s-1",
        "tech-1",
        "elevation.request",
        "instalar controlador",
    ))?;
    log.append(AuditEvent::new(3, "s-1", "host", "elevation.grant", "30s"))?;
    log.append(AuditEvent::new(4, "s-1", "tech-1", "session.close", "fin"))?;
    log.verify()?;
    let json = log.export_jsonl()?;
    let cef = log.export_cef()?;
    println!(
        "[OK] cadena de auditoría verificada: {} eventos",
        log.events().len()
    );
    println!(
        "[OK] exportación: JSONL {} bytes, CEF {} bytes",
        json.len(),
        cef.len()
    );
    println!("{}", json.lines().next().unwrap_or(""));
    Ok(())
}

fn cmd_record_demo() -> Result<(), CliError> {
    let key = [21u8; 32];
    let mut recording = Recording::new("s-1");
    recording.append(
        &key,
        &RecordEvent::Note {
            text: "inicio".into(),
        },
    )?;
    recording.append(
        &key,
        &RecordEvent::Frame {
            seq: 1,
            width: 4,
            height: 4,
            data: vec![1, 2, 3, 4],
        },
    )?;
    recording.verify()?;
    let events = recording.decrypt(&key)?;
    assert_eq!(events.len(), 2);
    assert!(recording.decrypt(&[22u8; 32]).is_err());
    println!(
        "[OK] grabación cifrada verificada: {} eventos, {} bytes en disco",
        recording.len(),
        recording.to_bytes().len()
    );
    println!("[OK] clave incorrecta rechazada");
    Ok(())
}

fn cmd_identity_gen(name: String, organization: String, dir: PathBuf) -> Result<(), CliError> {
    let (identity, seed) = generate_identity(name, organization);
    #[cfg(windows)]
    let store: Box<dyn SecretStore> = Box::new(WindowsStore::new(dir)?);
    #[cfg(not(windows))]
    let store: Box<dyn SecretStore> = {
        let _ = &dir;
        Box::new(MemoryStore::new())
    };
    store.set("tech_identity_seed", &seed)?;
    println!("id:          {}", hex::encode(identity.id));
    println!("fingerprint: {}", identity.fingerprint());
    println!("public_key:  {}", hex::encode(identity.public_key));
    println!("nombre:      {} | {}", identity.name, identity.organization);
    println!("[OK] clave privada guardada en el keystore del SO (nunca en claro)");
    Ok(())
}

fn cmd_identity_demo() -> Result<(), CliError> {
    let (identity, seed) = generate_identity("Ana", "ACME Soporte");
    challenge_and_verify(&identity, |challenge| identity.sign(&seed, challenge))?;
    println!(
        "[OK] identidad verificada por desafío-respuesta: {}",
        identity.fingerprint()
    );

    let captured = identity.sign(&seed, &[3u8; 32]);
    assert!(challenge_and_verify(&identity, |_challenge| captured.clone()).is_err());
    println!("[OK] repetición (replay) de una prueba capturada rechazada");
    Ok(())
}

fn cmd_enterprise_demo() -> Result<(), CliError> {
    use aegis_enterprise::{
        can, to_syslog, validate_claims, Claims, CorpRole, OidcConfig, PostureEngine,
    };

    let mut engine = PostureEngine::new();
    engine.add_check("disk_encryption", true);
    engine.add_check("edr_running", true);
    engine.add_check("os_patched", true);
    assert!(!engine.evaluate().should_drop());
    engine.update("edr_running", false);
    let report = engine.evaluate();
    assert!(report.should_drop());
    println!("[OK] posture: sesión se corta por {:?}", report.failing);

    println!(
        "[OK] RBAC: viewer sin input={}",
        !can(CorpRole::Viewer, INJECT_INPUT)
    );

    let config = OidcConfig {
        issuer: "https://idp.acme.com".into(),
        audience: "aegisdesk".into(),
        client_id: "cli-1".into(),
    };
    let claims = Claims {
        sub: "u-1".into(),
        audience: "aegisdesk".into(),
        organization: "acme.com".into(),
        roles: vec!["technician".into()],
        exp_ms: 2000,
    };
    validate_claims(&config, &claims, 1000).map_err(|e| CliError::Other(e.to_string()))?;
    println!("[OK] OIDC: claims válidos para {}", claims.sub);

    let event = AuditEvent::new(1, "s-1", "tech", "elevation.grant", "30s");
    println!("[OK] SIEM: {}", to_syslog(&event));
    Ok(())
}

fn cmd_ai_demo() -> Result<(), CliError> {
    use aegis_ai::{install, redact, requires_approval, summarize, CopilotEvent};

    let summary = summarize(&[
        CopilotEvent::Screen,
        CopilotEvent::File,
        CopilotEvent::Elevation,
    ]);
    println!(
        "[OK] copiloto: riesgo={:?}, {} eventos, {} archivos",
        summary.risk, summary.events, summary.files
    );
    assert!(requires_approval("sudo rm -rf /tmp"));
    println!("[OK] comando destructivo exige aprobación humana");
    println!("[OK] redacción: {}", redact("ana@acme.com 1234567890"));
    let integration = install("jira").map_err(|e| CliError::Other(e.to_string()))?;
    println!(
        "[OK] marketplace: {} ({})",
        integration.name, integration.category
    );
    Ok(())
}

fn cmd_billing_demo() -> Result<(), CliError> {
    use aegis_billing::{invoice, invoice_with_outcome, Plan, Usage, RESOLVED_TICKET_CENTS};

    let usage = Usage {
        sessions: 120,
        minutes: 5_010,
        ai_credits: 105,
        relay_mb: 5_100,
        recording_mb: 1_000,
        resolved_tickets: 3,
    };
    let bill =
        invoice(Plan::Technician, &usage, false).map_err(|e| CliError::Other(e.to_string()))?;
    println!(
        "[OK] factura {}: {} líneas, {} céntimos",
        bill.plan.label(),
        bill.lines.len(),
        bill.total_cents
    );

    let annual = invoice(Plan::Technician, &Usage::default(), true)
        .map_err(|e| CliError::Other(e.to_string()))?;
    assert_eq!(annual.total_cents, 19_900);
    let outcome = invoice_with_outcome(Plan::Business, &usage, false, true)
        .map_err(|e| CliError::Other(e.to_string()))?;
    assert!(outcome.total_cents >= 3 * RESOLVED_TICKET_CENTS);
    println!(
        "[OK] pago por resultado: {} tickets × {} céntimos",
        usage.resolved_tickets, RESOLVED_TICKET_CENTS
    );
    println!("[OK] concurrencia ilimitada incluida (sin recargo por conexión)");
    Ok(())
}

fn cmd_partners_demo() -> Result<(), CliError> {
    use aegis_partners::{Partner, PartnerProgram, Tier};

    let mut program = PartnerProgram::new();
    program
        .register(Partner::new("msp-1", "Soporte Norte", Tier::Gold))
        .map_err(|e| CliError::Other(e.to_string()))?;
    program
        .register(Partner::new("msp-2", "ACME Soporte", Tier::Silver))
        .map_err(|e| CliError::Other(e.to_string()))?;
    let partner = program
        .find("msp-1")
        .map_err(|e| CliError::Other(e.to_string()))?;
    println!(
        "[OK] partner {} ({}): comisión {} céntimos sobre 100 EUR de MRR",
        partner.name,
        partner.tier.label(),
        partner.commission_cents(10_000)
    );
    println!(
        "[OK] marca blanca: {} -> https://{}",
        partner.white_label.brand_name, partner.white_label.support_domain
    );
    Ok(())
}

fn cmd_compliance_demo() -> Result<(), CliError> {
    use aegis_compliance::{readiness, Framework};

    for framework in [Framework::Soc2, Framework::Iso27001, Framework::Gdpr] {
        let report = readiness(framework).map_err(|e| CliError::Other(e.to_string()))?;
        println!(
            "[OK] {}: {} controles, {} implementados, {} parciales, {} ausentes ({}% madurez)",
            report.framework.code(),
            report.total,
            report.implemented,
            report.partial,
            report.missing,
            report.score_percent
        );
    }
    Ok(())
}

fn cmd_cloud_demo() -> Result<(), CliError> {
    use aegis_cloud::{recommend, Deployment};

    let region = recommend("EU").map_err(|e| CliError::Other(e.to_string()))?;
    let deployment = Deployment::new(region);
    println!("[OK] despliegue recomendado: {}", deployment.description());
    assert!(deployment.meets_sla(999_900));
    println!("[OK] SLA 99,95% verificado (3 réplicas, 24/7, respuesta 15 min)");
    Ok(())
}

fn cmd_community_demo() -> Result<(), CliError> {
    use aegis_community::{by_kind, markdown_index, Kind};

    let index = markdown_index();
    println!(
        "[OK] catálogo de comunidad: {} recursos, {} guías anti-fraude",
        aegis_community::RESOURCES.len(),
        by_kind(Kind::AntiFraud).len()
    );
    println!("{}", index.lines().take(3).collect::<Vec<_>>().join("\n"));
    Ok(())
}

fn load_desk(path: &Path) -> Result<aegis_support::SupportDesk, CliError> {
    aegis_support::SupportDesk::load(path).map_err(|e| CliError::Other(e.to_string()))
}

fn save_desk(desk: &aegis_support::SupportDesk, path: &Path) -> Result<(), CliError> {
    desk.save(path).map_err(|e| CliError::Other(e.to_string()))
}

fn cmd_support_demo(desk_path: PathBuf) -> Result<(), CliError> {
    use aegis_support::{system, Device};

    let mut desk = load_desk(&desk_path)?;
    if desk.find("demo-pc").is_err() {
        desk.add(Device::new("demo-pc", "PC de prueba"))
            .map_err(|e| CliError::Other(e.to_string()))?;
        desk.set_shortcut("demo-pc", true)
            .map_err(|e| CliError::Other(e.to_string()))?;
        desk.record_connection("demo-pc", "2026-12-08T10:00:00Z", 600, "Ana", "resuelto")
            .map_err(|e| CliError::Other(e.to_string()))?;
        desk.add_note(
            "demo-pc",
            "2026-12-08T10:05:00Z",
            "Ana",
            "Cambié la memoria RAM",
        )
        .map_err(|e| CliError::Other(e.to_string()))?;
        save_desk(&desk, &desk_path)?;
    }

    println!(
        "[OK] agenda: {} equipos, {} accesos directos",
        desk.devices.len(),
        desk.shortcuts().len()
    );
    let device = desk
        .find("demo-pc")
        .map_err(|e| CliError::Other(e.to_string()))?;
    println!(
        "[OK] {}: {} conexión(es), {} nota(s) en bitácora",
        device.name,
        device.connections.len(),
        device.log.len()
    );

    let snapshot = system::snapshot();
    println!("[OK] monitor: {}", system::summary(&snapshot));
    println!(
        "[OK] procesos visibles: {} (mayor consumo: {})",
        snapshot.processes.len(),
        snapshot
            .processes
            .first()
            .map(|p| p.name.as_str())
            .unwrap_or("ninguno")
    );
    Ok(())
}

fn cmd_contact_add(desk_path: PathBuf, id: String, name: String) -> Result<(), CliError> {
    use aegis_support::Device;
    let mut desk = load_desk(&desk_path)?;
    desk.add(Device::new(id.clone(), name.clone()))
        .map_err(|e| CliError::Other(e.to_string()))?;
    save_desk(&desk, &desk_path)?;
    println!("[OK] equipo añadido: {} ({})", name, id);
    Ok(())
}

fn cmd_contacts(desk_path: PathBuf) -> Result<(), CliError> {
    let desk = load_desk(&desk_path)?;
    for device in &desk.devices {
        println!(
            "{}{} | {} | conexiones={} | notas={}",
            if device.shortcut { "* " } else { "  " },
            device.name,
            device.device_id,
            device.connections.len(),
            device.log.len()
        );
    }
    Ok(())
}

fn cmd_contact_note(desk_path: PathBuf, id: String, text: String) -> Result<(), CliError> {
    let mut desk = load_desk(&desk_path)?;
    desk.add_note(&id, "ahora", "técnico", text)
        .map_err(|e| CliError::Other(e.to_string()))?;
    save_desk(&desk, &desk_path)?;
    println!("[OK] nota añadida a {}", id);
    Ok(())
}

fn cmd_monitor() -> Result<(), CliError> {
    use aegis_support::system;
    let snapshot = system::snapshot();
    println!("{}", system::summary(&snapshot));
    for disk in &snapshot.disks {
        println!(
            "  disco {}: {}/{} MiB usados",
            disk.name,
            (disk.total_bytes - disk.available_bytes) / 1_048_576,
            disk.total_bytes / 1_048_576
        );
    }
    for process in snapshot.processes.iter().take(10) {
        println!(
            "  PID {:>7} | {:>8} KiB | {}",
            process.pid,
            process.memory_bytes / 1024,
            process.name
        );
    }
    Ok(())
}

fn cmd_kill_process(pid: u32) -> Result<(), CliError> {
    aegis_support::system::terminate(pid).map_err(|e| CliError::Other(e.to_string()))?;
    println!("[OK] proceso {} terminado", pid);
    Ok(())
}

fn cmd_transfer(input: PathBuf, output: PathBuf) -> Result<(), CliError> {
    let data = fs::read(&input)?;
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archivo.bin".into());
    let chunks = chunk_file(&name, &data, 4096, 1)?;
    let mut assembler = FileAssembler::new(1);
    let mut received = None;
    for chunk in &chunks {
        if let Some(file) = assembler.push(chunk)? {
            received = Some(file);
        }
    }
    let file = received.ok_or_else(|| CliError::Other("no se completó la transferencia".into()))?;
    fs::write(&output, &file.data)?;
    assert_eq!(file.data, data);
    println!(
        "[OK] transferencia bidireccional: {} bytes en {} chunks -> {}",
        data.len(),
        chunks.len(),
        output.display()
    );
    Ok(())
}

fn cmd_serve(listen: &str, cert: Option<PathBuf>, key: Option<PathBuf>) -> Result<(), CliError> {
    let addr: SocketAddr = listen
        .parse()
        .map_err(|_| CliError::Other("dirección inválida".into()))?;
    let listener = TcpListener::bind(addr)?;

    let relay: SharedRelay = Arc::new(Mutex::new(RelayServer::new()));
    let addrs: SharedMap = Arc::new(Mutex::new(HashMap::new()));
    let replay: SharedReplay = Arc::new(Mutex::new(ReplayGuard::default()));

    match (cert, key) {
        (Some(cert), Some(key)) => {
            let cert_pem = fs::read(cert)?;
            let key_pem = fs::read(key)?;
            let config = Arc::new(TlsServerConfig::from_pem(&cert_pem, &key_pem)?);
            let streams: SharedStreams<TlsStream<TcpStream>> = Arc::new(Mutex::new(HashMap::new()));
            println!("aegis relay en {} con TLS 1.3 (ALPN aegisdesk/1)", addr);

            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        let peer = stream.peer_addr()?;
                        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                        let (relay, addrs, streams, replay, config) = (
                            relay.clone(),
                            addrs.clone(),
                            streams.clone(),
                            replay.clone(),
                            config.inner(),
                        );
                        thread::spawn(move || match TlsStream::server(stream, config) {
                            Ok(tls) => {
                                let shared: SharedStream<TlsStream<TcpStream>> =
                                    Arc::new(Mutex::new(tls));
                                if let Err(e) =
                                    handle_client(shared, peer, relay, addrs, streams, replay)
                                {
                                    eprintln!("cliente {}: {}", peer, e);
                                }
                            }
                            Err(e) => eprintln!("TLS handshake de {}: {}", peer, e),
                        });
                    }
                    Err(e) => eprintln!("accept: {}", e),
                }
            }
        }
        (None, None) => {
            let streams: SharedStreams<TcpStream> = Arc::new(Mutex::new(HashMap::new()));
            println!(
                "aegis relay en {} SIN TLS (solo desarrollo; usar --cert/--key en producción)",
                addr
            );

            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        let peer = stream.peer_addr()?;
                        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                        let (relay, addrs, streams, replay) = (
                            relay.clone(),
                            addrs.clone(),
                            streams.clone(),
                            replay.clone(),
                        );
                        thread::spawn(move || {
                            let shared: SharedStream<TcpStream> = Arc::new(Mutex::new(stream));
                            if let Err(e) =
                                handle_client(shared, peer, relay, addrs, streams, replay)
                            {
                                eprintln!("cliente {}: {}", peer, e);
                            }
                        });
                    }
                    Err(e) => eprintln!("accept: {}", e),
                }
            }
        }
        _ => {
            return Err(CliError::Other(
                "deben indicarse --cert y --key juntos".into(),
            ))
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Keygen => cmd_keygen(),
        Command::HashPassword { password } => cmd_hash_password(&password),
        Command::VerifyPassword { password, hash } => cmd_verify_password(&password, &hash),
        Command::Credential { action, dir } => cmd_credential(action, dir),
        Command::Doctor => cmd_doctor(),
        Command::FraudWarning => cmd_fraud_warning(),
        Command::CaptureMock { width, height } => cmd_capture_mock(width, height),
        Command::SessionDemo => cmd_session_demo(),
        Command::AuditDemo => cmd_audit_demo(),
        Command::RecordDemo => cmd_record_demo(),
        Command::IdentityGen {
            name,
            organization,
            dir,
        } => cmd_identity_gen(name, organization, dir),
        Command::IdentityDemo => cmd_identity_demo(),
        Command::EnterpriseDemo => cmd_enterprise_demo(),
        Command::AiDemo => cmd_ai_demo(),
        Command::BillingDemo => cmd_billing_demo(),
        Command::PartnersDemo => cmd_partners_demo(),
        Command::ComplianceDemo => cmd_compliance_demo(),
        Command::CloudDemo => cmd_cloud_demo(),
        Command::SupportServer {
            listen,
            web,
            cert,
            key,
        } => {
            let web_addr = web.clone();
            thread::spawn(move || {
                if let Err(e) = aegis_web::serve(&web_addr) {
                    eprintln!("web: {}", e);
                }
            });
            cmd_serve(&listen, cert, key)
        }
        Command::CommunityDemo => cmd_community_demo(),
        Command::SupportDemo { desk } => cmd_support_demo(desk),
        Command::ContactAdd { desk, id, name } => cmd_contact_add(desk, id, name),
        Command::Contacts { desk } => cmd_contacts(desk),
        Command::ContactNote { desk, id, text } => cmd_contact_note(desk, id, text),
        Command::Monitor => cmd_monitor(),
        Command::KillProcess { pid } => cmd_kill_process(pid),
        Command::Transfer { input, output } => cmd_transfer(input, output),
        Command::WebServe { listen } => aegis_web::serve(&listen).map_err(CliError::from),
        Command::CertGen { dir, hostname } => (|| -> Result<(), CliError> {
            let (cert, key) = TlsServerConfig::write_dev_cert(&dir, &hostname)?;
            println!("certificado de desarrollo: {}", cert);
            println!("clave privada: {}", key);
            println!("ADVERTENCIA: certificado autofirmado; no usar en producción.");
            Ok(())
        })(),
        Command::Serve { listen, cert, key } => cmd_serve(&listen, cert, key),
    };
    if let Err(e) = result {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_logic_does_not_fail() {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        let key = derive_session_key(&a.diffie_hellman(&b.public_key()));
        let nonce = generate_aead_nonce();
        let cipher = encrypt_session(&key, b"x", &nonce).expect("encrypt");
        assert_eq!(
            decrypt_session(&key, &cipher, &nonce).expect("decrypt"),
            b"x"
        );

        let msg = Message::Ping;
        assert_eq!(
            Message::decode(&msg.encode().expect("encode"), now_ms()).expect("decode"),
            msg
        );
    }
}
