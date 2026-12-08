#![forbid(unsafe_code)]
//! Cliente WebRTC sin instalación + servidor de señalización HTTP local.
//!
//! El navegador negocia SDP/ICE por HTTP y cifra los datos del DataChannel con
//! AES-GCM (WebCrypto). El servidor solo reenvía señales: nunca ve la clave.

use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};
use thiserror::Error;

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLES: &str = include_str!("../web/styles.css");
const MANIFEST: &str = include_str!("../web/manifest.json");
const SERVICE_WORKER: &str = include_str!("../web/sw.js");

#[derive(Debug, Error)]
pub enum WebError {
    #[error("E/S: {0}")]
    Io(#[from] io::Error),
    #[error("señal malformada: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub room: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub data: String,
}

#[derive(Debug, Default)]
pub struct Signaling {
    pending: Vec<Signal>,
}

impl Signaling {
    pub fn post(&mut self, signal: Signal) {
        self.pending.push(signal);
    }

    /// Entrega y elimina los mensajes dirigidos a `peer` en `room`.
    pub fn drain_for(&mut self, room: &str, peer: &str) -> Vec<Signal> {
        let mut delivered = Vec::new();
        self.pending.retain(|signal| {
            if signal.room == room && (signal.to == peer || signal.to == "*") {
                delivered.push(signal.clone());
                false
            } else {
                true
            }
        });
        delivered
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

fn jescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Extrae un campo string de un objeto JSON simple.
pub fn json_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = body.find(&needle)? + needle.len();
    let colon = body[pos..].find(':')? + pos + 1;
    let rest = body[colon..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn query_param(path: &str, key: &str) -> Option<String> {
    let query = path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn read_request(stream: &mut TcpStream) -> io::Result<(String, String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "sin petición"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut body_len = 0usize;
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("content-length") {
                body_len = value.trim().parse().unwrap_or(0);
            }
        }
    }
    while buf.len() < header_end + body_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + body_len]).to_string();
    Ok((method, path, body))
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    stream.write_all(response.as_bytes())
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<Signaling>>) -> Result<(), WebError> {
    let (method, path, body) = read_request(&mut stream)?;

    if method == "GET" && (path == "/" || path == "/index.html") {
        return Ok(respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            INDEX,
        )?);
    }
    if method == "GET" && path == "/app.js" {
        return Ok(respond(
            &mut stream,
            "200 OK",
            "application/javascript",
            APP_JS,
        )?);
    }
    if method == "GET" && path == "/styles.css" {
        return Ok(respond(&mut stream, "200 OK", "text/css", STYLES)?);
    }
    if method == "GET" && path == "/manifest.json" {
        return Ok(respond(
            &mut stream,
            "200 OK",
            "application/manifest+json",
            MANIFEST,
        )?);
    }
    if method == "GET" && path == "/sw.js" {
        return Ok(respond(
            &mut stream,
            "200 OK",
            "application/javascript",
            SERVICE_WORKER,
        )?);
    }
    if method == "POST" && path == "/api/signal" {
        let get = |key: &str| json_field(&body, key).ok_or_else(|| WebError::Malformed(key.into()));
        let signal = Signal {
            room: get("room")?,
            from: get("from")?,
            to: get("to")?,
            kind: get("kind")?,
            data: get("data")?,
        };
        state.lock().unwrap().post(signal);
        return Ok(respond(
            &mut stream,
            "200 OK",
            "application/json",
            "{\"ok\":true}",
        )?);
    }
    if method == "GET" && path.starts_with("/api/signal") {
        let room = query_param(&path, "room").unwrap_or_default();
        let peer = query_param(&path, "from").unwrap_or_default();
        let signals = state.lock().unwrap().drain_for(&room, &peer);
        let items: Vec<String> = signals
            .iter()
            .map(|s| {
                format!(
                    "{{\"room\":\"{}\",\"from\":\"{}\",\"to\":\"{}\",\"kind\":\"{}\",\"data\":\"{}\"}}",
                    jescape(&s.room),
                    jescape(&s.from),
                    jescape(&s.to),
                    jescape(&s.kind),
                    jescape(&s.data)
                )
            })
            .collect();
        let json = format!("[{}]", items.join(","));
        return Ok(respond(&mut stream, "200 OK", "application/json", &json)?);
    }

    Ok(respond(
        &mut stream,
        "404 Not Found",
        "text/plain",
        "no encontrado",
    )?)
}

/// Servidor de señalización + cliente web. Escuchar solo en localhost o detrás de TLS.
pub fn serve(listen: &str) -> Result<(), WebError> {
    let listener = TcpListener::bind(listen)?;
    let state = Arc::new(Mutex::new(Signaling::default()));
    println!(
        "aegis web en http://{} (solo desarrollo; usar TLS en producción)",
        listen
    );
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let state = state.clone();
                thread::spawn(move || {
                    if let Err(e) = handle_client(stream, state) {
                        eprintln!("web: {}", e);
                    }
                });
            }
            Err(e) => eprintln!("accept: {}", e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_fields_with_escapes() {
        let body = r#"{"room":"s1","from":"a","to":"b","kind":"offer","data":"line1\n\"x\""}"#;
        assert_eq!(json_field(body, "room"), Some("s1".into()));
        assert_eq!(json_field(body, "kind"), Some("offer".into()));
        assert_eq!(json_field(body, "data"), Some("line1\n\"x\"".into()));
        assert_eq!(json_field(body, "missing"), None);
    }

    #[test]
    fn signaling_delivers_only_to_target() {
        let mut s = Signaling::default();
        s.post(Signal {
            room: "r".into(),
            from: "a".into(),
            to: "b".into(),
            kind: "offer".into(),
            data: "x".into(),
        });
        s.post(Signal {
            room: "r".into(),
            from: "a".into(),
            to: "*".into(),
            kind: "bye".into(),
            data: "".into(),
        });
        s.post(Signal {
            room: "other".into(),
            from: "a".into(),
            to: "b".into(),
            kind: "x".into(),
            data: "".into(),
        });

        let got = s.drain_for("r", "b");
        assert_eq!(got.len(), 2);
        assert!(s.drain_for("r", "b").is_empty());
        assert_eq!(s.pending_count(), 1);
    }

    #[test]
    fn web_assets_are_embedded() {
        assert!(INDEX.contains("anti-fraude"));
        assert!(APP_JS.contains("RTCPeerConnection"));
        assert!(STYLES.contains("body"));
        assert!(MANIFEST.contains("AegisDesk Invitado"));
        assert!(SERVICE_WORKER.contains("caches.open"));
    }
}
