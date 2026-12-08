#![forbid(unsafe_code)]
//! Actualizador silencioso.
//!
//! Consulta la última release del repositorio, descarga el paquete que
//! corresponde al producto (Cliente o Servidor), verifica su huella SHA256 y
//! deja un pequeño script que reemplaza los ejecutables al salir y reinicia
//! la aplicación. No muestra ventanas ni pide confirmación.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const REPO: &str = "scanby/AEGISDESK-SPEED";
const USER_AGENT: &str = "AegisDesk-Updater/0.2";

/// Tipo de instalación: decide qué asset descargar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Flavor {
    Client,
    Server,
}

impl Flavor {
    pub fn prefix(self) -> &'static str {
        match self {
            Flavor::Client => "AegisDesk-Client",
            Flavor::Server => "AegisDesk-Server",
        }
    }
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("red: {0}")]
    Network(String),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("no hay release compatible para {0}")]
    NoAsset(String),
    #[error("huella SHA256 no coincide")]
    BadChecksum,
    #[error("versión inválida: {0}")]
    Version(String),
}

/// Configuración persistida por la aplicación.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub auto_install: bool,
    /// Unixtimestamp del último chequeo.
    pub last_check: u64,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_install: true,
            last_check: 0,
        }
    }
}

impl UpdateConfig {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), UpdateError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    /// Devuelve `true` si han pasado al menos `hours` desde el último chequeo.
    pub fn due(&self, hours: u64) -> bool {
        let now = now_secs();
        self.last_check == 0 || now.saturating_sub(self.last_check) >= hours * 3600
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Versión disponible en el repositorio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub asset_url: String,
    pub asset_name: String,
    pub sha256: Option<String>,
}

fn parse_version(tag: &str) -> Result<(u64, u64, u64), UpdateError> {
    let digits = tag.trim_start_matches('v').trim();
    let parts: Vec<&str> = digits.split('.').collect();
    if parts.len() != 3 {
        return Err(UpdateError::Version(tag.into()));
    }
    let mut numbers = [0u64; 3];
    for (slot, part) in numbers.iter_mut().zip(parts) {
        *slot = part
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap_or("")
            .parse()
            .map_err(|_| UpdateError::Version(tag.into()))?;
    }
    Ok((numbers[0], numbers[1], numbers[2]))
}

/// Compara dos versiones; devuelve `true` si `remote` es más nueva.
pub fn is_newer(remote: &str, local: &str) -> bool {
    match (parse_version(remote), parse_version(local)) {
        (Ok(a), Ok(b)) => a > b,
        (Ok(_), Err(_)) => true,
        _ => false,
    }
}

fn get(url: &str) -> Result<String, UpdateError> {
    let response = ureq::get(url)
        .set("User-Agent", USER_AGENT)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    response
        .into_string()
        .map_err(|e| UpdateError::Network(e.to_string()))
}

fn get_bytes(url: &str) -> Result<Vec<u8>, UpdateError> {
    let response = ureq::get(url)
        .set("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    let mut buffer = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut buffer)
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    Ok(buffer)
}

// `read_to_end` se usa arriba; se importa aquí para claridad.
use std::io::Read;

/// Consulta la última release y selecciona el asset del producto indicado.
pub fn check(flavor: Flavor) -> Result<Option<Release>, UpdateError> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let body = get(&url)?;
    let json: serde_json::Value = serde_json::from_str(&body)?;
    let tag = json["tag_name"].as_str().unwrap_or("").trim().to_string();
    if !is_newer(&tag, env!("CARGO_PKG_VERSION")) {
        return Ok(None);
    }

    let assets = json["assets"]
        .as_array()
        .ok_or_else(|| UpdateError::NoAsset(flavor.prefix().into()))?;
    let mut sums_url = None;
    let mut target_name = None;
    let mut target_url = None;
    for asset in assets {
        let name = asset["name"].as_str().unwrap_or("").to_string();
        let download = asset["browser_download_url"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if name == "SHA256SUMS.txt" {
            sums_url = Some(download.clone());
        }
        if name.starts_with(flavor.prefix()) && name.ends_with(".zip") {
            target_name = Some(name);
            target_url = Some(download);
        }
    }

    let name = target_name.ok_or_else(|| UpdateError::NoAsset(flavor.prefix().into()))?;
    let asset_url = target_url.ok_or_else(|| UpdateError::NoAsset(name.clone()))?;

    let mut sha256 = None;
    if let Some(sums_url) = sums_url {
        if let Ok(sums) = get(&sums_url) {
            for line in sums.lines() {
                let mut fields = line.split_whitespace();
                if let (Some(hash), Some(file)) = (fields.next(), fields.next()) {
                    if file.trim_start_matches("./") == name {
                        sha256 = Some(hash.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    Ok(Some(Release {
        version: tag,
        asset_url,
        asset_name: name,
        sha256,
    }))
}

/// Descarga, verifica y programa la instalación. Devuelve la ruta del script.
pub fn stage(release: &Release, destination: &Path) -> Result<PathBuf, UpdateError> {
    let bytes = get_bytes(&release.asset_url)?;
    if let Some(expected) = &release.sha256 {
        let digest = Sha256::digest(&bytes);
        if hex::encode(digest) != *expected {
            return Err(UpdateError::BadChecksum);
        }
    }

    let temp = std::env::temp_dir().join(format!(
        "aegis-update-{}",
        release.version.trim_start_matches('v')
    ));
    fs::create_dir_all(&temp)?;
    let zip = temp.join(&release.asset_name);
    fs::write(&zip, &bytes)?;

    let script = temp.join("apply-update.ps1");
    let dest = destination.to_string_lossy().replace('\'', "''");
    let zip_path = zip.to_string_lossy().replace('\'', "''");
    let staging = temp.to_string_lossy().replace('\'', "''");
    let help = format!(
        "Start-Sleep -Milliseconds 700\n\
         $ErrorActionPreference = 'Stop'\n\
         $zip = '{zip}'\n\
         $work = '{staging}'\n\
         $target = '{dest}'\n\
         $extract = Join-Path $work 'unpacked'\n\
         if (Test-Path $extract) {{ Remove-Item $extract -Recurse -Force }}\n\
         Expand-Archive -Path $zip -DestinationPath $extract -Force\n\
         foreach ($name in @('aegis.exe','aegis-ui.exe')) {{\n\
             $source = Join-Path $extract $name\n\
             if (Test-Path $source) {{ Copy-Item $source (Join-Path $target $name) -Force }}\n\
         }}\n\
         Remove-Item $zip -Force -ErrorAction SilentlyContinue\n\
         Start-Process -FilePath (Join-Path $target 'aegis-ui.exe')\n",
        zip = zip_path,
        staging = staging,
        dest = dest,
    );
    fs::write(&script, help)?;
    Ok(script)
}

/// Ejecuta el script de actualización de forma silenciosa y no bloqueante.
pub fn install(script: &Path) -> Result<(), UpdateError> {
    let mut command = std::process::Command::new("powershell");
    command
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-WindowStyle")
        .arg("Hidden")
        .arg("-File")
        .arg(script);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("v0.1.1", "v0.1.0"));
        assert!(!is_newer("v0.1.0", "v0.1.0"));
        assert!(!is_newer("v0.0.9", "v0.1.0"));
    }

    #[test]
    fn config_roundtrip() {
        let path = std::env::temp_dir().join(format!("aegis-update-{}.json", std::process::id()));
        let config = UpdateConfig {
            enabled: true,
            auto_install: false,
            last_check: now_secs(),
        };
        config.save(&path).expect("save");
        let loaded = UpdateConfig::load(&path);
        assert!(!loaded.auto_install);
        assert!(!loaded.due(24));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn flavor_prefixes() {
        assert_eq!(Flavor::Client.prefix(), "AegisDesk-Client");
        assert_eq!(Flavor::Server.prefix(), "AegisDesk-Server");
    }
}
