#![forbid(unsafe_code)]
//! Centro de soporte técnico: agenda de equipos, accesos directos, historial
//! de conexiones y bitácora de trabajo. Persistencia en JSON local.

pub mod system;

use std::{fs, path::Path};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SupportError {
    #[error("dispositivo no encontrado: {0}")]
    NotFound(String),
    #[error("ID duplicado: {0}")]
    Duplicate(String),
    #[error("E/S: {0}")]
    Io(String),
    #[error("JSON: {0}")]
    Json(String),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ConnectionRecord {
    pub id: String,
    pub when: String,
    pub duration_seconds: u64,
    pub technician: String,
    pub outcome: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Note {
    pub id: String,
    pub when: String,
    pub author: String,
    pub text: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Device {
    pub device_id: String,
    pub name: String,
    pub shortcut: bool,
    pub notes: String,
    pub connections: Vec<ConnectionRecord>,
    pub log: Vec<Note>,
}

impl Device {
    pub fn new(device_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            name: name.into(),
            shortcut: false,
            notes: String::new(),
            connections: Vec::new(),
            log: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct SupportDesk {
    pub devices: Vec<Device>,
}

impl SupportDesk {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, device: Device) -> Result<(), SupportError> {
        if self.devices.iter().any(|d| d.device_id == device.device_id) {
            return Err(SupportError::Duplicate(device.device_id));
        }
        self.devices.push(device);
        Ok(())
    }

    pub fn find(&self, id: &str) -> Result<&Device, SupportError> {
        self.devices
            .iter()
            .find(|d| d.device_id == id || d.name == id)
            .ok_or_else(|| SupportError::NotFound(id.into()))
    }

    pub fn find_mut(&mut self, id: &str) -> Result<&mut Device, SupportError> {
        self.devices
            .iter_mut()
            .find(|d| d.device_id == id || d.name == id)
            .ok_or_else(|| SupportError::NotFound(id.into()))
    }

    pub fn shortcuts(&self) -> Vec<&Device> {
        self.devices.iter().filter(|d| d.shortcut).collect()
    }

    pub fn rename(&mut self, id: &str, name: impl Into<String>) -> Result<(), SupportError> {
        self.find_mut(id)?.name = name.into();
        Ok(())
    }

    pub fn set_shortcut(&mut self, id: &str, value: bool) -> Result<(), SupportError> {
        self.find_mut(id)?.shortcut = value;
        Ok(())
    }

    pub fn record_connection(
        &mut self,
        id: &str,
        when: impl Into<String>,
        duration_seconds: u64,
        technician: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<(), SupportError> {
        let connection_id = format!("conn-{}", self.find(id)?.connections.len() + 1);
        self.find_mut(id)?.connections.push(ConnectionRecord {
            id: connection_id,
            when: when.into(),
            duration_seconds,
            technician: technician.into(),
            outcome: outcome.into(),
        });
        Ok(())
    }

    pub fn add_note(
        &mut self,
        id: &str,
        when: impl Into<String>,
        author: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<(), SupportError> {
        let note_id = format!("note-{}", self.find(id)?.log.len() + 1);
        self.find_mut(id)?.log.push(Note {
            id: note_id,
            when: when.into(),
            author: author.into(),
            text: text.into(),
        });
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, SupportError> {
        match fs::read_to_string(path) {
            Ok(content) => {
                serde_json::from_str(&content).map_err(|e| SupportError::Json(e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(SupportError::Io(e.to_string())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), SupportError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| SupportError::Io(e.to_string()))?;
        }
        let json =
            serde_json::to_string_pretty(self).map_err(|e| SupportError::Json(e.to_string()))?;
        fs::write(path, json).map_err(|e| SupportError::Io(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_book_lifecycle() {
        let mut desk = SupportDesk::new();
        desk.add(Device::new("id-1", "PC de María")).expect("add");
        assert!(desk.add(Device::new("id-1", "otro")).is_err());
        desk.rename("id-1", "María - Oficina").expect("rename");
        desk.set_shortcut("id-1", true).expect("shortcut");
        assert_eq!(desk.shortcuts().len(), 1);

        desk.record_connection("id-1", "2026-12-08T10:00:00Z", 600, "Ana", "resuelto")
            .expect("conn");
        desk.add_note("id-1", "2026-12-08T10:05:00Z", "Ana", "Cambié la RAM")
            .expect("note");
        let device = desk.find("id-1").expect("find");
        assert_eq!(device.name, "María - Oficina");
        assert_eq!(device.connections.len(), 1);
        assert_eq!(device.log[0].text, "Cambié la RAM");
    }

    #[test]
    fn persists_to_json() {
        let dir = std::env::temp_dir().join(format!("aegis-support-{}", std::process::id()));
        let path = dir.join("desk.json");
        let mut desk = SupportDesk::new();
        desk.add(Device::new("id-2", "Servidor")).expect("add");
        desk.save(&path).expect("save");
        let loaded = SupportDesk::load(&path).expect("load");
        assert_eq!(loaded.devices.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }
}
