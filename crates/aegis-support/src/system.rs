#![forbid(unsafe_code)]
//! Monitores de hardware y gestión de procesos del equipo soportado.

use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiskInfo {
    pub name: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SystemSnapshot {
    pub hostname: String,
    pub os: String,
    pub cpu_usage_percent: f32,
    pub total_memory_bytes: u64,
    pub used_memory_bytes: u64,
    pub disks: Vec<DiskInfo>,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Error)]
pub enum SystemError {
    #[error("proceso no encontrado: {0}")]
    ProcessNotFound(u32),
    #[error("no se pudo terminar el proceso: {0}")]
    KillFailed(u32),
}

/// Obtiene una instantánea del equipo usando `sysinfo` (multiplataforma).
pub fn snapshot() -> SystemSnapshot {
    let mut system = sysinfo::System::new_all();
    system.refresh_all();

    let hostname = sysinfo::System::host_name().unwrap_or_else(|| "desconocido".into());
    let os = sysinfo::System::long_os_version().unwrap_or_else(|| "desconocido".into());

    let disks = sysinfo::Disks::new_with_refreshed_list()
        .iter()
        .map(|disk| DiskInfo {
            name: disk.name().to_string_lossy().into_owned(),
            total_bytes: disk.total_space(),
            available_bytes: disk.available_space(),
        })
        .collect();

    let mut processes: Vec<ProcessInfo> = system
        .processes()
        .iter()
        .map(|(pid, process)| ProcessInfo {
            pid: pid.as_u32(),
            name: process.name().to_string_lossy().into_owned(),
            memory_bytes: process.memory(),
        })
        .collect();
    processes.sort_by_key(|process| std::cmp::Reverse(process.memory_bytes));

    SystemSnapshot {
        hostname,
        os,
        cpu_usage_percent: system.global_cpu_usage(),
        total_memory_bytes: system.total_memory(),
        used_memory_bytes: system.used_memory(),
        disks,
        processes,
    }
}

/// Termina un proceso por PID. Requiere permisos del SO.
pub fn terminate(pid: u32) -> Result<(), SystemError> {
    let mut system = sysinfo::System::new();
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    match system.process(sysinfo::Pid::from_u32(pid)) {
        Some(process) => {
            if process.kill() {
                Ok(())
            } else {
                Err(SystemError::KillFailed(pid))
            }
        }
        None => Err(SystemError::ProcessNotFound(pid)),
    }
}

/// Busca procesos por nombre (coincidencia parcial, sin distinción de mayúsculas).
pub fn find_processes<'a>(snapshot: &'a SystemSnapshot, query: &str) -> Vec<&'a ProcessInfo> {
    let needle = query.to_lowercase();
    snapshot
        .processes
        .iter()
        .filter(|process| process.name.to_lowercase().contains(&needle))
        .collect()
}

/// Resumen legible para la consola.
pub fn summary(snapshot: &SystemSnapshot) -> String {
    let mut disk_summary: HashMap<&str, u64> = HashMap::new();
    for disk in &snapshot.disks {
        disk_summary.insert(
            &disk.name,
            disk.total_bytes.saturating_sub(disk.available_bytes),
        );
    }
    format!(
        "{} | {} | CPU {:.1}% | RAM {}/{} MiB | {} procesos | {} discos",
        snapshot.hostname,
        snapshot.os,
        snapshot.cpu_usage_percent,
        snapshot.used_memory_bytes / 1_048_576,
        snapshot.total_memory_bytes / 1_048_576,
        snapshot.processes.len(),
        snapshot.disks.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_collects_real_data() {
        let snapshot = snapshot();
        assert!(!snapshot.hostname.is_empty());
        assert!(!snapshot.processes.is_empty());
        assert!(snapshot.total_memory_bytes > 0);
        assert!(!summary(&snapshot).is_empty());
    }

    #[test]
    fn process_search_is_case_insensitive() {
        let snapshot = snapshot();
        let query = snapshot
            .processes
            .first()
            .map(|p| p.name.clone())
            .unwrap_or_default();
        if !query.is_empty() {
            let upper = query.to_uppercase();
            assert!(!find_processes(&snapshot, &upper).is_empty());
        }
    }

    #[test]
    fn terminating_unknown_process_fails() {
        assert!(terminate(4_294_967_295).is_err());
    }
}
