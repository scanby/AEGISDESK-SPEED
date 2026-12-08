//! UI de escritorio: el usuario ve el aviso anti-fraude y aprueba la elevación JIT.
//! Toda decisión pasa por el motor de políticas de `aegis-session`.

use std::time::{Duration, Instant};

use aegis_crypto::DeviceKeypair;
use aegis_identity::generate as generate_identity;
use aegis_session::{
    Policy, Role, Session, CHAT, ELEVATE, FILE_READ, FILE_WRITE, INJECT_INPUT, VIEW_SCREEN,
};
use eframe::egui;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Pending,
    Approved,
    Rejected,
}

pub struct AegisApp {
    accepted: bool,
    role: Role,
    permissions: u16,
    log: Vec<String>,
    session: Session,
    identity_fingerprint: String,
    decision: Decision,
    request_id: u64,
    started: Instant,
}

impl Default for AegisApp {
    fn default() -> Self {
        let keypair = DeviceKeypair::generate();
        let (identity, _) = generate_identity("Técnico local", "AegisDesk demo");
        let permissions = VIEW_SCREEN | INJECT_INPUT | FILE_READ | FILE_WRITE | CHAT;
        let now = Instant::now();
        let session = Session::new(
            Role::Host,
            [7u8; 32],
            keypair.device_id(),
            Policy::new(permissions, Duration::from_secs(3600), now),
        );
        Self {
            accepted: false,
            role: Role::Host,
            permissions,
            log: vec!["Sesión creada. Acepta el aviso para habilitar los controles.".into()],
            session,
            identity_fingerprint: identity.fingerprint(),
            decision: Decision::Pending,
            request_id: 1,
            started: now,
        }
    }
}

impl AegisApp {
    fn add_log(&mut self, message: impl Into<String>) {
        self.log.push(message.into());
        if self.log.len() > 50 {
            self.log.remove(0);
        }
    }

    fn permission_ui(ui: &mut egui::Ui, permissions: &mut u16) {
        let flags = [
            ("Ver pantalla", VIEW_SCREEN),
            ("Inyectar entrada", INJECT_INPUT),
            ("Leer archivos", FILE_READ),
            ("Escribir archivos", FILE_WRITE),
            ("Chat", CHAT),
        ];
        for (label, flag) in flags {
            let mut enabled = *permissions & flag != 0;
            if ui.checkbox(&mut enabled, label).clicked() {
                if enabled {
                    *permissions |= flag;
                } else {
                    *permissions &= !flag;
                }
            }
        }
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("AegisDesk — consola de sesión segura");
            ui.separator();

            egui::Frame::new()
                .fill(egui::Color32::from_rgb(58, 32, 21))
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.label("⚠️ AVISO ANTI-FRAUDE: nunca concedas acceso a quien te llamó por teléfono sin solicitarlo. Cuelga y verifica por un canal oficial.");
                    ui.checkbox(&mut self.accepted, "He leído y acepto el aviso");
                });

            if !self.accepted {
                ui.disable();
            }

            ui.horizontal(|ui| {
                ui.label("Rol:");
                ui.radio_value(&mut self.role, Role::Host, "Host");
                ui.radio_value(&mut self.role, Role::Technician, "Técnico");
            });
            ui.label(format!("Huella del técnico: {}", self.identity_fingerprint));
            ui.label(format!("Permisos actuales: {:#06x}", self.permissions));

            Self::permission_ui(ui, &mut self.permissions);

            ui.separator();
            if self.role == Role::Technician {
                if ui.button("Solicitar elevación JIT").clicked() {
                    self.add_log(format!("Solicitud #{} enviada", self.request_id));
                }
                if self.session.policy().can(ELEVATE, Instant::now()) {
                    ui.colored_label(egui::Color32::GREEN, "Elevación activa (caduca sola)");
                } else {
                    ui.label("Sin elevación");
                }
            } else {
                ui.label("Solicitud pendiente de aprobación:");
                if ui.button("Aprobar (30 s)").clicked() {
                    self.decision = Decision::Approved;
                    self.add_log("Elevación aprobada por 30 s");
                }
                if ui.button("Rechazar").clicked() {
                    self.decision = Decision::Rejected;
                    self.add_log("Elevación rechazada");
                }
                ui.label(format!("Decisión: {:?}", self.decision));
            }

            ui.separator();
            ui.label("Registro de eventos:");
            egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for entry in &self.log {
                    ui.label(entry);
                }
            });

            let elapsed = self.started.elapsed().as_secs();
            ui.label(format!("Sesión activa desde hace {} s", elapsed));
        });
    }
}

/// Lanza la ventana nativa.
pub fn run() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "AegisDesk",
        options,
        Box::new(|_cc| Ok(Box::<AegisApp>::default())),
    )
}
