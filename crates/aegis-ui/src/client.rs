//! Panel del Cliente: pedir soporte o conectarse 1 a 1 sin guardar contactos.

use aegis_theme as theme;
use egui::{RichText, Ui};

use crate::{widgets, AegisApp, Page};

pub fn side_panel(ctx: &egui::Context, app: &mut AegisApp) {
    egui::SidePanel::left("client_side")
        .exact_width(196.0)
        .show(ctx, |ui| {
            ui.add_space(12.0);
            ui.label(
                RichText::new("CLIENTE")
                    .size(11.0)
                    .color(theme::amber())
                    .strong(),
            );
            ui.add_space(8.0);
            widgets::nav_button(ui, app, Page::Home, "⌂", "Inicio");
            widgets::nav_button(ui, app, Page::Monitors, "▤", "Monitores");
            widgets::nav_button(ui, app, Page::Processes, "⚙", "Procesos");
            widgets::nav_button(ui, app, Page::Files, "⇅", "Archivos");
            widgets::nav_button(ui, app, Page::Settings, "☰", "Ajustes");
            if app.active.is_some() {
                widgets::nav_button(ui, app, Page::Session, "▣", "Sesión activa");
            }

            ui.add_space(16.0);
            ui.separator();
            ui.add_space(10.0);
            ui.label(
                RichText::new("Sin registro")
                    .size(12.0)
                    .color(theme::amber())
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "Las conexiones entre clientes no se guardan ni aparecen en la agenda.",
                )
                .size(10.5)
                .color(theme::muted()),
            );
            ui.add_space(10.0);
            ui.label(
                RichText::new("Cifrado de extremo a extremo")
                    .size(11.0)
                    .color(theme::success()),
            );
        });
}

pub fn home(ui: &mut Ui, app: &mut AegisApp) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(6.0);
        widgets::section(ui, "Bienvenido", "Elige cómo quieres conectar este equipo.");

        // Tarjeta principal: pedir soporte.
        theme::card_accent().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Pedir soporte técnico").size(20.0).color(theme::amber()).strong());
                    ui.add_space(4.0);
                    ui.label(
                        "Comparte este ID y código con la persona que te va a ayudar. \
                         Cada conexión necesita tu autorización.",
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&app.my_id).size(30.0).color(theme::text()).strong());
                        if ui.button("Copiar ID").clicked() {
                            ui.ctx().copy_text(app.my_id.clone());
                        }
                    });
                    ui.label(
                        RichText::new(format!("Código: {}", app.config.code))
                            .size(13.0)
                            .color(theme::muted()),
                    );
                });

                ui.add_space(20.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Estado").size(11.0).color(theme::muted()));
                    theme::badge(ui, "Esperando solicitudes", theme::success());
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new(format!("{}\n{}", app.config.listen, app.my_name))
                            .size(11.0)
                            .color(theme::muted()),
                    );
                });
            });
        });

        ui.add_space(16.0);

        // Tarjeta 1 a 1.
        theme::card().show(ui, |ui| {
            ui.label(RichText::new("Conectar con otro equipo").size(17.0).color(theme::amber()).strong());
            ui.label(
                RichText::new("Conexión directa 1 a 1. No se guarda contacto; se pedirá autorización en el otro equipo.")
                    .size(11.0)
                    .color(theme::muted()),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label("Dirección:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.target_address)
                        .hint_text("127.0.0.1:7071")
                        .desired_width(180.0),
                );
                ui.label("ID:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.target_id)
                        .hint_text("0123456789")
                        .desired_width(120.0),
                );
                ui.label("Código:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.peer_code)
                        .hint_text(&app.config.code)
                        .desired_width(100.0),
                );
                if ui
                    .add(egui::Button::new(RichText::new("Solicitar").strong()).fill(theme::amber()))
                    .clicked()
                {
                    app.connect_peer();
                }
            });
            if let Some((_, target)) = &app.outgoing {
                ui.add_space(6.0);
                ui.colored_label(theme::amber(), format!("Esperando autorización de {target}…"));
            }
        });

        ui.add_space(16.0);

        // Información clara sobre los dos modos.
        ui.horizontal(|ui| {
            theme::card().show(ui, |ui| {
                ui.set_width(300.0);
                ui.label(RichText::new("Modo cliente").color(theme::info()).strong());
                ui.label("• Sin límites de conexiones");
                ui.label("• Sin historial ni contactos guardados");
                ui.label("• Autorización en cada conexión");
            });
            theme::card().show(ui, |ui| {
                ui.set_width(300.0);
                ui.label(RichText::new("Con soporte profesional").color(theme::amber()).strong());
                ui.label("• El técnico guarda tu equipo como contacto");
                ui.label("• Verás un aviso cuando te controlen");
                ui.label("• Bitácora de los trabajos realizados");
            });
        });

        ui.add_space(18.0);
        widgets::section(ui, "Actividad reciente", "Solo eventos de la sesión actual.");
        theme::card().show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(170.0).show(ui, |ui| {
                for entry in app.log.iter().rev().take(40) {
                    ui.label(RichText::new(entry).size(11.0).color(theme::muted()));
                }
            });
        });
        ui.add_space(10.0);
    });
}
