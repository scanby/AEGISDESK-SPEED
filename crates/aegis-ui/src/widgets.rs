//! Componentes visuales compartidos por el Cliente y el Servidor.

use std::time::Instant;

use aegis_theme as theme;
use egui::{Align, Color32, Context, FontId, Id, Layout, RichText, Sense, Ui, Vec2};

use crate::{AegisApp, AppMode, Page};

/// Barra superior con marca, rol, ID del equipo y estado.
pub fn top_bar(ctx: &Context, app: &mut AegisApp) {
    egui::TopBottomPanel::top("aegis_top")
        .exact_height(62.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, egui::CornerRadius::same(8), theme::amber());
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "A",
                    FontId::proportional(21.0),
                    theme::carbon(),
                );

                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("AEGISDESK")
                            .size(17.0)
                            .color(theme::amber())
                            .strong(),
                    );
                    ui.label(
                        RichText::new("SPEED · soporte sin límites")
                            .size(10.0)
                            .color(theme::muted()),
                    );
                });

                ui.add_space(18.0);
                ui.separator();
                ui.add_space(8.0);

                let (badge_text, badge_color) = match app.mode {
                    AppMode::Client => ("CLIENTE", theme::info()),
                    AppMode::Support => ("SERVIDOR DE SOPORTE", theme::amber()),
                };
                theme::badge(ui, badge_text, badge_color);

                ui.add_space(12.0);
                let connected = !app.peers.is_empty() || app.active.is_some();
                let status = if connected {
                    ("● En línea", theme::success())
                } else {
                    ("● Listo", theme::muted())
                };
                ui.colored_label(status.1, status.0);

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("Mi ID: {}", app.my_id))
                            .size(14.0)
                            .color(theme::text())
                            .strong(),
                    );
                    if ui.button("Copiar ID").clicked() {
                        ui.ctx().copy_text(app.my_id.clone());
                        app.add_log("ID copiado al portapapeles");
                    }
                    ui.label(
                        RichText::new(format!("v{}", crate::VERSION))
                            .size(10.0)
                            .color(theme::muted()),
                    );
                });
            });
        });
}

/// Aviso permanente mientras el equipo está bajo control remoto.
pub fn controlled_banner(ui: &mut Ui, app: &mut AegisApp) {
    let visible = app
        .controlled_until
        .map(|until| Instant::now() < until)
        .unwrap_or(false);
    if !visible {
        return;
    }
    ui.add_space(6.0);
    egui::Frame::new()
        .fill(theme::amber())
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(Vec2::new(12.0, 8.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("● EQUIPO BAJO CONTROL REMOTO")
                        .color(theme::carbon())
                        .strong(),
                );
                ui.label(
                    RichText::new(format!("Controlado por: {}", app.controlled_by))
                        .color(theme::carbon()),
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("Finalizar sesión").strong())
                            .fill(Color32::from_rgb(40, 35, 15)),
                    )
                    .clicked()
                {
                    app.end_session();
                }
            });
        });
}

/// Diálogo de autorización para conexiones 1 a 1 (nunca se guarda contacto).
pub fn authorization_dialog(ctx: &Context, app: &mut AegisApp) {
    if app.authorization.is_none() {
        return;
    }
    let mut allowed = false;
    let mut denied = false;
    egui::Modal::new(Id::new("aegis_authorization")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.vertical(|ui| {
            ui.add_space(6.0);
            ui.label(RichText::new("Solicitud de conexión").size(20.0).color(theme::amber()).strong());
            ui.add_space(6.0);
            ui.label("Otro equipo quiere ver y controlar tu pantalla.");
            if let Some(request) = &app.authorization {
                theme::card().show(ui, |ui| {
                    ui.label(RichText::new(&request.from_name).strong());
                    ui.label(RichText::new(format!("ID: {}", request.from_id)).color(theme::muted()));
                    ui.label(RichText::new(&request.note).size(11.0).color(theme::muted()));
                });
            }
            ui.add_space(8.0);
            ui.label(
                RichText::new("Esta conexión es 1 a 1 y no se guardará como contacto. Puedes rechazarla sin consecuencias.")
                    .size(11.0)
                    .color(theme::muted()),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                allowed = ui
                    .add(egui::Button::new(RichText::new("Permitir una vez").strong()).fill(theme::amber()))
                    .clicked();
                denied = ui.button("Rechazar").clicked();
            });
        });
    });
    if allowed {
        app.authorize(true);
    } else if denied {
        app.authorize(false);
    }
}

/// Botón de navegación lateral con icono textual.
pub fn nav_button(ui: &mut Ui, app: &mut AegisApp, page: Page, icon: &str, label: &str) {
    let selected = app.page == page;
    let button = egui::Button::new(
        RichText::new(format!("{icon}   {label}")).color(if selected {
            theme::carbon()
        } else {
            theme::text()
        }),
    )
    .fill(if selected {
        theme::amber()
    } else {
        Color32::TRANSPARENT
    })
    .min_size(Vec2::new(160.0, 36.0));
    if ui.add(button).clicked() {
        app.page = page;
    }
}

/// Tarjeta de métrica simple.
pub fn stat(ui: &mut Ui, label: &str, value: impl std::fmt::Display, color: Color32) {
    theme::card().show(ui, |ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new(value.to_string())
                    .size(24.0)
                    .color(color)
                    .strong(),
            );
            ui.label(RichText::new(label).size(11.0).color(theme::muted()));
        });
    });
}

/// Encabezado de sección.
pub fn section(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(
        RichText::new(title)
            .size(17.0)
            .color(theme::text())
            .strong(),
    );
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).size(11.0).color(theme::muted()));
    }
    ui.add_space(6.0);
}
