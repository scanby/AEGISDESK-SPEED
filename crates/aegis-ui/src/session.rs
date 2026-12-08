//! Vista de sesión activa y herramientas de soporte (monitores, procesos,
//! transferencia de archivos). Funcionan sobre el equipo remoto cuando hay
//! sesión y sobre el equipo local cuando no la hay.

use aegis_link::LinkMessage;
use aegis_theme as theme;
use egui::{RichText, Ui, Vec2};

use crate::{widgets, AegisApp, Page};

pub fn view(ui: &mut Ui, app: &mut AegisApp) {
    let Some(session) = app.active.clone() else {
        ui.label("No hay ninguna sesión activa.");
        return;
    };

    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("Sesión con {}", session.peer_name))
                .size(18.0)
                .color(theme::amber())
                .strong(),
        );
        theme::badge(
            ui,
            if session.remote { "1 a 1" } else { "Soporte" },
            theme::success(),
        );
        ui.label(
            RichText::new(format!("{} s", session.since.elapsed().as_secs())).color(theme::muted()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Finalizar sesión").clicked() {
                app.end_session();
            }
        });
    });
    ui.add_space(8.0);

    ui.horizontal(|ui| {
        let screen_width = ui.available_width() * 0.74;
        ui.set_width(screen_width);
        egui::Frame::new()
            .fill(theme::carbon())
            .stroke(egui::Stroke::new(1.0_f32, theme::surface_alt()))
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(6.0)
            .show(ui, |ui| {
                if let Some(texture) = &app.texture {
                    let max_size = ui.available_size();
                    let scale = (max_size.x / app.texture_size.x)
                        .min(max_size.y / app.texture_size.y)
                        .min(2.0);
                    let size = app.texture_size * scale;
                    let response = ui.add(egui::Image::new((texture.id(), size)));
                    if response.clicked() {
                        if let Some(position) = response.interact_pointer_pos() {
                            let local = (position - response.rect.left_top()) / size;
                            let x = (local.x * app.texture_size.x).clamp(0.0, 65535.0) as u16;
                            let y = (local.y * app.texture_size.y).clamp(0.0, 65535.0) as u16;
                            let peer = session.peer_id.clone();
                            app.send(LinkMessage::Input {
                                to: peer.clone(),
                                kind: 1,
                                x,
                                y,
                                data: Vec::new(),
                            });
                            app.send(LinkMessage::Input {
                                to: peer.clone(),
                                kind: 2,
                                x: 0,
                                y: 0,
                                data: Vec::new(),
                            });
                            app.send(LinkMessage::Input {
                                to: peer,
                                kind: 3,
                                x: 0,
                                y: 0,
                                data: Vec::new(),
                            });
                        }
                    }
                } else {
                    ui.vertical_centered(|ui| {
                        ui.add_space(80.0);
                        ui.label(
                            RichText::new("Esperando imagen del equipo remoto…")
                                .color(theme::muted()),
                        );
                        ui.add_space(10.0);
                        if ui.button("Solicitar instantánea").clicked() {
                            app.request_snapshot();
                        }
                    });
                }
            });

        ui.separator();
        ui.vertical(|ui| {
            ui.set_width(200.0);
            ui.label(RichText::new("Herramientas").color(theme::amber()).strong());
            if ui.button("▤  Monitores").clicked() {
                app.request_snapshot();
            }
            if ui.button("⚙  Procesos").clicked() {
                app.request_snapshot();
                app.page = Page::Processes;
            }
            if ui.button("⇅  Archivos").clicked() {
                app.page = Page::Files;
            }
            if ui.button("≡  Bitácora").clicked() {
                app.page = Page::Log;
            }
            ui.add_space(12.0);
            ui.separator();
            ui.label(
                RichText::new("Enviar texto")
                    .size(11.0)
                    .color(theme::muted()),
            );
            let mut text = String::new();
            ui.add(egui::TextEdit::singleline(&mut text).desired_width(180.0));
            if ui.button("Enviar").clicked() && !text.is_empty() {
                let peer = session.peer_id.clone();
                app.send(LinkMessage::Input {
                    to: peer,
                    kind: 4,
                    x: 0,
                    y: 0,
                    data: text.into_bytes(),
                });
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new("La conexión está cifrada de extremo a extremo.")
                    .size(10.0)
                    .color(theme::success()),
            );
        });
    });
}

pub fn monitors(ui: &mut Ui, app: &mut AegisApp) {
    widgets::section(ui, "Monitores de hardware", "Estado del equipo atendido.");
    ui.horizontal(|ui| {
        if ui.button("Actualizar datos").clicked() {
            app.request_snapshot();
        }
        if let Some(session) = &app.active {
            ui.label(RichText::new(format!("Equipo: {}", session.peer_name)).color(theme::muted()));
        }
    });
    ui.add_space(8.0);

    if app.snapshot.is_none() {
        app.snapshot = Some(aegis_support::system::snapshot());
    }
    let snapshot = app.snapshot.clone().unwrap();

    theme::card().show(ui, |ui| {
        ui.label(RichText::new(format!("{} · {}", snapshot.hostname, snapshot.os)).strong());
        ui.add_space(6.0);
        theme::usage_bar(
            ui,
            snapshot.cpu_usage_percent / 100.0,
            "CPU",
            theme::amber(),
        );
        let ram = if snapshot.total_memory_bytes > 0 {
            snapshot.used_memory_bytes as f32 / snapshot.total_memory_bytes as f32
        } else {
            0.0
        };
        theme::usage_bar(ui, ram, "RAM", theme::info());
        ui.label(
            RichText::new(format!(
                "{} MiB usados de {} MiB · {} procesos",
                snapshot.used_memory_bytes / 1_048_576,
                snapshot.total_memory_bytes / 1_048_576,
                snapshot.processes.len()
            ))
            .size(11.0)
            .color(theme::muted()),
        );
    });

    ui.add_space(10.0);
    theme::card().show(ui, |ui| {
        ui.label(RichText::new("Discos").color(theme::amber()).strong());
        for disk in &snapshot.disks {
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let ratio = if disk.total_bytes > 0 {
                used as f32 / disk.total_bytes as f32
            } else {
                0.0
            };
            let color = if ratio > 0.9 {
                theme::danger()
            } else {
                theme::amber_dark()
            };
            theme::usage_bar(ui, ratio, &disk.name, color);
            ui.label(
                RichText::new(format!(
                    "{} / {} GiB libres",
                    disk.available_bytes / 1_073_741_824,
                    disk.total_bytes / 1_073_741_824
                ))
                .size(10.0)
                .color(theme::muted()),
            );
        }
    });
}

pub fn processes(ui: &mut Ui, app: &mut AegisApp) {
    widgets::section(
        ui,
        "Administración de procesos",
        "Termina procesos que afecten el rendimiento.",
    );
    if app.snapshot.is_none() {
        app.snapshot = Some(aegis_support::system::snapshot());
    }
    let snapshot = app.snapshot.clone().unwrap();

    ui.horizontal(|ui| {
        ui.label("Filtrar:");
        ui.add(egui::TextEdit::singleline(&mut app.process_filter).desired_width(220.0));
        if ui.button("Actualizar").clicked() {
            app.request_snapshot();
        }
    });
    if !app.process_result.is_empty() {
        ui.colored_label(theme::success(), &app.process_result);
    }
    ui.add_space(6.0);

    let filter = app.process_filter.to_lowercase();
    let rows: Vec<_> = snapshot
        .processes
        .iter()
        .filter(|p| p.name.to_lowercase().contains(&filter))
        .take(40)
        .cloned()
        .collect();

    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("process_grid")
            .num_columns(4)
            .striped(true)
            .spacing(Vec2::new(12.0, 4.0))
            .show(ui, |ui| {
                ui.label(RichText::new("PID").color(theme::amber()).strong());
                ui.label(RichText::new("Proceso").color(theme::amber()).strong());
                ui.label(RichText::new("Memoria").color(theme::amber()).strong());
                ui.label("");
                ui.end_row();
                for process in rows {
                    ui.label(process.pid.to_string());
                    ui.label(&process.name);
                    ui.label(format!(
                        "{:.1} MiB",
                        process.memory_bytes as f64 / 1_048_576.0
                    ));
                    if ui.button("Terminar").clicked() {
                        app.terminate_process(process.pid);
                    }
                    ui.end_row();
                }
            });
    });
}

pub fn files(ui: &mut Ui, app: &mut AegisApp) {
    widgets::section(
        ui,
        "Transferencia de archivos",
        "Envía y recibe archivos en ambas direcciones.",
    );
    theme::card().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label("Archivo:");
            ui.add(
                egui::TextEdit::singleline(&mut app.file_path)
                    .hint_text("C:\\ruta\\archivo.zip")
                    .desired_width(320.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Destino:");
            ui.add(
                egui::TextEdit::singleline(&mut app.file_target)
                    .hint_text("ID del equipo")
                    .desired_width(180.0),
            );
            if ui
                .add(egui::Button::new(RichText::new("Enviar").strong()).fill(theme::amber()))
                .clicked()
            {
                app.send_file();
            }
        });
    });
    ui.add_space(12.0);
    theme::card().show(ui, |ui| {
        ui.label(
            RichText::new("Transferencias")
                .color(theme::amber())
                .strong(),
        );
        for entry in app.transfers.iter().rev() {
            ui.label(RichText::new(entry).size(11.0));
        }
        if app.transfers.is_empty() {
            ui.label(RichText::new("Sin transferencias en esta sesión.").color(theme::muted()));
        }
        ui.add_space(6.0);
        ui.label(
            RichText::new("Los archivos recibidos se guardan en Descargas\\AegisDesk.")
                .size(10.0)
                .color(theme::muted()),
        );
    });
}
