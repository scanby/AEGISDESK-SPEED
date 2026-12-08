//! Panel del Servidor de soporte: agenda, solicitudes, historial y ajustes.

use aegis_link::{LinkMessage, Role};
use aegis_theme as theme;
use egui::{RichText, Ui};

use crate::{widgets, AegisApp, Page};

pub fn side_panel(ctx: &egui::Context, app: &mut AegisApp) {
    egui::SidePanel::left("server_side")
        .exact_width(206.0)
        .show(ctx, |ui| {
            ui.add_space(12.0);
            ui.label(
                RichText::new("CONSOLA DE SOPORTE")
                    .size(10.5)
                    .color(theme::amber())
                    .strong(),
            );
            ui.add_space(8.0);
            widgets::nav_button(ui, app, Page::Home, "⌂", "Inicio");
            widgets::nav_button(ui, app, Page::Contacts, "◉", "Contactos");
            widgets::nav_button(ui, app, Page::Requests, "↷", "Solicitudes");
            widgets::nav_button(ui, app, Page::Monitors, "▤", "Monitores");
            widgets::nav_button(ui, app, Page::Processes, "⚙", "Procesos");
            widgets::nav_button(ui, app, Page::Files, "⇅", "Archivos");
            widgets::nav_button(ui, app, Page::Log, "≡", "Bitácora");
            widgets::nav_button(ui, app, Page::Settings, "☰", "Ajustes");
            if app.active.is_some() {
                ui.add_space(6.0);
                widgets::nav_button(ui, app, Page::Session, "▣", "Sesión activa");
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(10.0);
            ui.label(
                RichText::new("Equipos en línea")
                    .size(11.0)
                    .color(theme::muted()),
            );
            for peer in app.peers.iter().take(8) {
                let label = if peer.name.is_empty() {
                    peer.id.clone()
                } else {
                    peer.name.clone()
                };
                ui.horizontal(|ui| {
                    ui.colored_label(theme::success(), "●");
                    ui.label(RichText::new(label).size(11.0));
                    if peer.role == Role::Support {
                        ui.label(RichText::new("técnico").size(9.0).color(theme::amber()));
                    }
                });
            }
            if app.peers.is_empty() {
                ui.label(
                    RichText::new("Ninguno conectado")
                        .size(10.5)
                        .color(theme::muted()),
                );
            }
        });
}

pub fn home(ui: &mut Ui, app: &mut AegisApp) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(4.0);
        widgets::section(ui, "Centro de soporte", "Gestiona equipos, atiende solicitudes y realiza mantenimiento.");

        ui.horizontal(|ui| {
            let width = (ui.available_width() - 24.0) / 4.0;
            ui.set_width(width);
            widgets::stat(ui, "Equipos guardados", app.desk.devices.len(), theme::amber());
            ui.set_width(width);
            widgets::stat(ui, "Accesos directos", app.desk.shortcuts().len(), theme::info());
            ui.set_width(width);
            widgets::stat(ui, "En línea", app.peers.len(), theme::success());
            ui.set_width(width);
            widgets::stat(ui, "Solicitudes", app.requests.len(), theme::amber_dark());
        });

        ui.add_space(16.0);
        widgets::section(ui, "Solicitudes pendientes", "Los clientes pueden pedir que los atiendas.");
        if app.requests.is_empty() {
            theme::card().show(ui, |ui| {
                ui.label(RichText::new("No hay solicitudes por ahora").color(theme::muted()));
            });
        } else {
            for index in 0..app.requests.len().min(4) {
                let request = app.requests[index].clone();
                theme::card().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(request.from_name).strong());
                            ui.label(RichText::new(format!("ID {}", request.from_id)).color(theme::muted()));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(egui::Button::new(RichText::new("Atender").strong()).fill(theme::amber()))
                                .clicked()
                            {
                                app.accept_request(index);
                            }
                            if ui.button("Rechazar").clicked() {
                                app.deny_request(index);
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
        }

        ui.add_space(16.0);
        widgets::section(ui, "Accesos directos", "Un clic para conectar con tus equipos habituales.");
        let shortcuts: Vec<_> = app.desk.shortcuts().into_iter().cloned().collect();
        if shortcuts.is_empty() {
            theme::card().show(ui, |ui| {
                ui.label("Aún no hay accesos directos. Marca un contacto con la estrella en la pestaña Contactos.");
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                for device in shortcuts {
                    theme::card().show(ui, |ui| {
                        ui.set_width(190.0);
                        ui.label(RichText::new(&device.name).size(14.0).color(theme::amber()).strong());
                        ui.label(RichText::new(&device.device_id).size(10.5).color(theme::muted()));
                        if ui.button("Conectar").clicked() {
                            connect_to(app, &device.device_id, &device.name);
                        }
                    });
                }
            });
        }
    });
}

fn connect_to(app: &mut AegisApp, id: &str, name: &str) {
    let request_id = app.next_request;
    app.next_request += 1;
    let _ = app.server.as_ref().map(|server| {
        server.send(LinkMessage::Request {
            request_id,
            from_id: "SERVIDOR".into(),
            from_name: app.my_name.clone(),
            to: id.to_string(),
            note: "Soporte técnico".into(),
        })
    });
    let _ = app.desk.record_connection(
        id,
        chrono::Local::now().to_rfc3339(),
        0,
        &app.my_name,
        "conexión solicitada",
    );
    app.save_desk();
    app.outgoing = Some((request_id, id.to_string()));
    app.add_log(format!("Conectando con {name} ({id})"));
}

pub fn contacts(ui: &mut Ui, app: &mut AegisApp) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Contactos y equipos guardados")
                .size(17.0)
                .color(theme::amber())
                .strong(),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Añadir equipo").clicked() {
                let id = app.new_contact_id.trim().to_string();
                let name = app.new_contact_name.trim().to_string();
                if !id.is_empty() && !name.is_empty() {
                    let device = aegis_support::Device::new(id, name);
                    if let Err(error) = app.desk.add(device) {
                        app.add_log(format!("No se pudo añadir: {error}"));
                    } else {
                        app.save_desk();
                        app.add_log("Equipo añadido a la agenda");
                    }
                    app.new_contact_id.clear();
                    app.new_contact_name.clear();
                }
            }
            ui.add(
                egui::TextEdit::singleline(&mut app.new_contact_name)
                    .hint_text("Nombre")
                    .desired_width(130.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut app.new_contact_id)
                    .hint_text("ID del equipo")
                    .desired_width(130.0),
            );
        });
    });
    ui.add_space(6.0);

    ui.horizontal(|ui| {
        ui.label("Buscar:");
        ui.add(egui::TextEdit::singleline(&mut app.contact_filter).desired_width(200.0));
    });
    ui.separator();

    let filter = app.contact_filter.to_lowercase();
    let ids: Vec<String> = app
        .desk
        .devices
        .iter()
        .filter(|d| d.name.to_lowercase().contains(&filter) || d.device_id.contains(&filter))
        .map(|d| d.device_id.clone())
        .collect();

    ui.horizontal(|ui| {
        egui::ScrollArea::vertical()
            .max_height(ui.available_height() - 10.0)
            .show(ui, |ui| {
                ui.set_width(260.0);
                for id in &ids {
                    let device = app.desk.find(id).unwrap();
                    let selected = app.selected_contact.as_deref() == Some(id.as_str());
                    let button = egui::Button::new(RichText::new(format!(
                        "{}{}\n{}",
                        if device.shortcut { "★ " } else { "   " },
                        device.name,
                        device.device_id
                    )))
                    .fill(if selected {
                        theme::surface_alt()
                    } else {
                        egui::Color32::TRANSPARENT
                    });
                    if ui.add_sized([250.0, 44.0], button).clicked() {
                        app.selected_contact = Some(id.clone());
                        app.rename_text = device.name.clone();
                    }
                }
            });

        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            if let Some(id) = app.selected_contact.clone() {
                if let Ok(device) = app.desk.find(&id).cloned() {
                    ui.label(
                        RichText::new(&device.name)
                            .size(19.0)
                            .color(theme::amber())
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!("ID: {}", device.device_id)).color(theme::muted()),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Conectar").clicked() {
                            connect_to(app, &device.device_id, &device.name);
                        }
                        let mut shortcut = device.shortcut;
                        if ui.checkbox(&mut shortcut, "★ Acceso directo").clicked() {
                            let _ = app.desk.set_shortcut(&id, shortcut);
                            app.save_desk();
                        }
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.rename_text).desired_width(180.0),
                        );
                        if ui.button("Renombrar").clicked() {
                            let _ = app.desk.rename(&id, app.rename_text.trim());
                            app.save_desk();
                        }
                    });
                    ui.add_space(12.0);

                    ui.label(
                        RichText::new("Historial de conexiones")
                            .color(theme::amber())
                            .strong(),
                    );
                    for connection in device.connections.iter().rev() {
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {} s · {}",
                                connection.when,
                                connection.technician,
                                connection.duration_seconds,
                                connection.outcome
                            ))
                            .size(11.0)
                            .color(theme::muted()),
                        );
                    }
                    ui.add_space(12.0);

                    ui.label(
                        RichText::new("Bitácora de trabajos")
                            .color(theme::amber())
                            .strong(),
                    );
                    for note in device.log.iter().rev() {
                        theme::card().show(ui, |ui| {
                            ui.label(RichText::new(&note.text).size(12.0));
                            ui.label(
                                RichText::new(format!("{} · {}", note.when, note.author))
                                    .size(10.0)
                                    .color(theme::muted()),
                            );
                        });
                        ui.add_space(3.0);
                    }
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.note_text)
                                .hint_text("Nueva nota de trabajo")
                                .desired_width(300.0),
                        );
                        if ui.button("Guardar nota").clicked() {
                            let text = app.note_text.trim().to_string();
                            if !text.is_empty() {
                                let _ = app.desk.add_note(
                                    &id,
                                    chrono::Local::now().to_rfc3339(),
                                    app.my_name.clone(),
                                    text,
                                );
                                app.save_desk();
                                app.note_text.clear();
                            }
                        }
                    });
                }
            } else {
                ui.label("Selecciona un equipo para ver su historial y bitácora.");
            }
        });
    });
}

pub fn requests(ui: &mut Ui, app: &mut AegisApp) {
    widgets::section(
        ui,
        "Solicitudes de conexión",
        "Atiende las peticiones entrantes de los clientes.",
    );
    egui::ScrollArea::vertical().show(ui, |ui| {
        if app.requests.is_empty() {
            ui.label("No hay solicitudes pendientes.");
        }
        for (index, request) in app.requests.clone().iter().enumerate() {
            theme::card().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&request.from_name).strong());
                        ui.label(
                            RichText::new(format!("ID {} · {}", request.from_id, request.note))
                                .color(theme::muted()),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Rechazar").clicked() {
                            app.deny_request(index);
                        }
                        if ui
                            .add(egui::Button::new("Aceptar y controlar").fill(theme::amber()))
                            .clicked()
                        {
                            app.accept_request(index);
                        }
                    });
                });
            });
            ui.add_space(6.0);
        }
    });
}

pub fn log(ui: &mut Ui, app: &mut AegisApp) {
    widgets::section(
        ui,
        "Bitácora general",
        "Registro de actividades del centro de soporte.",
    );
    egui::ScrollArea::vertical().show(ui, |ui| {
        for entry in app.log.iter().rev() {
            ui.label(RichText::new(entry).size(11.0).color(theme::muted()));
        }
        ui.separator();
        ui.label(
            RichText::new("Notas por equipo")
                .color(theme::amber())
                .strong(),
        );
        for device in &app.desk.devices {
            for note in &device.log {
                ui.label(RichText::new(format!("{}: {}", device.name, note.text)).size(11.0));
            }
        }
    });
}

pub fn settings(ui: &mut Ui, app: &mut AegisApp) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        widgets::section(
            ui,
            "Ajustes del servidor",
            "Configuración local y actualizaciones.",
        );
        theme::card().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Nombre del técnico:");
                ui.add(egui::TextEdit::singleline(&mut app.my_name).desired_width(220.0));
            });
            ui.horizontal(|ui| {
                ui.label("Puerto de escucha:");
                ui.add(egui::TextEdit::singleline(&mut app.config.listen).desired_width(180.0));
            });
            ui.horizontal(|ui| {
                ui.label("Enlace remoto:");
                ui.add(egui::TextEdit::singleline(&mut app.config.relay).desired_width(180.0));
            });
            ui.horizontal(|ui| {
                ui.label("Código de enlace:");
                ui.add(egui::TextEdit::singleline(&mut app.config.code).desired_width(180.0));
            });
            if ui.button("Guardar ajustes").clicked() {
                app.save_config();
                app.add_log("Ajustes guardados (se aplican al reiniciar)");
            }
        });

        ui.add_space(12.0);
        theme::card().show(ui, |ui| {
            ui.label(
                RichText::new("Actualizaciones silenciosas")
                    .color(theme::amber())
                    .strong(),
            );
            ui.checkbox(
                &mut app.config.update.enabled,
                "Comprobar actualizaciones al iniciar",
            );
            ui.checkbox(
                &mut app.config.update.auto_install,
                "Instalar automáticamente y reiniciar",
            );
            ui.label(
                RichText::new(&app.update_status)
                    .size(11.0)
                    .color(theme::muted()),
            );
            if ui.button("Buscar actualizaciones ahora").clicked() {
                app.check_updates();
            }
        });

        ui.add_space(12.0);
        theme::card().show(ui, |ui| {
            ui.label(
                RichText::new("Identidad del equipo")
                    .color(theme::amber())
                    .strong(),
            );
            ui.label(
                RichText::new(format!("ID: {}", app.my_id))
                    .size(18.0)
                    .strong(),
            );
            ui.label(
                RichText::new(format!("Huella: {}", &app.config.device_id[..16]))
                    .color(theme::muted()),
            );
        });

        if let Some(error) = &app.init_error {
            ui.add_space(10.0);
            ui.colored_label(theme::danger(), error);
        }
    });
}
