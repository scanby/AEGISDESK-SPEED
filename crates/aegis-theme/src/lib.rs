#![forbid(unsafe_code)]
//! Sistema de diseño de AEGISDESK SPEED.
//!
//! Paleta amarilla sobre carbón: clara, cálida y de alto contraste, inspirada
//! en la velocidad y limpieza de las consolas de acceso remoto modernas.

use egui::{Color32, Context, CornerRadius, FontId, Frame, Stroke, Ui, Vec2, Visuals};

/// Amarillo principal (accent / acciones).
pub fn amber() -> Color32 {
    Color32::from_rgb(255, 193, 7)
}

/// Ámbar oscuro para estados activos y realces.
pub fn amber_dark() -> Color32 {
    Color32::from_rgb(255, 145, 0)
}

/// Fondo de la aplicación.
pub fn carbon() -> Color32 {
    Color32::from_rgb(22, 23, 26)
}

/// Superficie de tarjetas y paneles.
pub fn surface() -> Color32 {
    Color32::from_rgb(38, 40, 45)
}

/// Superficie secundaria (filas, campos).
pub fn surface_alt() -> Color32 {
    Color32::from_rgb(48, 51, 57)
}

/// Texto principal.
pub fn text() -> Color32 {
    Color32::from_rgb(245, 245, 247)
}

/// Texto secundario.
pub fn muted() -> Color32 {
    Color32::from_rgb(168, 170, 180)
}

/// Verde de éxito / conectado.
pub fn success() -> Color32 {
    Color32::from_rgb(102, 187, 106)
}

/// Rojo de peligro / desconectado.
pub fn danger() -> Color32 {
    Color32::from_rgb(239, 83, 80)
}

/// Azul informativo.
pub fn info() -> Color32 {
    Color32::from_rgb(100, 181, 246)
}

/// Instala el tema en el contexto de egui.
pub fn install(ctx: &Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = carbon();
    visuals.window_fill = surface();
    visuals.faint_bg_color = surface_alt();
    visuals.extreme_bg_color = carbon();
    visuals.hyperlink_color = amber();
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(255, 193, 7, 60);
    visuals.selection.stroke = Stroke::new(1.0_f32, amber());
    visuals.widgets.noninteractive.bg_fill = surface();
    visuals.widgets.inactive.bg_fill = surface_alt();
    visuals.widgets.inactive.weak_bg_fill = surface_alt();
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(64, 56, 30);
    visuals.widgets.active.bg_fill = Color32::from_rgb(90, 70, 16);
    visuals.widgets.inactive.fg_stroke.color = text();
    visuals.widgets.hovered.fg_stroke.color = amber();
    visuals.widgets.active.fg_stroke.color = amber();
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = Vec2::new(12.0, 7.0);
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    ctx.set_style(style);
}

/// Marco de tarjeta con borde sutil y esquinas redondeadas.
pub fn card() -> Frame {
    Frame::new()
        .fill(surface())
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(62, 64, 70)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(14.0)
}

/// Marco destacado (acceso directo / elemento activo).
pub fn card_accent() -> Frame {
    Frame::new()
        .fill(surface_alt())
        .stroke(Stroke::new(1.5_f32, amber()))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(14.0)
}

/// Título principal con el color de marca.
pub fn title(ui: &mut Ui, heading: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(heading)
                .font(FontId::proportional(22.0))
                .color(amber())
                .strong(),
        );
    });
    if !subtitle.is_empty() {
        ui.label(
            egui::RichText::new(subtitle)
                .font(FontId::proportional(12.0))
                .color(muted()),
        );
    }
}

/// Etiqueta small con color.
pub fn badge(ui: &mut Ui, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            38,
        ))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Vec2::new(8.0, 3.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).size(11.0).color(color).strong());
        });
}

/// Barra de progreso de uso (0.0 – 1.0).
pub fn usage_bar(ui: &mut Ui, value: f32, label: &str, color: Color32) {
    let value = value.clamp(0.0, 1.0);
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(label).size(12.0).color(muted()));
        ui.add_space(4.0);
        let width = ui.available_width().min(240.0);
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 10.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(5), surface_alt());
        if value > 0.0 {
            let mut fill = rect;
            fill.set_width(rect.width() * value);
            ui.painter().rect_filled(fill, CornerRadius::same(5), color);
        }
        ui.label(
            egui::RichText::new(format!("{:.0}%", value * 100.0))
                .size(12.0)
                .color(text()),
        );
    });
}
