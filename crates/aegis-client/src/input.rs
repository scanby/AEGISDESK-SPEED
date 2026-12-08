//! Sumideros de entrada. `LoggingInputSink` para tests; `WindowsInputSink` para el MVP.

use super::{ClientError, InputEventData, InputSink};

pub const MOUSE_MOVE: u8 = 1;
pub const MOUSE_DOWN: u8 = 2;
pub const MOUSE_UP: u8 = 3;
pub const KEY_DOWN: u8 = 4;
pub const KEY_UP: u8 = 5;

#[derive(Default)]
pub struct LoggingInputSink {
    events: Vec<InputEventData>,
}

impl LoggingInputSink {
    pub fn events(&self) -> &[InputEventData] {
        &self.events
    }
}

impl InputSink for LoggingInputSink {
    fn send(&mut self, event: &InputEventData) -> Result<(), ClientError> {
        self.events.push(event.clone());
        Ok(())
    }
}

#[cfg(windows)]
mod windows_input {
    use super::*;

    #[link(name = "user32")]
    extern "system" {
        fn mouse_event(flags: u32, dx: u32, dy: u32, data: u32, extra: usize);
        fn keybd_event(vk: u8, scan: u8, flags: u32, extra: usize);
        fn SetCursorPos(x: i32, y: i32) -> i32;
    }

    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const KEYEVENTF_KEYUP: u32 = 0x0002;

    /// MVP de inyección. `mouse_event`/`keybd_event` están deprecated en favor
    /// de `SendInput`, pero son suficientes para el piloto y más simples de auditar.
    pub struct WindowsInputSink;

    impl InputSink for WindowsInputSink {
        fn send(&mut self, event: &InputEventData) -> Result<(), ClientError> {
            // SAFETY: funciones de Windows sin estado compartido; los valores
            // se normalizan a rangos válidos antes de la llamada.
            unsafe {
                match event.kind {
                    MOUSE_MOVE => {
                        // Coordenadas absolutas en píxeles: el técnico envía la
                        // posición sobre la imagen remota y el equipo atendido
                        // coloca el cursor en ese punto (misma resolución).
                        let _ = SetCursorPos(event.x as i32, event.y as i32);
                    }
                    MOUSE_DOWN => mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0),
                    MOUSE_UP => mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0),
                    KEY_DOWN => {
                        let vk =
                            event.data.first().copied().ok_or_else(|| {
                                ClientError::Input("falta código de tecla".into())
                            })?;
                        keybd_event(vk, 0, 0, 0);
                    }
                    KEY_UP => {
                        let vk =
                            event.data.first().copied().ok_or_else(|| {
                                ClientError::Input("falta código de tecla".into())
                            })?;
                        keybd_event(vk, 0, KEYEVENTF_KEYUP, 0);
                    }
                    other => {
                        return Err(ClientError::Input(format!(
                            "tipo de evento desconocido: {}",
                            other
                        )))
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use windows_input::WindowsInputSink;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logging_sink_records_events() {
        let mut sink = LoggingInputSink::default();
        sink.send(&InputEventData {
            kind: MOUSE_MOVE,
            x: 10,
            y: 20,
            data: vec![],
        })
        .expect("send");
        assert_eq!(sink.events().len(), 1);
        assert_eq!(sink.events()[0].x, 10);
    }
}
