//! Fuentes de captura. El backend de Windows está confinado en `windows_gdi`.

use super::{CapturedFrame, ClientError, ScreenSource};

/// Fuente determinista para tests y demos sin escritorio.
pub struct MockScreenSource {
    width: u16,
    height: u16,
    seq: u32,
}

impl MockScreenSource {
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            seq: 0,
        }
    }
}

impl ScreenSource for MockScreenSource {
    fn capture(&mut self) -> Result<CapturedFrame, ClientError> {
        self.seq = self.seq.wrapping_add(1);
        let len = self.width as usize * self.height as usize * 3;
        let mut rgba = Vec::with_capacity(len);
        let phase = (self.seq % 255) as u8;
        for i in 0..len {
            rgba.push(((i % 256) as u8).wrapping_add(phase));
        }
        Ok(CapturedFrame {
            width: self.width,
            height: self.height,
            rgba,
        })
    }
}

#[cfg(windows)]
mod windows_gdi {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        xppm: i32,
        yppm: i32,
        clr_used: u32,
        clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn CreateCompatibleBitmap(hdc: *mut c_void, w: i32, h: i32) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn BitBlt(
            dst: *mut c_void,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            src: *mut c_void,
            sx: i32,
            sy: i32,
            rop: u32,
        ) -> i32;
        fn GetDIBits(
            hdc: *mut c_void,
            bmp: *mut c_void,
            start: u32,
            lines: u32,
            bits: *mut c_void,
            info: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
        fn DeleteDC(hdc: *mut c_void) -> i32;
    }

    const SRCCOPY: u32 = 0x00CC_0020;

    /// Captura de pantalla mediante GDI (24 bpp). Requiere sesión interactiva.
    pub struct WindowsScreenSource;

    impl ScreenSource for WindowsScreenSource {
        fn capture(&mut self) -> Result<CapturedFrame, ClientError> {
            // SAFETY: GetSystemMetrics no tiene efectos secundarios; los valores
            // se validan antes de usarlos como dimensiones.
            let (w, h) = unsafe { (GetSystemMetrics(0), GetSystemMetrics(1)) };
            if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
                return Err(ClientError::Capture(
                    "dimensiones de pantalla inválidas".into(),
                ));
            }

            // SAFETY: todos los handles se obtienen de la API de Windows, se
            // comprueba que no sean nulos y se liberan en orden inverso.
            unsafe {
                let screen = GetDC(std::ptr::null_mut());
                if screen.is_null() {
                    return Err(ClientError::Capture("GetDC falló".into()));
                }
                let mem = CreateCompatibleDC(screen);
                let bmp = CreateCompatibleBitmap(screen, w, h);
                if mem.is_null() || bmp.is_null() {
                    if !mem.is_null() {
                        DeleteDC(mem);
                    }
                    if !bmp.is_null() {
                        DeleteObject(bmp);
                    }
                    ReleaseDC(std::ptr::null_mut(), screen);
                    return Err(ClientError::Capture("GDI falló".into()));
                }
                let old = SelectObject(mem, bmp);
                if BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY) == 0 {
                    SelectObject(mem, old);
                    DeleteObject(bmp);
                    DeleteDC(mem);
                    ReleaseDC(std::ptr::null_mut(), screen);
                    return Err(ClientError::Capture("BitBlt falló".into()));
                }

                let mut info = BitmapInfo {
                    header: BitmapInfoHeader {
                        size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                        width: w,
                        height: -h, // top-down
                        planes: 1,
                        bit_count: 24,
                        compression: 0,
                        size_image: 0,
                        xppm: 0,
                        yppm: 0,
                        clr_used: 0,
                        clr_important: 0,
                    },
                    colors: [0; 1],
                };
                let stride = (w as usize * 3).div_ceil(4) * 4;
                let mut bits = vec![0u8; stride * h as usize];
                let ok = GetDIBits(
                    mem,
                    bmp,
                    0,
                    h as u32,
                    bits.as_mut_ptr() as *mut c_void,
                    &mut info,
                    0,
                );
                SelectObject(mem, old);
                DeleteObject(bmp);
                DeleteDC(mem);
                ReleaseDC(std::ptr::null_mut(), screen);

                if ok == 0 {
                    return Err(ClientError::Capture("GetDIBits falló".into()));
                }

                // Convertir BGR (top-down, con padding) a RGB compacto.
                let mut rgba = Vec::with_capacity(w as usize * h as usize * 3);
                for y in 0..h as usize {
                    let row = &bits[y * stride..y * stride + w as usize * 3];
                    for px in row.chunks_exact(3) {
                        rgba.push(px[2]);
                        rgba.push(px[1]);
                        rgba.push(px[0]);
                    }
                }
                Ok(CapturedFrame {
                    width: w as u16,
                    height: h as u16,
                    rgba,
                })
            }
        }
    }
}

#[cfg(windows)]
pub use windows_gdi::WindowsScreenSource;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_capture_is_stable_and_changes_per_frame() {
        let mut source = MockScreenSource::new(4, 4);
        let a = source.capture().expect("capture");
        let b = source.capture().expect("capture");
        assert_eq!(a.width, 4);
        assert_eq!(a.byte_len(), 48);
        assert_ne!(a.rgba, b.rgba);
    }
}
