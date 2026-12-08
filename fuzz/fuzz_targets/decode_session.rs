#![no_main]
//! Fuzzing del parser de mensajes de sesión: nunca debe hacer panic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = aegis_session::SessionMessage::decode(data);
});
